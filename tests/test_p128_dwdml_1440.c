/*
 * Regression tests for Push 128 DirectWrite / DirectML / GDI+ fixes:
 *   1. Golden red (src/dwrite_layout.cpp): FormatImpl::SetAutomaticFontAxes(99) -> S_OK
 *      while TextLayout4::SetAutomaticFontAxes(99) -> E_INVALIDARG (Win11 26100).
 *   2. SIB-H16CB2-18 (src/dwrite.cpp, dwrite_layout.cpp, dwrite_fallback.cpp, dwrite_fontset.cpp):
 *      All arrays & strings passed to guest COM methods must live in guest VM (tt_heap_alloc +
 *      UnwindUndo), never host .rodata / host malloc / host STL buffers, and SEH unwind must
 *      clean up cleanly.
 *   3. H16O-1 + SIB-H16CB-3 (src/directml.cpp):
 *      - SelfPin across SetPrivateDataInterface on all 6 DML COM classes
 *      - SelfPin across DmlBindingTable::{BindInputs,BindOutputs,BindTemporaryResource,
 *        BindPersistentResource,Reset} + parse_bindings SEH unwind + snapshot
 *      - SelfPin across DmlDevice::GetParentDevice
 *      - PrivateDataStore::get com_addref_safe failure + post-AppCall tt_poke rollback
 *      - map_binding post-Map vtable corruption before Unmap
 *   4. SIB-H16HC-2 (src/gdiplus.cpp):
 *      GpBitmap::busy pin across IStream callbacks in GdipSaveImageToStream,
 *      GdipSaveImageToFile, GdipSaveAddImage, GdipSaveAdd (re-entrant GdipDisposeImage ->
 *      ObjectBusy, no UAF/double-Release, SEH unwind restores busy == 0).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- Portable __try/__except wrapper (x64 & i386 MinGW) ---- */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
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
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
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
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
#define CUSTOM_SEH_CODE 0xE0001440u
static int seh_take_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == CUSTOM_SEH_CODE;
}

static void *vslot(void *obj, size_t idx)
{
    return ((void **)(*(void **)obj))[idx];
}

/* Verify a pointer passed by Titania to a guest COM callback lies inside guest process heap
 * (tt_heap_alloc) rather than host .rodata, host malloc, or host STL storage. */
static int is_guest_vm_ptr(const void *p)
{
    if (!p) return 0;
    HANDLE h = GetProcessHeap();
    if (HeapValidate(h, 0, p)) return 1;
    PROCESS_HEAP_ENTRY ent;
    memset(&ent, 0, sizeof(ent));
    uintptr_t addr = (uintptr_t)p;
    int found = 0;
    if (HeapLock(h)) {
        while (HeapWalk(h, &ent)) {
            if ((ent.wFlags & PROCESS_HEAP_ENTRY_BUSY) && ent.lpData) {
                uintptr_t lo = (uintptr_t)ent.lpData;
                uintptr_t hi = lo + ent.cbData;
                if (addr >= lo && addr < hi) { found = 1; break; }
            }
        }
        HeapUnlock(h);
    }
    return found;
}

/* Verify a pointer passed to an IDWriteTextRenderer callback lies either on the current
 * guest thread stack ([NT_TIB.StackLimit, StackBase) + committed guest VM) or on the
 * guest process heap (tt_heap_alloc overflow when > DrawGuestBuf SBO). */
static int is_guest_stack_ptr(const void *p)
{
    if (!p) return 0;
    uintptr_t addr = (uintptr_t)p;
#ifndef __x86_64__
    if (addr >= 0x7FFEFFFFu) return 0;
#endif
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    if (!tib) return 0;
    uintptr_t lo = (uintptr_t)tib->StackLimit;
    uintptr_t hi = (uintptr_t)tib->StackBase;
    if (!(addr >= lo && addr < hi)) return 0;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    return VirtualQuery(p, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT;
}
static int is_guest_draw_ptr(const void *p)
{
    return is_guest_stack_ptr(p) || is_guest_vm_ptr(p);
}

/* ================================================================== DirectWrite IIDs & types */
static const GUID MY_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID MY_IID_IDWriteFactory2 = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
static const GUID MY_IID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID MY_IID_IDWriteFactory5 = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID MY_IID_IDWriteFactory6 = { 0xf3744d80, 0x21f7, 0x42eb, { 0xb3, 0x5d, 0x99, 0x5b, 0xc7, 0x2f, 0xc2, 0x23 } };
static const GUID MY_IID_IDWriteTextFormat1 = { 0x5f174b49, 0x0d8b, 0x4cfb, { 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67 } };
static const GUID MY_IID_IDWriteTextFormat3 = { 0x6d3b5641, 0xe550, 0x430d, { 0xa8, 0x5b, 0xb7, 0xbf, 0x48, 0xa9, 0x34, 0x27 } };
static const GUID MY_IID_IDWriteFontFaceReference1 = { 0xc081fe77, 0x2fd1, 0x41ac, { 0xa5, 0xa3, 0x34, 0x98, 0x3c, 0x4b, 0xa6, 0x1a } };

typedef struct { UINT32 axisTag; FLOAT value; } DW_AXIS_VAL;
typedef struct { UINT32 startPosition; UINT32 length; } DW_TEXT_RANGE;
typedef struct { FLOAT x, y; } DW_PT2F;
typedef struct { DW_PT2F p1, p2, p3; } DW_BEZIER;
typedef struct {
    UINT16 designUnitsPerEm, ascent, descent; INT16 lineGap;
    UINT16 capHeight, xHeight; INT16 underlinePosition; UINT16 underlineThickness;
    INT16 strikethroughPosition; UINT16 strikethroughThickness;
} DW_FONT_METRICS;
typedef struct {
    INT32 leftSideBearing; UINT32 advanceWidth; INT32 rightSideBearing;
    INT32 topSideBearing; UINT32 advanceHeight; INT32 bottomSideBearing;
    INT32 verticalOriginY;
} DW_GLYPH_METRICS;
typedef struct {
    void *fontFace; FLOAT fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const FLOAT *glyphAdvances; const void *glyphOffsets;
    BOOL isSideways; UINT32 bidiLevel;
} DW_GLYPH_RUN;
typedef struct {
    const WCHAR *localeName; const WCHAR *string; UINT32 stringLength;
    const UINT16 *clusterMap; UINT32 textPosition;
} DW_GLYPH_RUN_DESC;
typedef struct {
    FLOAT width, thickness, offset, runHeight;
    int readingDirection, flowDirection;
    const WCHAR *localeName; int measuringMode;
} DW_UNDERLINE;
typedef struct {
    FLOAT width, thickness, offset;
    int readingDirection, flowDirection;
    const WCHAR *localeName; int measuringMode;
} DW_STRIKETHROUGH;
typedef struct { FLOAT left, top, right, bottom; } DW_OVERHANG;
typedef struct { UINT32 first, last; } DW_UNICODE_RANGE;

typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(int, const GUID *, IUnknown **);

/* ---- 1. FormatImpl::SetAutomaticFontAxes vs TextLayout4 ---- */
static void test_dwrite_auto_axes(IUnknown *fac0)
{
    IUnknown *f6 = NULL;
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory6, (void **)&f6) == S_OK && f6, "QI Factory6");
    if (!f6) return;

    typedef HRESULT (WINAPI *fn_create_tf3)(void *, const WCHAR *, void *, const DW_AXIS_VAL *, UINT32, FLOAT, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_set_auto)(void *, int);
    typedef int (WINAPI *fn_get_auto)(void *);
    typedef HRESULT (WINAPI *fn_create_lay)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);

    IUnknown *tf3 = NULL;
    HRESULT hr = ((fn_create_tf3)vslot(f6, 54))(f6, L"Arial", NULL, NULL, 0, 14.0f, L"en-us", (void **)&tf3);
    CHECK(hr == S_OK && tf3, "Factory6::CreateTextFormat hr=0x%08lX", (unsigned long)hr);
    if (tf3) {
        hr = ((fn_set_auto)vslot(tf3, 42))(tf3, 99);
        CHECK(hr == S_OK, "TextFormat3::SetAutomaticFontAxes(99) expected S_OK got 0x%08lX", (unsigned long)hr);
        CHECK(((fn_get_auto)vslot(tf3, 41))(tf3) == 99, "TextFormat3::GetAutomaticFontAxes == 99");
        CHECK(((fn_set_auto)vslot(tf3, 42))(tf3, 1) == S_OK, "TextFormat3::SetAutomaticFontAxes(1)");

        IUnknown *tl = NULL;
        hr = ((fn_create_lay)vslot(fac0, 18))(fac0, L"Hi", 2, tf3, 200.0f, 100.0f, (void **)&tl);
        CHECK(hr == S_OK && tl, "CreateTextLayout hr=0x%08lX", (unsigned long)hr);
        if (tl) {
            IUnknown *tl_tf3 = NULL;
            CHECK(IUnknown_QueryInterface(tl, &MY_IID_IDWriteTextFormat3, (void **)&tl_tf3) == S_OK && tl_tf3, "TL QI TF3");
            if (tl_tf3) {
                hr = ((fn_set_auto)vslot(tl_tf3, 42))(tl_tf3, 99);
                CHECK(hr == E_INVALIDARG, "TextLayout(TF3)::SetAutomaticFontAxes(99) expected E_INVALIDARG got 0x%08lX", (unsigned long)hr);
                IUnknown_Release(tl_tf3);
            }
            IUnknown_Release(tl);
        }
        IUnknown_Release(tf3);
    }
    IUnknown_Release(f6);
}

/* ---- 2. SIB-H16CB2-18: dwrite.cpp guest-heap staging ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int key_guest_ok;
    int called;
} MockCustFactory;

static HRESULT WINAPI mcf_qi(MockCustFactory *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mcf_ar(MockCustFactory *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mcf_rel(MockCustFactory *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mcf_stub(MockCustFactory *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mcf_create_cust_ff(MockCustFactory *t, const void *key, UINT32 sz, void *ldr, void **out)
{
    (void)ldr;
    t->called++;
    t->key_guest_ok = (key != NULL && sz >= 4 && is_guest_vm_ptr(key));
    if (out) *out = NULL;
    return E_FAIL;
}
static void *mcf_vtbl[24] = {
    (void *)mcf_qi, (void *)mcf_ar, (void *)mcf_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_create_cust_ff,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    int files_guest_ok;
    int called;
} MockFaceFiles;
static HRESULT WINAPI mff_qi(MockFaceFiles *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mff_ar(MockFaceFiles *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mff_rel(MockFaceFiles *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static int WINAPI mff_get_type(MockFaceFiles *t) { (void)t; return 0; }
static HRESULT WINAPI mff_get_files(MockFaceFiles *t, UINT32 *n, void **files)
{
    if (!n) return E_INVALIDARG;
    if (!files) { *n = 1; return S_OK; }
    t->called++;
    t->files_guest_ok = is_guest_vm_ptr(files);
    *n = 0;
    return E_FAIL;
}
static UINT32 WINAPI mff_get_index(MockFaceFiles *t) { (void)t; return 0; }
static int WINAPI mff_get_sims(MockFaceFiles *t) { (void)t; return 0; }
static void *mff_vtbl[18] = {
    (void *)mff_qi, (void *)mff_ar, (void *)mff_rel,
    (void *)mff_get_type, (void *)mff_get_files, (void *)mff_get_index, (void *)mff_get_sims,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    int line_calls, bez_calls;
    int all_guest_ok;
} MockGeomSink;
static HRESULT WINAPI mgs_qi(MockGeomSink *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mgs_ar(MockGeomSink *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mgs_rel(MockGeomSink *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static void WINAPI mgs_fill(MockGeomSink *t, int m) { (void)t; (void)m; }
static void WINAPI mgs_flags(MockGeomSink *t, int f) { (void)t; (void)f; }
static void WINAPI mgs_begin(MockGeomSink *t, DW_PT2F pt, int b) { (void)t; (void)pt; (void)b; }
static void WINAPI mgs_lines(MockGeomSink *t, const DW_PT2F *pts, UINT n)
{
    t->line_calls++;
    if (!n || !is_guest_vm_ptr(pts)) t->all_guest_ok = 0;
}
static void WINAPI mgs_beziers(MockGeomSink *t, const DW_BEZIER *b, UINT n)
{
    t->bez_calls++;
    if (!n || !is_guest_vm_ptr(b)) t->all_guest_ok = 0;
}
static void WINAPI mgs_end(MockGeomSink *t, int e) { (void)t; (void)e; }
static HRESULT WINAPI mgs_close(MockGeomSink *t) { (void)t; return S_OK; }
static void *mgs_vtbl[10] = {
    (void *)mgs_qi, (void *)mgs_ar, (void *)mgs_rel,
    (void *)mgs_fill, (void *)mgs_flags, (void *)mgs_begin,
    (void *)mgs_lines, (void *)mgs_beziers, (void *)mgs_end, (void *)mgs_close
};

typedef struct {
    void **vtbl;
    LONG refs;
    int called;
    int key_guest_ok;
} MockFileLoader;
static HRESULT WINAPI mfl_qi(MockFileLoader *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfl_ar(MockFileLoader *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfl_rel(MockFileLoader *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mfl_create_stream(MockFileLoader *t, const void *key, UINT32 sz, void **stm)
{
    t->called++;
    if (!(key != NULL && sz == 4 && is_guest_vm_ptr(key))) t->key_guest_ok = 0;
    if (stm) *stm = NULL;
    return E_FAIL;
}
static void *mfl_vtbl[4] = { (void *)mfl_qi, (void *)mfl_ar, (void *)mfl_rel, (void *)mfl_create_stream };

static void test_dwrite_core_staging(IUnknown *fac0)
{
    IUnknown *f3 = NULL, *f5 = NULL;
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory3, (void **)&f3) == S_OK && f3, "QI Factory3");
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory5, (void **)&f5) == S_OK && f5, "QI Factory5");
    if (!f3 || !f5) { if (f3) IUnknown_Release(f3); if (f5) IUnknown_Release(f5); return; }

    /* 2a. RemoteFontFileLoader::CreateFontFileReferenceFromUrl -> CreateCustomFontFileReference(key) */
    typedef HRESULT (WINAPI *fn_create_http)(void *, const WCHAR *, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_ff_from_url)(void *, void *, const WCHAR *, const WCHAR *, void **);
    IUnknown *rldr = NULL;
    HRESULT hr = ((fn_create_http)vslot(f5, 45))(f5, NULL, NULL, (void **)&rldr);
    CHECK(hr == S_OK && rldr, "CreateHttpFontFileLoader hr=0x%08lX", (unsigned long)hr);
    if (rldr) {
        MockCustFactory mf = { mcf_vtbl, 1, 0, 0 };
        void *ff = NULL;
        ((fn_ff_from_url)vslot(rldr, 6))(rldr, &mf, L"https://example.test", L"font.ttf", &ff);
        CHECK(mf.called == 1 && mf.key_guest_ok,
              "SIB-H16CB2-18 RemoteFontFileLoader key not on guest heap (called=%d ok=%d)", mf.called, mf.key_guest_ok);
        IUnknown_Release(rldr);
    }

    /* 2b. dwrite_face_identity via IDWriteFontSet::FindFontFace(customFace) -> GetFiles(files) */
    typedef HRESULT (WINAPI *fn_get_sys_fs)(void *, void **);
    typedef HRESULT (WINAPI *fn_find_ff)(void *, void *, UINT32 *, BOOL *);
    IUnknown *sys_fs = NULL;
    hr = ((fn_get_sys_fs)vslot(f3, 35))(f3, (void **)&sys_fs);
    CHECK(hr == S_OK && sys_fs, "GetSystemFontSet hr=0x%08lX", (unsigned long)hr);
    if (sys_fs) {
        MockFaceFiles mff = { mff_vtbl, 1, 0, 0 };
        UINT32 idx = 0; BOOL ex = FALSE;
        ((fn_find_ff)vslot(sys_fs, 6))(sys_fs, &mff, &idx, &ex);
        CHECK(mff.called == 1 && mff.files_guest_ok,
              "SIB-H16CB2-18 dwrite_face_identity files not on guest heap (called=%d ok=%d)", mff.called, mff.files_guest_ok);
        IUnknown_Release(sys_fs);
    }

    /* 2c. FontFace::GetGlyphRunOutline -> AddLines/AddBeziers on guest heap */
    typedef HRESULT (WINAPI *fn_get_sys_coll)(void *, void **, BOOL);
    typedef HRESULT (WINAPI *fn_get_fam)(void *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_get_font)(void *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_create_face)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_gidx)(void *, const UINT32 *, UINT32, UINT16 *);
    typedef HRESULT (WINAPI *fn_outline)(void *, FLOAT, const UINT16 *, const FLOAT *, const void *, UINT32, BOOL, BOOL, void *);
    IUnknown *coll = NULL;
    if (((fn_get_sys_coll)vslot(fac0, 3))(fac0, (void **)&coll, FALSE) == S_OK && coll) {
        IUnknown *fam = NULL, *font = NULL, *face = NULL;
        if (((fn_get_fam)vslot(coll, 4))(coll, 0, (void **)&fam) == S_OK && fam) {
            if (((fn_get_font)vslot(fam, 5))(fam, 0, (void **)&font) == S_OK && font) {
                if (((fn_create_face)vslot(font, 13))(font, (void **)&face) == S_OK && face) {
                    UINT32 cp = 'O'; UINT16 gi = 0;
                    ((fn_get_gidx)vslot(face, 11))(face, &cp, 1, &gi);
                    MockGeomSink gs = { mgs_vtbl, 1, 0, 0, 1 };
                    hr = ((fn_outline)vslot(face, 14))(face, 24.0f, &gi, NULL, NULL, 1, FALSE, FALSE, &gs);
                    CHECK(hr == S_OK && (gs.line_calls + gs.bez_calls) > 0 && gs.all_guest_ok,
                          "SIB-H16CB2-18 GetGlyphRunOutline pts/bez not on guest heap (l=%d b=%d ok=%d)",
                          gs.line_calls, gs.bez_calls, gs.all_guest_ok);
                    IUnknown_Release(face);
                }
                IUnknown_Release(font);
            }
            IUnknown_Release(fam);
        }
        IUnknown_Release(coll);
    }

    /* 2d. open_custom_stream_face -> CreateStreamFromKey(key) on guest heap */
    typedef HRESULT (WINAPI *fn_reg_ldr)(void *, void *);
    typedef HRESULT (WINAPI *fn_create_cff)(void *, const void *, UINT32, void *, void **);
    typedef HRESULT (WINAPI *fn_analyze)(void *, BOOL *, int *, int *, UINT32 *);
    MockFileLoader ldr = { mfl_vtbl, 1, 0, 1 };
    if (((fn_reg_ldr)vslot(fac0, 13))(fac0, &ldr) == S_OK) {
        UINT32 k = 0x11223344u;
        IUnknown *ff = NULL;
        if (((fn_create_cff)vslot(fac0, 8))(fac0, &k, sizeof(k), &ldr, (void **)&ff) == S_OK && ff) {
            BOOL sup = FALSE; int ft = 0, facet = 0; UINT32 nf = 0;
            ((fn_analyze)vslot(ff, 5))(ff, &sup, &ft, &facet, &nf);
            CHECK(ldr.called == 1 && ldr.key_guest_ok,
                  "SIB-H16CB2-18 open_custom_stream_face key not on guest heap (called=%d ok=%d)",
                  ldr.called, ldr.key_guest_ok);
            IUnknown_Release(ff);
        }
        ((fn_reg_ldr)vslot(fac0, 14))(fac0, &ldr);
    }

    IUnknown_Release(f5);
    IUnknown_Release(f3);
}

/* ---- 3. SIB-H16CB2-18: dwrite_fallback.cpp guest-heap staging ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int gidx_calls;
    int cps_guest_ok;
    int glyphs_guest_ok;
    int gmetrics_calls;
    int gm_in_guest_ok;
    int gm_out_guest_ok;
} MockCustFace;
static HRESULT WINAPI mcf2_qi(MockCustFace *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mcf2_ar(MockCustFace *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mcf2_rel(MockCustFace *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static int WINAPI mcf2_type(MockCustFace *t) { (void)t; return 1; }
static HRESULT WINAPI mcf2_files(MockCustFace *t, UINT32 *n, void **f) { (void)t; if (n) *n = 0; (void)f; return E_NOTIMPL; }
static UINT32 WINAPI mcf2_idx(MockCustFace *t) { (void)t; return 0; }
static int WINAPI mcf2_sims(MockCustFace *t) { (void)t; return 0; }
static BOOL WINAPI mcf2_sym(MockCustFace *t) { (void)t; return FALSE; }
static void WINAPI mcf2_metrics(MockCustFace *t, DW_FONT_METRICS *m)
{
    (void)t;
    memset(m, 0, sizeof(*m));
    m->designUnitsPerEm = 2048; m->ascent = 1600; m->descent = 400; m->capHeight = 1400;
    m->underlinePosition = -200; m->underlineThickness = 100;
    m->strikethroughPosition = 500; m->strikethroughThickness = 100;
}
static UINT16 WINAPI mcf2_gcount(MockCustFace *t) { (void)t; return 100; }
static HRESULT WINAPI mcf2_dgm(MockCustFace *t, const UINT16 *g, UINT32 n, DW_GLYPH_METRICS *m, BOOL side)
{
    (void)side;
    t->gmetrics_calls++;
    if (!is_guest_vm_ptr(g)) t->gm_in_guest_ok = 0;
    if (!is_guest_vm_ptr(m)) t->gm_out_guest_ok = 0;
    for (UINT32 i = 0; i < n; i++) {
        memset(&m[i], 0, sizeof(m[i]));
        m[i].leftSideBearing = 50; m[i].advanceWidth = 1000; m[i].rightSideBearing = 50;
        m[i].advanceHeight = 2000; m[i].verticalOriginY = 1600;
    }
    return S_OK;
}
static HRESULT WINAPI mcf2_gidx(MockCustFace *t, const UINT32 *cps, UINT32 n, UINT16 *glyphs)
{
    t->gidx_calls++;
    if (!is_guest_vm_ptr(cps)) t->cps_guest_ok = 0;
    if (!is_guest_vm_ptr(glyphs)) t->glyphs_guest_ok = 0;
    for (UINT32 i = 0; i < n; i++) glyphs[i] = (UINT16)(cps[i] == 'A' ? 1 : 2);
    return S_OK;
}
static HRESULT WINAPI mcf2_tbl(MockCustFace *t, UINT32 tag, const void **d, UINT32 *s, void **c, BOOL *e)
{ (void)t; (void)tag; if (d) *d = NULL; if (s) *s = 0; if (c) *c = NULL; if (e) *e = FALSE; return S_OK; }
static void WINAPI mcf2_reltbl(MockCustFace *t, void *c) { (void)t; (void)c; }
static void *mcf2_vtbl[18] = {
    (void *)mcf2_qi, (void *)mcf2_ar, (void *)mcf2_rel,
    (void *)mcf2_type, (void *)mcf2_files, (void *)mcf2_idx, (void *)mcf2_sims,
    (void *)mcf2_sym, (void *)mcf2_metrics, (void *)mcf2_gcount, (void *)mcf2_dgm,
    (void *)mcf2_gidx, (void *)mcf2_tbl, (void *)mcf2_reltbl,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub
};

typedef struct { void **vtbl; LONG refs; MockCustFace *face; } MockCustFont;
static HRESULT WINAPI mfont_qi(MockCustFont *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfont_ar(MockCustFont *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfont_rel(MockCustFont *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mfont_has(MockCustFont *t, UINT32 cp, BOOL *ex) { (void)t; (void)cp; *ex = TRUE; return S_OK; }
static HRESULT WINAPI mfont_create_face(MockCustFont *t, void **out)
{ InterlockedIncrement(&t->face->refs); *out = t->face; return S_OK; }
static void *mfont_vtbl[14] = {
    (void *)mfont_qi, (void *)mfont_ar, (void *)mfont_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mfont_has, (void *)mfont_create_face
};

typedef struct { void **vtbl; LONG refs; MockCustFont *font; } MockCustFam;
static HRESULT WINAPI mfam_qi(MockCustFam *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfam_ar(MockCustFam *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfam_rel(MockCustFam *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mfam_first(MockCustFam *t, int w, int st, int sty, void **out)
{ (void)w; (void)st; (void)sty; InterlockedIncrement(&t->font->refs); *out = t->font; return S_OK; }
static void *mfam_vtbl[9] = {
    (void *)mfam_qi, (void *)mfam_ar, (void *)mfam_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mfam_first, (void *)mcf_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    MockCustFam *fam;
    int find_calls;
    int fam_name_guest_ok;
} MockCustColl;
static HRESULT WINAPI mcoll_qi(MockCustColl *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mcoll_ar(MockCustColl *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mcoll_rel(MockCustColl *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static UINT32 WINAPI mcoll_cnt(MockCustColl *t) { (void)t; return 1; }
static HRESULT WINAPI mcoll_get(MockCustColl *t, UINT32 i, void **out)
{ (void)i; InterlockedIncrement(&t->fam->refs); *out = t->fam; return S_OK; }
static HRESULT WINAPI mcoll_find(MockCustColl *t, const WCHAR *name, UINT32 *idx, BOOL *ex)
{
    t->find_calls++;
    if (!is_guest_vm_ptr(name)) t->fam_name_guest_ok = 0;
    *idx = 0; *ex = TRUE;
    return S_OK;
}
static void *mcoll_vtbl[7] = {
    (void *)mcoll_qi, (void *)mcoll_ar, (void *)mcoll_rel,
    (void *)mcoll_cnt, (void *)mcoll_get, (void *)mcoll_find, (void *)mcf_stub
};

typedef struct { void **vtbl; LONG refs; const WCHAR *text; UINT32 len; } MockTextSrc;
static HRESULT WINAPI mts_qi(MockTextSrc *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mts_ar(MockTextSrc *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mts_rel(MockTextSrc *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mts_at(MockTextSrc *t, UINT32 pos, const WCHAR **s, UINT32 *n)
{ if (pos >= t->len) { *s = NULL; *n = 0; } else { *s = t->text + pos; *n = t->len - pos; } return S_OK; }
static HRESULT WINAPI mts_bef(MockTextSrc *t, UINT32 pos, const WCHAR **s, UINT32 *n)
{ (void)t; (void)pos; *s = NULL; *n = 0; return S_OK; }
static int WINAPI mts_dir(MockTextSrc *t) { (void)t; return 0; }
static HRESULT WINAPI mts_loc(MockTextSrc *t, UINT32 pos, UINT32 *n, const WCHAR **l)
{ *n = t->len - pos; *l = L"en-us"; return S_OK; }
static HRESULT WINAPI mts_nsub(MockTextSrc *t, UINT32 pos, UINT32 *n, void **s)
{ *n = t->len - pos; *s = NULL; return S_OK; }
static void *mts_vtbl[8] = {
    (void *)mts_qi, (void *)mts_ar, (void *)mts_rel,
    (void *)mts_at, (void *)mts_bef, (void *)mts_dir, (void *)mts_loc, (void *)mts_nsub
};

static void test_dwrite_fallback_staging(IUnknown *fac0)
{
    IUnknown *f2 = NULL;
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory2, (void **)&f2) == S_OK && f2, "QI Factory2");
    if (!f2) return;

    typedef HRESULT (WINAPI *fn_get_sys_fb)(void *, void **);
    typedef HRESULT (WINAPI *fn_map_chars)(void *, void *, UINT32, UINT32, void *, const WCHAR *, int, int, int, UINT32 *, void **, FLOAT *);
    IUnknown *fb = NULL;
    HRESULT hr = ((fn_get_sys_fb)vslot(f2, 26))(f2, (void **)&fb);
    CHECK(hr == S_OK && fb, "GetSystemFontFallback hr=0x%08lX", (unsigned long)hr);
    if (fb) {
        MockCustFace face = { mcf2_vtbl, 1, 0, 1, 1, 0, 1, 1 };
        MockCustFont font = { mfont_vtbl, 1, &face };
        MockCustFam fam = { mfam_vtbl, 1, &font };
        MockCustColl coll = { mcoll_vtbl, 1, &fam, 0, 1 };
        MockTextSrc src = { mts_vtbl, 1, L"AB", 2 };
        UINT32 mlen = 0; IUnknown *mfont = NULL; FLOAT scale = 0.0f;
        hr = ((fn_map_chars)vslot(fb, 3))(fb, &src, 0, 2, &coll, L"CustomFam", 400, 0, 5, &mlen, (void **)&mfont, &scale);
        CHECK(hr == S_OK && mlen == 2 && mfont != NULL, "Fallback::MapCharacters hr=0x%08lX mlen=%u", (unsigned long)hr, mlen);
        CHECK(coll.find_calls > 0 && coll.fam_name_guest_ok,
              "SIB-H16CB2-18 dwrite_fallback FindFamilyName not on guest heap (calls=%d ok=%d)",
              coll.find_calls, coll.fam_name_guest_ok);
        CHECK(face.gidx_calls > 0 && face.cps_guest_ok && face.glyphs_guest_ok,
              "SIB-H16CB2-18 dwrite_fallback GetGlyphIndices not on guest heap (calls=%d cps=%d g=%d)",
              face.gidx_calls, face.cps_guest_ok, face.glyphs_guest_ok);
        if (mfont) IUnknown_Release(mfont);
        IUnknown_Release(fb);
    }
    IUnknown_Release(f2);
}

/* ---- 4. SIB-H16CB2-18: dwrite_fontset.cpp guest-heap staging ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    UINT32 num_axes;
    int ov_calls;
    int ov_guest_ok;
} MockFaceRef1;
static HRESULT WINAPI mfr_qi(MockFaceRef1 *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &MY_IID_IDWriteFontFaceReference1)) { InterlockedIncrement(&t->refs); *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfr_ar(MockFaceRef1 *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfr_rel(MockFaceRef1 *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static UINT32 WINAPI mfr_idx(MockFaceRef1 *t) { (void)t; return 0; }
static int WINAPI mfr_sims(MockFaceRef1 *t) { (void)t; return 0; }
static HRESULT WINAPI mfr_ff(MockFaceRef1 *t, void **o) { (void)t; *o = NULL; return E_FAIL; }
static UINT32 WINAPI mfr_ax_cnt(MockFaceRef1 *t) { return t->num_axes; }
static HRESULT WINAPI mfr_ax_vals(MockFaceRef1 *t, DW_AXIS_VAL *v, UINT32 n)
{
    t->ov_calls++;
    t->ov_guest_ok = (v != NULL && n == t->num_axes && is_guest_vm_ptr(v));
    for (UINT32 i = 0; i < n; i++) { v[i].axisTag = 0x74686777u; v[i].value = 400.0f; }
    return S_OK;
}
static void *mfr_vtbl[20] = {
    (void *)mfr_qi, (void *)mfr_ar, (void *)mfr_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mfr_idx, (void *)mfr_sims, (void *)mfr_ff,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mfr_ax_cnt, (void *)mfr_ax_vals
};

typedef struct {
    void **vtbl;
    LONG refs;
    int loc_calls, str_calls;
    int loc_guest_ok, str_guest_ok;
} MockLocStrings;
static HRESULT WINAPI mls_qi(MockLocStrings *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mls_ar(MockLocStrings *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mls_rel(MockLocStrings *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static UINT32 WINAPI mls_cnt(MockLocStrings *t) { (void)t; return 1; }
static HRESULT WINAPI mls_find(MockLocStrings *t, const WCHAR *l, UINT32 *i, BOOL *e) { (void)t; (void)l; *i = 0; *e = FALSE; return S_OK; }
static HRESULT WINAPI mls_llen(MockLocStrings *t, UINT32 i, UINT32 *n) { (void)t; (void)i; *n = 5; return S_OK; }
static HRESULT WINAPI mls_loc(MockLocStrings *t, UINT32 i, WCHAR *b, UINT32 sz)
{
    (void)i;
    t->loc_calls++;
    if (!is_guest_vm_ptr(b)) t->loc_guest_ok = 0;
    if (sz >= 6) memcpy(b, L"en-us", 6 * sizeof(WCHAR));
    return S_OK;
}
static HRESULT WINAPI mls_slen(MockLocStrings *t, UINT32 i, UINT32 *n) { (void)t; (void)i; *n = 4; return S_OK; }
static HRESULT WINAPI mls_str(MockLocStrings *t, UINT32 i, WCHAR *b, UINT32 sz)
{
    (void)i;
    t->str_calls++;
    if (!is_guest_vm_ptr(b)) t->str_guest_ok = 0;
    if (sz >= 5) memcpy(b, L"Test", 5 * sizeof(WCHAR));
    return S_OK;
}
static void *mls_vtbl[9] = {
    (void *)mls_qi, (void *)mls_ar, (void *)mls_rel,
    (void *)mls_cnt, (void *)mls_find, (void *)mls_llen, (void *)mls_loc, (void *)mls_slen, (void *)mls_str
};

typedef struct { void **vtbl; LONG refs; MockFaceRef1 *fref; MockLocStrings *ls; } MockFontSet;
static HRESULT WINAPI mfs_qi(MockFontSet *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfs_ar(MockFontSet *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfs_rel(MockFontSet *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static UINT32 WINAPI mfs_cnt(MockFontSet *t) { (void)t; return 1; }
static HRESULT WINAPI mfs_get_ref(MockFontSet *t, UINT32 i, void **o)
{ (void)i; InterlockedIncrement(&t->fref->refs); *o = t->fref; return S_OK; }
static HRESULT WINAPI mfs_get_prop(MockFontSet *t, UINT32 i, int pid, BOOL *ex, void **o)
{
    (void)i; (void)pid;
    *ex = TRUE;
    InterlockedIncrement(&t->ls->refs);
    *o = t->ls;
    return S_OK;
}
static void *mfs_vtbl[13] = {
    (void *)mfs_qi, (void *)mfs_ar, (void *)mfs_rel,
    (void *)mfs_cnt, (void *)mfs_get_ref, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mfs_get_prop,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub
};

static void test_dwrite_fontset_staging(IUnknown *fac0)
{
    IUnknown *f3 = NULL, *f6 = NULL;
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory3, (void **)&f3) == S_OK && f3, "QI Factory3");
    CHECK(IUnknown_QueryInterface(fac0, &MY_IID_IDWriteFactory6, (void **)&f6) == S_OK && f6, "QI Factory6");
    if (!f3 || !f6) { if (f3) IUnknown_Release(f3); if (f6) IUnknown_Release(f6); return; }

    /* 4a. FontFaceReference::Equals -> r1->GetFontAxisValues(ov, oc) with oc=20 (>16) on guest heap */
    typedef HRESULT (WINAPI *fn_get_sys_fs)(void *, void **);
    typedef HRESULT (WINAPI *fn_fs_get_ref)(void *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_ref_get_file)(void *, void **);
    typedef HRESULT (WINAPI *fn_create_ref1)(void *, void *, UINT32, int, const DW_AXIS_VAL *, UINT32, void **);
    typedef BOOL (WINAPI *fn_ref_eq)(void *, void *);
    IUnknown *sys_fs = NULL;
    if (((fn_get_sys_fs)vslot(f3, 35))(f3, (void **)&sys_fs) == S_OK && sys_fs) {
        IUnknown *ref0 = NULL, *ff = NULL;
        if (((fn_fs_get_ref)vslot(sys_fs, 4))(sys_fs, 0, (void **)&ref0) == S_OK && ref0) {
            if (((fn_ref_get_file)vslot(ref0, 8))(ref0, (void **)&ff) == S_OK && ff) {
                DW_AXIS_VAL axes[20];
                for (int i = 0; i < 20; i++) { axes[i].axisTag = 0x74686777u; axes[i].value = 400.0f; }
                IUnknown *ref1 = NULL;
                if (((fn_create_ref1)vslot(f6, 48))(f6, ff, 0, 0, axes, 20, (void **)&ref1) == S_OK && ref1) {
                    MockFaceRef1 mfr = { mfr_vtbl, 1, 20, 0, 0 };
                    ((fn_ref_eq)vslot(ref1, 5))(ref1, &mfr);
                    CHECK(mfr.ov_calls == 1 && mfr.ov_guest_ok,
                          "SIB-H16CB2-18 FontFaceReference::Equals ov not on guest heap (calls=%d ok=%d)",
                          mfr.ov_calls, mfr.ov_guest_ok);
                    IUnknown_Release(ref1);
                }
                IUnknown_Release(ff);
            }
            IUnknown_Release(ref0);
        }
        IUnknown_Release(sys_fs);
    }

    /* 4b. read_localized_strings via CreateFontCollectionFromFontSet(customFontSet) */
    typedef HRESULT (WINAPI *fn_coll_from_fs)(void *, void *, void **);
    MockFaceRef1 mfr = { mfr_vtbl, 1, 0, 0, 1 };
    MockLocStrings mls = { mls_vtbl, 1, 0, 0, 1, 1 };
    MockFontSet mfs = { mfs_vtbl, 1, &mfr, &mls };
    IUnknown *coll = NULL;
    ((fn_coll_from_fs)vslot(f3, 37))(f3, &mfs, (void **)&coll);
    CHECK(mls.loc_calls > 0 && mls.loc_guest_ok && mls.str_calls > 0 && mls.str_guest_ok,
          "SIB-H16CB2-18 read_localized_strings lb/sb not on guest heap (lc=%d lo=%d sc=%d so=%d)",
          mls.loc_calls, mls.loc_guest_ok, mls.str_calls, mls.str_guest_ok);
    if (coll) IUnknown_Release(coll);

    /* 4c. FontFaceReference::GetFileSize & GetFileTime -> CreateStreamFromKey(key) on guest heap */
    {
        typedef HRESULT (WINAPI *fn_reg_ldr)(void *, void *);
        typedef HRESULT (WINAPI *fn_create_cff)(void *, const void *, UINT32, void *, void **);
        typedef HRESULT (WINAPI *fn_create_ref_ff)(void *, void *, UINT32, int, void **);
        typedef UINT64 (WINAPI *fn_get_fsize)(void *);
        typedef HRESULT (WINAPI *fn_get_ftime)(void *, FILETIME *);
        MockFileLoader ldr = { mfl_vtbl, 1, 0, 1 };
        if (((fn_reg_ldr)vslot(fac0, 13))(fac0, &ldr) == S_OK) {
            UINT32 k = 0x55667788u;
            IUnknown *ff = NULL, *fref = NULL;
            if (((fn_create_cff)vslot(fac0, 8))(fac0, &k, sizeof(k), &ldr, (void **)&ff) == S_OK && ff) {
                if (((fn_create_ref_ff)vslot(f3, 33))(f3, ff, 0, 0, (void **)&fref) == S_OK && fref) {
                    (void)((fn_get_fsize)vslot(fref, 10))(fref);
                    FILETIME ft = {};
                    (void)((fn_get_ftime)vslot(fref, 11))(fref, &ft);
                    CHECK(ldr.called == 2 && ldr.key_guest_ok,
                          "SIB-H16CB2-18 FontFaceReference::GetFileSize/GetFileTime key not on guest heap (called=%d ok=%d)",
                          ldr.called, ldr.key_guest_ok);
                    IUnknown_Release(fref);
                }
                IUnknown_Release(ff);
            }
            ((fn_reg_ldr)vslot(fac0, 14))(fac0, &ldr);
        }
    }

    IUnknown_Release(f6);
    IUnknown_Release(f3);
}

/* ---- 5. SIB-H16CB2-18: dwrite_layout.cpp guest-heap staging ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int draw_glyph_calls, draw_ul_calls, draw_st_calls;
    int all_guest_ok;
    int require_heap;
    int throw_on_glyph;
} MockRenderer;
static HRESULT WINAPI mr_qi(MockRenderer *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mr_ar(MockRenderer *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mr_rel(MockRenderer *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mr_nosnap(MockRenderer *t, void *c, BOOL *d) { (void)t; (void)c; *d = TRUE; return S_OK; }
static HRESULT WINAPI mr_xform(MockRenderer *t, void *c, void *m) { (void)t; (void)c; (void)m; return S_OK; }
static HRESULT WINAPI mr_ppd(MockRenderer *t, void *c, FLOAT *p) { (void)t; (void)c; *p = 1.0f; return S_OK; }
static int mr_ptr_ok(const MockRenderer *t, const void *p)
{
    return t->require_heap ? is_guest_vm_ptr(p) : is_guest_draw_ptr(p);
}
static HRESULT WINAPI mr_draw_glyph(MockRenderer *t, void *c, FLOAT x, FLOAT y, int m,
    const DW_GLYPH_RUN *run, const DW_GLYPH_RUN_DESC *desc, void *eff)
{
    (void)c; (void)x; (void)y; (void)m; (void)eff;
    t->draw_glyph_calls++;
    if (!mr_ptr_ok(t, run) || !mr_ptr_ok(t, desc)) t->all_guest_ok = 0;
    if (run->glyphIndices && !mr_ptr_ok(t, run->glyphIndices)) t->all_guest_ok = 0;
    if (run->glyphAdvances && !mr_ptr_ok(t, run->glyphAdvances)) t->all_guest_ok = 0;
    if (run->glyphOffsets && !mr_ptr_ok(t, run->glyphOffsets)) t->all_guest_ok = 0;
    if (desc->localeName && !mr_ptr_ok(t, desc->localeName)) t->all_guest_ok = 0;
    if (desc->string && !mr_ptr_ok(t, desc->string)) t->all_guest_ok = 0;
    if (desc->clusterMap && !mr_ptr_ok(t, desc->clusterMap)) t->all_guest_ok = 0;
    if (t->throw_on_glyph) RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mr_draw_ul(MockRenderer *t, void *c, FLOAT x, FLOAT y, const DW_UNDERLINE *u, void *eff)
{
    (void)c; (void)x; (void)y; (void)eff;
    t->draw_ul_calls++;
    if (!is_guest_draw_ptr(u) || (u->localeName && !is_guest_draw_ptr(u->localeName))) t->all_guest_ok = 0;
    return S_OK;
}
static HRESULT WINAPI mr_draw_st(MockRenderer *t, void *c, FLOAT x, FLOAT y, const DW_STRIKETHROUGH *s, void *eff)
{
    (void)c; (void)x; (void)y; (void)eff;
    t->draw_st_calls++;
    if (!is_guest_draw_ptr(s) || (s->localeName && !is_guest_draw_ptr(s->localeName))) t->all_guest_ok = 0;
    return S_OK;
}
static HRESULT WINAPI mr_draw_inl(MockRenderer *t, void *c, FLOAT x, FLOAT y, void *o, BOOL sw, BOOL rtl, void *eff)
{ (void)t; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rtl; (void)eff; return S_OK; }
static void *mr_vtbl[10] = {
    (void *)mr_qi, (void *)mr_ar, (void *)mr_rel,
    (void *)mr_nosnap, (void *)mr_xform, (void *)mr_ppd,
    (void *)mr_draw_glyph, (void *)mr_draw_ul, (void *)mr_draw_st, (void *)mr_draw_inl
};

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *sys_coll;
    int fam_ok, loc_ok, axes_ok;
    int fam_calls, loc_calls, axes_calls;
} MockFormat3;
static HRESULT WINAPI mfmt_qi(MockFormat3 *t, REFIID r, void **o)
{
    if (IsEqualGUID(r, &MY_IID_IDWriteTextFormat3)) { InterlockedIncrement(&t->refs); *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfmt_ar(MockFormat3 *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfmt_rel(MockFormat3 *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static int WINAPI mfmt_zero(MockFormat3 *t) { (void)t; return 0; }
static FLOAT WINAPI mfmt_tab(MockFormat3 *t) { (void)t; return 48.0f; }
static HRESULT WINAPI mfmt_trim(MockFormat3 *t, void *tr, void **s) { (void)t; memset(tr, 0, 12); *s = NULL; return S_OK; }
static HRESULT WINAPI mfmt_ls(MockFormat3 *t, int *m, FLOAT *sp, FLOAT *bl) { (void)t; *m = 0; *sp = 0; *bl = 0; return S_OK; }
static HRESULT WINAPI mfmt_coll(MockFormat3 *t, void **c) { IUnknown_AddRef(t->sys_coll); *c = t->sys_coll; return S_OK; }
static UINT32 WINAPI mfmt_flen(MockFormat3 *t) { (void)t; return 5; }
static HRESULT WINAPI mfmt_fname(MockFormat3 *t, WCHAR *b, UINT32 sz)
{
    t->fam_calls++;
    t->fam_ok = is_guest_vm_ptr(b);
    if (sz >= 6) memcpy(b, L"Arial", 6 * sizeof(WCHAR));
    return S_OK;
}
static int WINAPI mfmt_w(MockFormat3 *t) { (void)t; return 400; }
static int WINAPI mfmt_str(MockFormat3 *t) { (void)t; return 5; }
static FLOAT WINAPI mfmt_sz(MockFormat3 *t) { (void)t; return 14.0f; }
static UINT32 WINAPI mfmt_llen(MockFormat3 *t) { (void)t; return 5; }
static HRESULT WINAPI mfmt_lname(MockFormat3 *t, WCHAR *b, UINT32 sz)
{
    t->loc_calls++;
    t->loc_ok = is_guest_vm_ptr(b);
    if (sz >= 6) memcpy(b, L"en-us", 6 * sizeof(WCHAR));
    return S_OK;
}
static UINT32 WINAPI mfmt_acnt(MockFormat3 *t) { (void)t; return 1; }
static HRESULT WINAPI mfmt_avals(MockFormat3 *t, DW_AXIS_VAL *v, UINT32 n)
{
    t->axes_calls++;
    t->axes_ok = (n == 1 && is_guest_vm_ptr(v));
    if (n >= 1) { v[0].axisTag = 0x74686777u; v[0].value = 400.0f; }
    return S_OK;
}
static void *mfmt_vtbl[43] = {
    (void *)mfmt_qi, (void *)mfmt_ar, (void *)mfmt_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mfmt_zero, (void *)mfmt_zero, (void *)mfmt_zero, (void *)mfmt_zero,
    (void *)mfmt_zero, (void *)mfmt_tab, (void *)mfmt_trim, (void *)mfmt_ls,
    (void *)mfmt_coll, (void *)mfmt_flen, (void *)mfmt_fname,
    (void *)mfmt_w, (void *)mfmt_zero, (void *)mfmt_str, (void *)mfmt_sz,
    (void *)mfmt_llen, (void *)mfmt_lname,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mfmt_acnt, (void *)mfmt_avals, (void *)mfmt_zero, (void *)mcf_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    int called;
    int fam_ok;
    int src_text_ok;
    int src_loc_ok;
} MockCustFallback;
static HRESULT WINAPI mfb_qi(MockCustFallback *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfb_ar(MockCustFallback *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI mfb_rel(MockCustFallback *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mfb_map(MockCustFallback *t, void *src, UINT32 pos, UINT32 len, void *coll,
    const WCHAR *fam, int w, int st, int str, UINT32 *mlen, void **mfont, FLOAT *sc)
{
    (void)coll; (void)w; (void)st; (void)str;
    t->called++;
    if (fam && is_guest_vm_ptr(fam)) t->fam_ok = 1;
    typedef HRESULT (WINAPI *fn_get_txt)(void *, UINT32, const WCHAR **, UINT32 *);
    typedef HRESULT (WINAPI *fn_get_loc)(void *, UINT32, UINT32 *, const WCHAR **);
    const WCHAR *txt = NULL, *loc = NULL; UINT32 n = 0;
    if (((fn_get_txt)vslot(src, 3))(src, pos, &txt, &n) == S_OK && txt && is_guest_vm_ptr(txt))
        t->src_text_ok = 1;
    if (((fn_get_loc)vslot(src, 6))(src, pos, &n, &loc) == S_OK && loc && is_guest_vm_ptr(loc))
        t->src_loc_ok = 1;
    *mlen = len; *mfont = NULL; *sc = 1.0f;
    return S_OK;
}
static void *mfb_vtbl[4] = { (void *)mfb_qi, (void *)mfb_ar, (void *)mfb_rel, (void *)mfb_map };

typedef struct { IUnknown *tl; MockRenderer *mr; } DwDrawSehCtx;
static void call_dw_draw_seh(void *p)
{
    DwDrawSehCtx *c = (DwDrawSehCtx *)p;
    typedef HRESULT (WINAPI *fn_draw)(void *, void *, void *, FLOAT, FLOAT);
    ((fn_draw)vslot(c->tl, 58))(c->tl, NULL, c->mr, 0.0f, 0.0f);
}

static void test_dwrite_layout_staging(IUnknown *fac0)
{
    typedef HRESULT (WINAPI *fn_get_sys_coll)(void *, void **, BOOL);
    typedef HRESULT (WINAPI *fn_create_tf)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_create_lay)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);
    typedef HRESULT (WINAPI *fn_create_ell)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_set_ul)(void *, BOOL, DW_TEXT_RANGE);
    typedef HRESULT (WINAPI *fn_draw)(void *, void *, void *, FLOAT, FLOAT);
    typedef HRESULT (WINAPI *fn_inl_draw)(void *, void *, void *, FLOAT, FLOAT, BOOL, BOOL, void *);
    typedef HRESULT (WINAPI *fn_overhang)(void *, DW_OVERHANG *);
    typedef HRESULT (WINAPI *fn_set_opt)(void *, int);
    typedef HRESULT (WINAPI *fn_set_fb)(void *, void *);

    /* 5a. read_format / read_name with custom IDWriteTextFormat3 */
    IUnknown *sys_coll = NULL;
    CHECK(((fn_get_sys_coll)vslot(fac0, 3))(fac0, (void **)&sys_coll, FALSE) == S_OK && sys_coll, "GetSysColl");
    if (sys_coll) {
        MockFormat3 mfmt = { mfmt_vtbl, 1, sys_coll, 0, 0, 0, 0, 0, 0 };
        IUnknown *tl = NULL;
        HRESULT hr = ((fn_create_lay)vslot(fac0, 18))(fac0, L"Hi", 2, &mfmt, 200.0f, 100.0f, (void **)&tl);
        CHECK(hr == S_OK && tl, "CreateTextLayout(MockFormat3) hr=0x%08lX", (unsigned long)hr);
        CHECK(mfmt.fam_calls == 1 && mfmt.fam_ok && mfmt.loc_calls == 1 && mfmt.loc_ok &&
              mfmt.axes_calls == 1 && mfmt.axes_ok,
              "SIB-H16CB2-18 read_format/read_name not on guest heap (f=%d/%d l=%d/%d a=%d/%d)",
              mfmt.fam_calls, mfmt.fam_ok, mfmt.loc_calls, mfmt.loc_ok, mfmt.axes_calls, mfmt.axes_ok);
        if (tl) IUnknown_Release(tl);
        IUnknown_Release(sys_coll);
    }

    /* 5b. EllipsisSign::Draw & TextLayout::Draw (DrawGlyphRun, DrawUnderline, DrawStrikethrough) */
    IUnknown *tf = NULL;
    CHECK(((fn_create_tf)vslot(fac0, 15))(fac0, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", (void **)&tf) == S_OK && tf, "CreateTextFormat");
    if (tf) {
        IUnknown *ell = NULL;
        if (((fn_create_ell)vslot(fac0, 20))(fac0, tf, (void **)&ell) == S_OK && ell) {
            MockRenderer mr = { mr_vtbl, 1, 0, 0, 0, 1, 0, 0 };
            HRESULT hr = ((fn_inl_draw)vslot(ell, 3))(ell, NULL, &mr, 0.0f, 0.0f, FALSE, FALSE, NULL);
            CHECK(hr == S_OK && mr.draw_glyph_calls == 1 && mr.all_guest_ok,
                  "SIB-H16CB2-18 EllipsisSign::Draw not in guest VM (calls=%d ok=%d)",
                  mr.draw_glyph_calls, mr.all_guest_ok);
            IUnknown_Release(ell);
        }

        IUnknown *tl = NULL;
        if (((fn_create_lay)vslot(fac0, 18))(fac0, L"Hello", 5, tf, 300.0f, 100.0f, (void **)&tl) == S_OK && tl) {
            DW_TEXT_RANGE rng = { 0, 5 };
            ((fn_set_ul)vslot(tl, 36))(tl, TRUE, rng); /* SetUnderline */
            ((fn_set_ul)vslot(tl, 37))(tl, TRUE, rng); /* SetStrikethrough */
            MockRenderer mr = { mr_vtbl, 1, 0, 0, 0, 1, 0, 0 };
            HRESULT hr = ((fn_draw)vslot(tl, 58))(tl, NULL, &mr, 0.0f, 0.0f);
            CHECK(hr == S_OK && mr.draw_glyph_calls > 0 && mr.draw_ul_calls > 0 && mr.draw_st_calls > 0 && mr.all_guest_ok,
                  "SIB-H16CB2-18 TextLayout::Draw not in guest VM (g=%d u=%d s=%d ok=%d)",
                  mr.draw_glyph_calls, mr.draw_ul_calls, mr.draw_st_calls, mr.all_guest_ok);
            IUnknown_Release(tl);
        }

        /* 5b-heap. TextLayout::Draw > 1024-byte run forces DrawGuestBuf tt_heap_alloc overflow + SEH unwind */
        {
            WCHAR big[161];
            for (int i = 0; i < 160; i++) big[i] = (WCHAR)(L'A' + (i % 26));
            big[160] = 0;
            IUnknown *tl_big = NULL;
            if (((fn_create_lay)vslot(fac0, 18))(fac0, big, 160, tf, 10000.0f, 100.0f, (void **)&tl_big) == S_OK && tl_big) {
                MockRenderer mr = { mr_vtbl, 1, 0, 0, 0, 1, 1 /* require_heap */, 0 };
                HRESULT hr = ((fn_draw)vslot(tl_big, 58))(tl_big, NULL, &mr, 0.0f, 0.0f);
                CHECK(hr == S_OK && mr.draw_glyph_calls > 0 && mr.all_guest_ok,
                      "SIB-H16CB2-18 TextLayout::Draw >1024B overflow not on guest heap (calls=%d ok=%d)",
                      mr.draw_glyph_calls, mr.all_guest_ok);

                mr.draw_glyph_calls = 0; mr.all_guest_ok = 1; mr.throw_on_glyph = 1;
                DwDrawSehCtx dctx = { tl_big, &mr };
                struct seh_node sn = { seh_take_custom, 0 };
                int caught = seh_call(call_dw_draw_seh, &dctx, &sn);
                CHECK(caught && sn.code == CUSTOM_SEH_CODE && mr.all_guest_ok,
                      "SIB-H16CB2-18 TextLayout::Draw >1024B SEH unwind caught=%d ok=%d", caught, mr.all_guest_ok);
                mr.throw_on_glyph = 0;
                mr.draw_glyph_calls = 0; mr.all_guest_ok = 1;
                hr = ((fn_draw)vslot(tl_big, 58))(tl_big, NULL, &mr, 0.0f, 0.0f);
                CHECK(hr == S_OK && mr.draw_glyph_calls > 0 && mr.all_guest_ok,
                      "SIB-H16CB2-18 TextLayout::Draw post-SEH redraw hr=0x%08lX ok=%d",
                      (unsigned long)hr, mr.all_guest_ok);
                IUnknown_Release(tl_big);
            }
        }

        /* 5c. Custom FontFallback (MapCharacters baseFamilyName & Analysis source text/locale) */
        IUnknown *tf1 = NULL;
        if (IUnknown_QueryInterface(tf, &MY_IID_IDWriteTextFormat1, (void **)&tf1) == S_OK && tf1) {
            MockCustFallback mfb = { mfb_vtbl, 1, 0, 0, 0, 0 };
            ((fn_set_fb)vslot(tf1, 34))(tf1, &mfb);
            IUnknown *tl2 = NULL;
            /* U+E001 Private Use character triggers font fallback */
            static const WCHAR pua[2] = { 0xE001, 0 };
            if (((fn_create_lay)vslot(fac0, 18))(fac0, pua, 1, tf, 300.0f, 100.0f, (void **)&tl2) == S_OK && tl2) {
                DW_OVERHANG ov = {};
                ((fn_overhang)vslot(tl2, 61))(tl2, &ov);
                CHECK(mfb.called > 0 && mfb.fam_ok && mfb.src_text_ok && mfb.src_loc_ok,
                      "SIB-H16CB2-18 Layout MapCharacters not on guest heap (c=%d fam=%d txt=%d loc=%d)",
                      mfb.called, mfb.fam_ok, mfb.src_text_ok, mfb.src_loc_ok);
                IUnknown_Release(tl2);
            }
            ((fn_set_fb)vslot(tf1, 34))(tf1, NULL);
            IUnknown_Release(tf1);
        }
        IUnknown_Release(tf);
    }

    /* 5d. Custom FontCollection/FontFace in TextLayout -> FindFamilyName & GetDesignGlyphMetrics
     * (ink_text + optical edge_bearings) */
    MockCustFace face = { mcf2_vtbl, 1, 0, 1, 1, 0, 1, 1 };
    MockCustFont font = { mfont_vtbl, 1, &face };
    MockCustFam fam = { mfam_vtbl, 1, &font };
    MockCustColl coll = { mcoll_vtbl, 1, &fam, 0, 1 };
    IUnknown *tfc = NULL;
    if (((fn_create_tf)vslot(fac0, 15))(fac0, L"CustomFam", &coll, 400, 0, 5, 16.0f, L"en-us", (void **)&tfc) == S_OK && tfc) {
        IUnknown *tfc1 = NULL;
        if (IUnknown_QueryInterface(tfc, &MY_IID_IDWriteTextFormat1, (void **)&tfc1) == S_OK && tfc1) {
            ((fn_set_opt)vslot(tfc1, 32))(tfc1, 1 /* NO_SIDE_BEARINGS */);
            IUnknown_Release(tfc1);
        }
        IUnknown *tl = NULL;
        if (((fn_create_lay)vslot(fac0, 18))(fac0, L"AB", 2, tfc, 300.0f, 100.0f, (void **)&tl) == S_OK && tl) {
            typedef HRESULT (WINAPI *fn_set_mw)(void *, FLOAT);
            typedef HRESULT (WINAPI *fn_get_m)(void *, void *);
            /* First analyze() triggers dwrite_text.cpp::GetGlyphPlacements (outside our allowlist) + edge_bearings */
            char tm_buf[64];
            ((fn_get_m)vslot(tl, 60))(tl, tm_buf);
            CHECK(coll.find_calls > 0 && coll.fam_name_guest_ok,
                  "SIB-H16CB2-18 Layout find_font not on guest heap (calls=%d ok=%d)",
                  coll.find_calls, coll.fam_name_guest_ok);
            /* Now verify dwrite_layout.cpp::edge_bearings (relayout via SetMaxWidth) + ink_text (GetOverhangMetrics) */
            face.gmetrics_calls = 0; face.gm_in_guest_ok = 1; face.gm_out_guest_ok = 1;
            ((fn_set_mw)vslot(tl, 28))(tl, 250.0f);
            DW_OVERHANG ov = {};
            ((fn_overhang)vslot(tl, 61))(tl, &ov);
            CHECK(face.gmetrics_calls >= 3 && face.gm_in_guest_ok && face.gm_out_guest_ok,
                  "SIB-H16CB2-18 Layout edge_bearings/ink_text GetDesignGlyphMetrics not on guest heap (calls=%d in=%d out=%d)",
                  face.gmetrics_calls, face.gm_in_guest_ok, face.gm_out_guest_ok);
            IUnknown_Release(tl);
        }
        IUnknown_Release(tfc);
    }
}

/* ================================================================== DirectML (H16O-1 + SIB-H16CB-3) */
static const GUID MY_IID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID MY_IID_IDMLDevice = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID MY_IID_IDMLOperator = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID MY_IID_IDMLCompiledOperator = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4 } };
static const GUID MY_IID_IDMLOperatorInitializer = { 0x427c1113, 0x435c, 0x469c, { 0x86, 0x76, 0x4d, 0x5d, 0xd0, 0x72, 0xf8, 0x13 } };
static const GUID MY_IID_IDMLBindingTable = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };
static const GUID MY_IID_IDMLCommandRecorder = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53 } };
static const GUID MY_PRIV_GUID = { 0xaabbccdd, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33, 0x44 } };

typedef struct { UINT32 Type; const void *Desc; } DML_TENSOR_DESC_T;
typedef struct {
    UINT32 DataType, Flags, DimensionCount;
    const UINT32 *Sizes; const UINT32 *Strides;
    UINT64 TotalTensorSizeInBytes; UINT32 GuaranteedBaseOffsetAlignment;
} __attribute__((aligned(8))) DML_BUF_TENSOR_DESC_T;
typedef struct { const DML_TENSOR_DESC_T *InputTensor; const DML_TENSOR_DESC_T *OutputTensor; const void *ScaleBias; } DML_IDENT_DESC_T;
typedef struct { UINT32 Type; const void *Desc; } DML_OP_DESC_T;
typedef struct { UINT32 Type; const void *Desc; } DML_BIND_DESC_T;
typedef struct { void *Buffer; UINT64 Offset; UINT64 SizeInBytes; } __attribute__((aligned(8))) DML_BUF_BIND_T;

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *drop_target;  /* if non-NULL, Release() this during AddRef or QI */
    int drop_on_qi;
    int throw_on_addref;
    void *unmap_on_addref;  /* if non-NULL, VirtualFree this during AddRef */
    int corrupt_vtbl_on_map;
} MockDmlObj;

static HRESULT WINAPI mdml_qi(MockDmlObj *t, REFIID r, void **o)
{
    if (t->drop_on_qi && t->drop_target) {
        IUnknown *d = t->drop_target;
        t->drop_target = NULL;
        IUnknown_Release(d);
    }
    if (IsEqualGUID(r, &MY_IID_ID3D12Device)) {
        InterlockedIncrement(&t->refs);
        *o = t;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdml_ar(MockDmlObj *t)
{
    if (t->unmap_on_addref) {
        void *p = t->unmap_on_addref;
        t->unmap_on_addref = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    if (t->drop_target && !t->drop_on_qi) {
        IUnknown *d = t->drop_target;
        t->drop_target = NULL;
        IUnknown_Release(d);
    }
    if (t->throw_on_addref) RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI mdml_rel(MockDmlObj *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI mdml_map(MockDmlObj *t, UINT32 sub, const void *rng, void **pp)
{
    (void)sub; (void)rng;
    if (t->corrupt_vtbl_on_map) {
        t->vtbl = (void **)(uintptr_t)0x1000;
        *pp = (void *)(uintptr_t)0x2000; /* unreadable -> triggers Unmap rollback */
        return S_OK;
    }
    *pp = NULL;
    return E_FAIL;
}
static void WINAPI mdml_unmap(MockDmlObj *t, UINT32 sub, const void *rng) { (void)t; (void)sub; (void)rng; }
static void *mdml_vtbl[10] = {
    (void *)mdml_qi, (void *)mdml_ar, (void *)mdml_rel,
    (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub, (void *)mcf_stub,
    (void *)mdml_map, (void *)mdml_unmap
};

typedef struct { IUnknown *bt; const DML_BIND_DESC_T *descs; UINT32 count; } BindSehCtx;
static void call_bind_inputs_seh(void *p)
{
    BindSehCtx *c = (BindSehCtx *)p;
    typedef void (WINAPI *fn_bind)(void *, UINT32, const DML_BIND_DESC_T *);
    ((fn_bind)vslot(c->bt, 8))(c->bt, c->count, c->descs);
}

static void test_directml_fixes(void)
{
    HMODULE hm = LoadLibraryA("DirectML.dll");
    CHECK(hm != NULL, "LoadLibrary(DirectML.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_dml_create)(void *, UINT32, REFIID, void **);
    fn_dml_create pCreate = (fn_dml_create)(void *)GetProcAddress(hm, "DMLCreateDevice");
    CHECK(pCreate != NULL, "DMLCreateDevice export");
    if (!pCreate) return;

    typedef HRESULT (WINAPI *fn_get_pd)(void *, REFGUID, UINT32 *, void *);
    typedef HRESULT (WINAPI *fn_set_pdi)(void *, REFGUID, const void *);
    typedef HRESULT (WINAPI *fn_create_op)(void *, const DML_OP_DESC_T *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_compile_op)(void *, void *, UINT32, REFIID, void **);
    typedef HRESULT (WINAPI *fn_create_init)(void *, UINT32, void *const *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_create_rec)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_create_bt)(void *, const void *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_get_parent)(void *, REFIID, void **);
    typedef void (WINAPI *fn_bind_many)(void *, UINT32, const DML_BIND_DESC_T *);
    typedef void (WINAPI *fn_bind_one)(void *, const DML_BIND_DESC_T *);
    typedef void (WINAPI *fn_dispatch)(void *, void *, void *, void *);

    MockDmlObj d12 = { mdml_vtbl, 1, NULL, 0, 0, NULL, 0 };
    IUnknown *dev = NULL;
    CHECK(pCreate(&d12, 0, &MY_IID_IDMLDevice, (void **)&dev) == S_OK && dev, "DMLCreateDevice");
    if (!dev) return;

    UINT32 sizes[1] = { 4 };
    DML_BUF_TENSOR_DESC_T btd = { 1 /* FLOAT32 */, 0, 1, sizes, NULL, 16, 0 };
    DML_TENSOR_DESC_T td = { 1 /* BUFFER */, &btd };
    DML_IDENT_DESC_T idd = { &td, &td, NULL };
    DML_OP_DESC_T opd = { 1 /* ELEMENT_WISE_IDENTITY */, &idd };

    /* 3a. SetPrivateDataInterface SelfPin UAF on all 6 DirectML COM classes */
    for (int cls = 0; cls < 6; cls++) {
        IUnknown *obj = NULL;
        IUnknown *op_tmp = NULL, *co_tmp = NULL;
        if (cls == 0) {
            CHECK(pCreate(&d12, 0, &MY_IID_IDMLDevice, (void **)&obj) == S_OK, "create cls 0");
        } else if (cls == 1) {
            CHECK(((fn_create_op)vslot(dev, 8))(dev, &opd, &MY_IID_IDMLOperator, (void **)&obj) == S_OK, "create cls 1");
        } else if (cls == 2) {
            ((fn_create_op)vslot(dev, 8))(dev, &opd, &MY_IID_IDMLOperator, (void **)&op_tmp);
            CHECK(op_tmp && ((fn_compile_op)vslot(dev, 9))(dev, op_tmp, 0, &MY_IID_IDMLCompiledOperator, (void **)&obj) == S_OK, "create cls 2");
        } else if (cls == 3) {
            CHECK(((fn_create_init)vslot(dev, 10))(dev, 0, NULL, &MY_IID_IDMLOperatorInitializer, (void **)&obj) == S_OK, "create cls 3");
        } else if (cls == 4) {
            CHECK(((fn_create_bt)vslot(dev, 12))(dev, NULL, &MY_IID_IDMLBindingTable, (void **)&obj) == S_OK, "create cls 4");
        } else {
            CHECK(((fn_create_rec)vslot(dev, 11))(dev, &MY_IID_IDMLCommandRecorder, (void **)&obj) == S_OK, "create cls 5");
        }
        if (op_tmp) IUnknown_Release(op_tmp);
        if (co_tmp) IUnknown_Release(co_tmp);
        if (obj) {
            MockDmlObj priv = { mdml_vtbl, 1, obj, 0, 0, NULL, 0 };
            /* AddRef releases caller's last ref to obj; SelfPin must keep obj alive through lock/store/drop */
            HRESULT hr = ((fn_set_pdi)vslot(obj, 5))(obj, &MY_PRIV_GUID, &priv);
            CHECK(hr == S_OK && priv.refs == 1,
                  "H16O-1 SetPrivateDataInterface SelfPin cls=%d hr=0x%08lX priv.refs=%ld",
                  cls, (unsigned long)hr, (long)priv.refs);
        }
    }

    /* 3b. DmlBindingTable::Bind{Inputs,Outputs,TemporaryResource,PersistentResource} SelfPin */
    for (int kind = 0; kind < 4; kind++) {
        IUnknown *bt = NULL;
        CHECK(((fn_create_bt)vslot(dev, 12))(dev, NULL, &MY_IID_IDMLBindingTable, (void **)&bt) == S_OK && bt, "create bt");
        if (bt) {
            MockDmlObj buf = { mdml_vtbl, 1, bt, 0, 0, NULL, 0 };
            DML_BUF_BIND_T bb = { &buf, 0, 16 };
            DML_BIND_DESC_T bd = { 1 /* BUFFER */, &bb };
            if (kind == 0) ((fn_bind_many)vslot(bt, 8))(bt, 1, &bd);
            else if (kind == 1) ((fn_bind_many)vslot(bt, 9))(bt, 1, &bd);
            else if (kind == 2) ((fn_bind_one)vslot(bt, 10))(bt, &bd);
            else ((fn_bind_one)vslot(bt, 11))(bt, &bd);
            CHECK(buf.refs == 1, "H16O-1 Bind kind=%d SelfPin/release buf.refs=%ld", kind, (long)buf.refs);
        }
    }

    /* 3c. parse_bindings SEH unwind must release previously retained slot[0] */
    {
        IUnknown *bt = NULL;
        CHECK(((fn_create_bt)vslot(dev, 12))(dev, NULL, &MY_IID_IDMLBindingTable, (void **)&bt) == S_OK && bt, "create bt seh");
        if (bt) {
            MockDmlObj b0 = { mdml_vtbl, 1, NULL, 0, 0, NULL, 0 };
            MockDmlObj b1 = { mdml_vtbl, 1, NULL, 0, 1 /* throw */, NULL, 0 };
            DML_BUF_BIND_T bb[2] = { { &b0, 0, 16 }, { &b1, 0, 16 } };
            DML_BIND_DESC_T bd[2] = { { 1, &bb[0] }, { 1, &bb[1] } };
            BindSehCtx ctx = { bt, bd, 2 };
            struct seh_node sn = { seh_take_custom, 0 };
            int caught = seh_call(call_bind_inputs_seh, &ctx, &sn);
            CHECK(caught && sn.code == CUSTOM_SEH_CODE && b0.refs == 1,
                  "H16O-1 parse_bindings SEH leak caught=%d b0.refs=%ld (want 1)", caught, (long)b0.refs);
            IUnknown_Release(bt);
        }
    }

    /* 3d. DmlDevice::GetParentDevice SelfPin */
    {
        MockDmlObj d12_2 = { mdml_vtbl, 1, NULL, 1 /* drop_on_qi */, 0, NULL, 0 };
        IUnknown *dev2 = NULL;
        CHECK(pCreate(&d12_2, 0, &MY_IID_IDMLDevice, (void **)&dev2) == S_OK && dev2, "DMLCreateDevice2");
        if (dev2) {
            d12_2.drop_target = dev2;
            IUnknown *parent = NULL;
            HRESULT hr = ((fn_get_parent)vslot(dev2, 16))(dev2, &MY_IID_ID3D12Device, (void **)&parent);
            CHECK(hr == S_OK && parent == (IUnknown *)&d12_2, "H16O-1 GetParentDevice SelfPin hr=0x%08lX", (unsigned long)hr);
            if (parent) IUnknown_Release(parent);
            CHECK(d12_2.refs == 1, "H16O-1 GetParentDevice final refs=%ld", (long)d12_2.refs);
        }
    }

    /* 3e. PrivateDataStore::get post-AppCall unmap rollback + com_addref_safe failure */
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc page");
        if (page) {
            MockDmlObj priv = { mdml_vtbl, 1, NULL, 0, 0, NULL, 0 };
            CHECK(((fn_set_pdi)vslot(dev, 5))(dev, &MY_PRIV_GUID, &priv) == S_OK && priv.refs == 2, "set priv");
            priv.unmap_on_addref = page;
            UINT32 sz = sizeof(void *);
            HRESULT hr = ((fn_get_pd)vslot(dev, 3))(dev, &MY_PRIV_GUID, &sz, page);
            CHECK(hr == E_POINTER && priv.refs == 2,
                  "H16O-1 PrivateDataStore::get post-AppCall unmap hr=0x%08lX refs=%ld (want E_POINTER, 2)",
                  (unsigned long)hr, (long)priv.refs);
            /* Corrupt vtable of stored priv -> com_addref_safe must fail cleanly */
            void **saved_vtbl = priv.vtbl;
            priv.vtbl = (void **)(uintptr_t)0x1000;
            void *outp = (void *)(uintptr_t)0xDEAD;
            sz = sizeof(void *);
            hr = ((fn_get_pd)vslot(dev, 3))(dev, &MY_PRIV_GUID, &sz, &outp);
            CHECK(FAILED(hr), "H16O-1 PrivateDataStore::get bad vtable expected fail got 0x%08lX", (unsigned long)hr);
            priv.vtbl = saved_vtbl;
            ((fn_set_pdi)vslot(dev, 5))(dev, &MY_PRIV_GUID, NULL);
            CHECK(priv.refs == 1, "priv cleanup refs=%ld", (long)priv.refs);
        }
    }

    /* 3f. map_binding post-Map vtable corruption before Unmap must not crash host */
    {
        IUnknown *op = NULL, *co = NULL, *bt = NULL, *rec = NULL;
        ((fn_create_op)vslot(dev, 8))(dev, &opd, &MY_IID_IDMLOperator, (void **)&op);
        if (op) ((fn_compile_op)vslot(dev, 9))(dev, op, 0, &MY_IID_IDMLCompiledOperator, (void **)&co);
        ((fn_create_bt)vslot(dev, 12))(dev, NULL, &MY_IID_IDMLBindingTable, (void **)&bt);
        ((fn_create_rec)vslot(dev, 11))(dev, &MY_IID_IDMLCommandRecorder, (void **)&rec);
        if (co && bt && rec) {
            MockDmlObj bad_res = { mdml_vtbl, 1, NULL, 0, 0, NULL, 1 /* corrupt_vtbl_on_map */ };
            DML_BUF_BIND_T bb = { &bad_res, 0, 16 };
            DML_BIND_DESC_T bd = { 1, &bb };
            ((fn_bind_many)vslot(bt, 8))(bt, 1, &bd);
            MockDmlObj cmdlist = { mdml_vtbl, 1, NULL, 0, 0, NULL, 0 };
            ((fn_dispatch)vslot(rec, 8))(rec, &cmdlist, co, bt);
            bad_res.vtbl = mdml_vtbl; /* restore for Release */
            ((fn_bind_many)vslot(bt, 8))(bt, 0, NULL);
            CHECK(bad_res.refs == 1, "H16O-1 map_binding post-Map corrupt vtable survived refs=%ld", (long)bad_res.refs);
        }
        if (rec) IUnknown_Release(rec);
        if (bt) IUnknown_Release(bt);
        if (co) IUnknown_Release(co);
        if (op) IUnknown_Release(op);
    }

    IUnknown_Release(dev);
    CHECK(d12.refs == 1, "DirectML final d12.refs=%ld", (long)d12.refs);
}

/* ================================================================== GDI+ (SIB-H16HC-2) */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef struct { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GP_ENC_PARAM;
typedef struct { UINT Count; GP_ENC_PARAM Parameter[1]; } GP_ENC_PARAMS;
typedef int (WINAPI *fn_gp_dispose)(void *);
typedef int (WINAPI *fn_gp_save_add)(void *, const void *);

static const GUID GP_CLSID_PNG  = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID GP_CLSID_TIFF = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID GP_ENC_SAVEFLAG = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };

typedef struct {
    void **vtbl;
    LONG refs;
    BYTE *buf;
    ULONG size, pos, cap;
    fn_gp_dispose dispose_fn;
    void *dispose_bmp1;
    void *dispose_bmp2;
    int dispose_rc1;
    int dispose_rc2;
    int dispose_called;
    int throw_on_write;
    int throw_on_release;
    int (WINAPI *reent_save_fn)(void *, void *, const GUID *, const void *);
    void *reent_bmp;
    void *reent_stm;
    const void *reent_params;
} HostileGpStream;

static HRESULT WINAPI hgs_qi(HostileGpStream *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hgs_ar(HostileGpStream *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI hgs_rel(HostileGpStream *t)
{
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (t->reent_save_fn && t->reent_bmp && t->reent_stm) {
        int (WINAPI *fn)(void *, void *, const GUID *, const void *) = t->reent_save_fn;
        void *bmp = t->reent_bmp, *stm = t->reent_stm;
        const void *p = t->reent_params;
        t->reent_save_fn = NULL;
        fn(bmp, stm, &GP_CLSID_TIFF, p);
    }
    if (t->throw_on_release) {
        t->throw_on_release = 0;
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI hgs_read(HostileGpStream *t, void *pv, ULONG cb, ULONG *rd)
{
    ULONG avail = t->pos < t->size ? t->size - t->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, t->buf + t->pos, n);
    t->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI hgs_write(HostileGpStream *t, const void *pv, ULONG cb, ULONG *wr)
{
    if (t->throw_on_write) {
        t->throw_on_write = 0;
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    if (!t->dispose_called && t->dispose_fn && t->dispose_bmp1) {
        t->dispose_called = 1;
        t->dispose_rc1 = t->dispose_fn(t->dispose_bmp1);
        if (t->dispose_bmp2) t->dispose_rc2 = t->dispose_fn(t->dispose_bmp2);
    }
    if (t->pos + cb > t->cap) {
        ULONG ncap = (t->pos + cb + 4095) & ~4095u;
        BYTE *nb = (BYTE *)realloc(t->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        t->buf = nb; t->cap = ncap;
    }
    if (cb) memcpy(t->buf + t->pos, pv, cb);
    t->pos += cb;
    if (t->pos > t->size) t->size = t->pos;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI hgs_seek(HostileGpStream *t, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    LONGLONG p = (origin == 0) ? move.QuadPart : (origin == 1 ? (LONGLONG)t->pos + move.QuadPart : (LONGLONG)t->size + move.QuadPart);
    if (p < 0) return STG_E_INVALIDFUNCTION;
    t->pos = (ULONG)p;
    if (np) np->QuadPart = t->pos;
    return S_OK;
}
static HRESULT WINAPI hgs_stat(HostileGpStream *t, STATSTG *st, DWORD flags)
{ (void)flags; memset(st, 0, sizeof(*st)); st->type = STGTY_STREAM; st->cbSize.QuadPart = t->size; return S_OK; }
static HRESULT WINAPI hgs_ok(HostileGpStream *t) { (void)t; return S_OK; }
static void *hgs_vtbl[14] = {
    (void *)hgs_qi, (void *)hgs_ar, (void *)hgs_rel,
    (void *)hgs_read, (void *)hgs_write, (void *)hgs_seek,
    (void *)hgs_ok, (void *)hgs_ok, (void *)hgs_ok, (void *)hgs_ok,
    (void *)hgs_ok, (void *)hgs_ok, (void *)hgs_stat, (void *)hgs_ok
};

typedef struct {
    int (WINAPI *save_fn)(void *, void *, const GUID *, const void *);
    void *bmp;
    void *stm;
} GpSehCtx;
static void call_gp_save_seh(void *p)
{
    GpSehCtx *c = (GpSehCtx *)p;
    c->save_fn(c->bmp, c->stm, &GP_CLSID_PNG, NULL);
}

typedef struct {
    fn_gp_dispose dispose_fn;
    void *bmp;
} GpDisposeSehCtx;
static void call_gp_dispose_seh(void *p)
{
    GpDisposeSehCtx *c = (GpDisposeSehCtx *)p;
    c->dispose_fn(c->bmp);
}

static void test_gdiplus_busy_uaf(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary gdiplus");
    if (!gp) return;

    typedef int (WINAPI *fn_startup)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *fn_shutdown)(ULONG_PTR);
    typedef int (WINAPI *fn_create_bm)(int, int, int, int, void *, void **);
    typedef int (WINAPI *fn_create_bm_stm)(void *, void **);
    typedef int (WINAPI *fn_save_stream)(void *, void *, const GUID *, const void *);
    typedef int (WINAPI *fn_save_add_img)(void *, void *, const void *);

    fn_startup GdiplusStartup = (fn_startup)(void *)GetProcAddress(gp, "GdiplusStartup");
    fn_shutdown GdiplusShutdown = (fn_shutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    fn_create_bm GdipCreateBitmapFromScan0 = (fn_create_bm)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    fn_create_bm_stm GdipCreateBitmapFromStream = (fn_create_bm_stm)(void *)GetProcAddress(gp, "GdipCreateBitmapFromStream");
    fn_save_stream GdipSaveImageToStream = (fn_save_stream)(void *)GetProcAddress(gp, "GdipSaveImageToStream");
    fn_save_add_img GdipSaveAddImage = (fn_save_add_img)(void *)GetProcAddress(gp, "GdipSaveAddImage");
    fn_gp_save_add GdipSaveAdd = (fn_gp_save_add)(void *)GetProcAddress(gp, "GdipSaveAdd");
    fn_gp_dispose GdipDisposeImage = (fn_gp_dispose)(void *)GetProcAddress(gp, "GdipDisposeImage");

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(GdiplusStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* 4a. Single-frame PNG: IStream::Write attempts re-entrant GdipDisposeImage -> ObjectBusy (4) */
    void *bmp = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp) == 0 && bmp, "CreateBitmap 1");
    if (bmp) {
        HostileGpStream hs = { hgs_vtbl, 1, NULL, 0, 0, 0, GdipDisposeImage, bmp, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        int st = GdipSaveImageToStream(bmp, &hs, &GP_CLSID_PNG, NULL);
        CHECK(st == 0 && hs.dispose_called && hs.dispose_rc1 == 4 /* ObjectBusy */,
              "SIB-H16HC-2 PNG save re-entrant Dispose st=%d called=%d rc=%d (want 0,1,4)",
              st, hs.dispose_called, hs.dispose_rc1);
        /* After save returns, busy must be 0 so Dispose succeeds with Ok (0) */
        CHECK(GdipDisposeImage(bmp) == 0, "SIB-H16HC-2 post-save DisposeImage expected Ok");
        free(hs.buf);
    }

    /* 4b. Multi-frame TIFF: GdipSaveImageToStream + GdipSaveAddImage + GdipSaveAdd(Flush) */
    BYTE *mf_tiff_bytes = NULL;
    ULONG mf_tiff_len = 0;
    void *bmp1 = NULL, *bmp2 = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp1) == 0 && bmp1, "CreateBitmap mf1");
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp2) == 0 && bmp2, "CreateBitmap mf2");
    if (bmp1 && bmp2) {
        ULONG val_mf = 18 /* MultiFrame */, val_pg = 23 /* FrameDimPage */, val_fl = 20 /* Flush */;
        GP_ENC_PARAMS p_mf = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_mf } } };
        GP_ENC_PARAMS p_pg = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_pg } } };
        GP_ENC_PARAMS p_fl = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_fl } } };

        HostileGpStream hs = { hgs_vtbl, 1, NULL, 0, 0, 0, GdipDisposeImage, bmp1, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        int st = GdipSaveImageToStream(bmp1, &hs, &GP_CLSID_TIFF, &p_mf);
        CHECK(st == 0, "TIFF MultiFrame start st=%d", st);

        /* Frame 2: try to dispose BOTH bmp1 and bmp2 inside IStream::Write */
        hs.dispose_called = 0; hs.dispose_bmp1 = bmp1; hs.dispose_bmp2 = bmp2;
        hs.dispose_rc1 = -1; hs.dispose_rc2 = -1;
        st = GdipSaveAddImage(bmp1, bmp2, &p_pg);
        CHECK(st == 0, "TIFF SaveAddImage st=%d", st);
        if (hs.dispose_called) {
            CHECK(hs.dispose_rc1 == 4 && hs.dispose_rc2 == 4,
                  "SIB-H16HC-2 SaveAddImage re-entrant Dispose rc1=%d rc2=%d (want 4,4)",
                  hs.dispose_rc1, hs.dispose_rc2);
        }

        /* Flush: try to dispose bmp1 inside IStream::Write */
        hs.dispose_called = 0; hs.dispose_bmp1 = bmp1; hs.dispose_bmp2 = NULL;
        hs.dispose_rc1 = -1;
        st = GdipSaveAdd(bmp1, &p_fl);
        CHECK(st == 0 && hs.dispose_called && hs.dispose_rc1 == 4 /* ObjectBusy */,
              "SIB-H16HC-2 SaveAdd(Flush) re-entrant Dispose st=%d called=%d rc=%d (want 0,1,4)",
              st, hs.dispose_called, hs.dispose_rc1);
        CHECK(hs.refs == 1, "SIB-H16HC-2 TIFF stream refs=%ld (want 1)", (long)hs.refs);

        CHECK(GdipDisposeImage(bmp1) == 0, "post-flush Dispose bmp1");
        CHECK(GdipDisposeImage(bmp2) == 0, "post-flush Dispose bmp2");
        mf_tiff_bytes = hs.buf;
        mf_tiff_len = hs.size;
    }

    /* 4c. SEH unwind inside IStream::Write must unpin busy so Dispose succeeds afterwards */
    void *bmp3 = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp3) == 0 && bmp3, "CreateBitmap seh");
    if (bmp3) {
        HostileGpStream hs = { hgs_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, NULL, -1, -1, 0, 1 /* throw */, 0, NULL, NULL, NULL, NULL };
        GpSehCtx ctx = { GdipSaveImageToStream, bmp3, &hs };
        struct seh_node sn = { seh_take_custom, 0 };
        int caught = seh_call(call_gp_save_seh, &ctx, &sn);
        CHECK(caught && sn.code == CUSTOM_SEH_CODE, "SIB-H16HC-2 SEH triggered caught=%d", caught);
        CHECK(GdipDisposeImage(bmp3) == 0, "SIB-H16HC-2 post-SEH DisposeImage expected Ok (busy unpinned)");
        free(hs.buf);
    }

    /* 4d. Multi-frame encode() re-entrant replacement inside s0->Release() must not leak inner session */
    void *bmp4 = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A, NULL, &bmp4) == 0 && bmp4, "CreateBitmap mf-reent");
    if (bmp4) {
        ULONG val_mf = 18, val_fl = 20;
        GP_ENC_PARAMS p_mf = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_mf } } };
        GP_ENC_PARAMS p_fl = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_fl } } };
        HostileGpStream s0 = { hgs_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        HostileGpStream s_inner = { hgs_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        HostileGpStream s_outer = { hgs_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        CHECK(GdipSaveImageToStream(bmp4, &s0, &GP_CLSID_TIFF, &p_mf) == 0, "mf-reent start s0");
        /* When s0 is released during s_outer's encode(), re-entrantly start multi-frame save on s_inner */
        s0.reent_save_fn = GdipSaveImageToStream;
        s0.reent_bmp = bmp4;
        s0.reent_stm = &s_inner;
        s0.reent_params = &p_mf;
        CHECK(GdipSaveImageToStream(bmp4, &s_outer, &GP_CLSID_TIFF, &p_mf) == 0, "mf-reent start s_outer");
        CHECK(GdipSaveAdd(bmp4, &p_fl) == 0, "mf-reent flush");
        CHECK(GdipDisposeImage(bmp4) == 0, "mf-reent dispose");
        CHECK(s0.refs == 1 && s_inner.refs == 1 && s_outer.refs == 1,
              "SIB-H16HC-2 re-entrant multi-frame swap leaked stream (s0=%ld inner=%ld outer=%ld)",
              (long)s0.refs, (long)s_inner.refs, (long)s_outer.refs);
        free(s0.buf); free(s_inner.buf); free(s_outer.buf);
    }

    /* 4e. ~GpBitmap() SEH unwind inside dec->Release() must still release enc & enc_stream */
    if (mf_tiff_bytes && mf_tiff_len > 0) {
        HostileGpStream src_stm = { hgs_vtbl, 1, mf_tiff_bytes, mf_tiff_len, 0, mf_tiff_len,
                                    NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
        void *bmp5 = NULL;
        CHECK(GdipCreateBitmapFromStream(&src_stm, &bmp5) == 0 && bmp5, "CreateBitmapFromStream(mf tiff)");
        if (bmp5) {
            ULONG val_mf = 18;
            GP_ENC_PARAMS p_mf = { 1, { { GP_ENC_SAVEFLAG, 1, 4, &val_mf } } };
            HostileGpStream enc_stm = { hgs_vtbl, 1, NULL, 0, 0, 0, NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, NULL, NULL, NULL };
            CHECK(GdipSaveImageToStream(bmp5, &enc_stm, &GP_CLSID_TIFF, &p_mf) == 0, "bmp5 start mf");
            src_stm.throw_on_release = 1;
            GpDisposeSehCtx dctx = { GdipDisposeImage, bmp5 };
            struct seh_node sn = { seh_take_custom, 0 };
            int caught = seh_call(call_gp_dispose_seh, &dctx, &sn);
            CHECK(caught && sn.code == CUSTOM_SEH_CODE && enc_stm.refs == 1,
                  "SIB-H16HC-2 ~GpBitmap dec->Release SEH leaked enc_stm (caught=%d enc_stm.refs=%ld want 1)",
                  caught, (long)enc_stm.refs);
            free(enc_stm.buf);
        }
    }
    free(mf_tiff_bytes);

    GdiplusShutdown(tok);
}

int main(void)
{
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    fn_DWriteCreateFactory pDW = dw ? (fn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    IUnknown *fac = NULL;
    if (pDW) pDW(0, &MY_IID_IDWriteFactory, &fac);
    CHECK(fac != NULL, "DWriteCreateFactory");

    if (fac) {
        test_dwrite_auto_axes(fac);
        test_dwrite_core_staging(fac);
        test_dwrite_fallback_staging(fac);
        test_dwrite_fontset_staging(fac);
        test_dwrite_layout_staging(fac);
        IUnknown_Release(fac);
    }

    test_directml_fixes();
    test_gdiplus_busy_uaf();

    if (g_fail) {
        printf("TEST_P128_DWDML_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P128_DWDML_1440 OK\n");
    return 0;
}

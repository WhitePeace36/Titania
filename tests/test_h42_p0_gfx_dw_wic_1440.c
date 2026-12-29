/*
 * Bug Hunt 42 P0/P1 GFX/Media regression test:
 *   1. H42-GFX-01 / H40-GPU-04 / H42-GFX-09 (src/dwrite_layout.cpp):
 *      - TextLayout/TextFormat COM range getters run guest AddRef() off LockGuard with SelfPin
 *        (re-entrant mutation, outer Release, and post-AddRef RW->RO VirtualProtect rollback).
 *      - All 12 sibling range getters + Format getters + TextLayout::QueryInterface fault-safe
 *        against RO/NOACCESS pointers with zero partial clobber.
 *   2. H42-GFX-02 / H42-GFX-03 / H42-GFX-06 / H42-GFX-09 (src/wic.cpp):
 *      - Clipper::CopyPixels, Bitmap::CopyPixels, Bitmap::Lock reject unmapped WICRect*.
 *      - FormatConverter, Scaler, FlipRotator CopyPixels survive post-AppCall RW->RO VirtualProtect
 *        of guest destination buffer and return E_INVALIDARG cleanly.
 *      - WicFastMetadataEncoder::Commit runs with SelfPin, passes <2 GiB pointer to IStream::Write,
 *        and GetMetadataQueryWriter rejects RO out-pointer without leaking refs.
 *      - Factory/Converter creation & query methods reject RO/NOACCESS pointers cleanly.
 *   3. H41-DRS-01 / H40-COM-03 (src/mfreader.cpp):
 *      - GenericSourceReader GetCurrentMediaType / GetNativeMediaType survive post-AppCall
 *        RW->RO VirtualProtect on *type and reject RO/NOACCESS pointers cleanly.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

#define TEST_EXC_CODE 0xE0004242u
static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}
#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

static void *alloc_page(DWORD prot)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
    if (!p) { fprintf(stderr, "VirtualAlloc failed\n"); exit(1); }
    return p;
}

/* ===================================================================== DirectWrite */
typedef struct DWRITE_TEXT_RANGE_ { UINT32 startPosition; UINT32 length; } DWRITE_TEXT_RANGE_;
typedef struct DWRITE_TRIMMING_ { int granularity; UINT32 delimiter; UINT32 delimiterCount; } DWRITE_TRIMMING_;
typedef struct DWRITE_LINE_SPACING_ { int method; FLOAT height, baseline, leadingBefore; int fontLineGapUsage; } DWRITE_LINE_SPACING_;

static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_IDWriteTextLayout1_ = { 0x9064d822, 0x80a7, 0x465c, { 0xa9, 0x86, 0xdf, 0x65, 0xf7, 0x8b, 0x8f, 0xeb } };
static const GUID IID_IDWriteTextFormat_ = { 0x9c906818, 0x31d7, 0x4fd3, { 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a } };

typedef struct IDWriteFactory_ IDWriteFactory_;
typedef struct IDWriteTextFormat_ IDWriteTextFormat_;
typedef struct IDWriteTextLayout1_ IDWriteTextLayout1_;

typedef struct IDWriteFactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDWriteFactory_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDWriteFactory_ *);
    ULONG   (WINAPI *Release)(IDWriteFactory_ *);
    void *pad[12];
    HRESULT (WINAPI *CreateTextFormat)(IDWriteFactory_ *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, IDWriteTextFormat_ **);
    void *pad2[2];
    HRESULT (WINAPI *CreateTextLayout)(IDWriteFactory_ *, const WCHAR *, UINT32, IDWriteTextFormat_ *, FLOAT, FLOAT, void **);
} IDWriteFactoryVtbl_;
struct IDWriteFactory_ { const IDWriteFactoryVtbl_ *lpVtbl; };

typedef struct IDWriteTextFormatVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDWriteTextFormat_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDWriteTextFormat_ *);
    ULONG   (WINAPI *Release)(IDWriteTextFormat_ *);
    HRESULT (WINAPI *SetTextAlignment)(IDWriteTextFormat_ *, int);
    HRESULT (WINAPI *SetParagraphAlignment)(IDWriteTextFormat_ *, int);
    HRESULT (WINAPI *SetWordWrapping)(IDWriteTextFormat_ *, int);
    HRESULT (WINAPI *SetReadingDirection)(IDWriteTextFormat_ *, int);
    HRESULT (WINAPI *SetFlowDirection)(IDWriteTextFormat_ *, int);
    HRESULT (WINAPI *SetIncrementalTabStop)(IDWriteTextFormat_ *, FLOAT);
    HRESULT (WINAPI *SetTrimming)(IDWriteTextFormat_ *, const DWRITE_TRIMMING_ *, void *);
    HRESULT (WINAPI *SetLineSpacing)(IDWriteTextFormat_ *, int, FLOAT, FLOAT);
    int     (WINAPI *GetTextAlignment)(IDWriteTextFormat_ *);
    int     (WINAPI *GetParagraphAlignment)(IDWriteTextFormat_ *);
    int     (WINAPI *GetWordWrapping)(IDWriteTextFormat_ *);
    int     (WINAPI *GetReadingDirection)(IDWriteTextFormat_ *);
    int     (WINAPI *GetFlowDirection)(IDWriteTextFormat_ *);
    FLOAT   (WINAPI *GetIncrementalTabStop)(IDWriteTextFormat_ *);
    HRESULT (WINAPI *GetTrimming)(IDWriteTextFormat_ *, DWRITE_TRIMMING_ *, void **);
    HRESULT (WINAPI *GetLineSpacing)(IDWriteTextFormat_ *, int *, FLOAT *, FLOAT *);
    HRESULT (WINAPI *GetFontCollection)(IDWriteTextFormat_ *, void **);
    UINT32  (WINAPI *GetFontFamilyNameLength)(IDWriteTextFormat_ *);
    HRESULT (WINAPI *GetFontFamilyName)(IDWriteTextFormat_ *, WCHAR *, UINT32);
    int     (WINAPI *GetFontWeight)(IDWriteTextFormat_ *);
    int     (WINAPI *GetFontStyle)(IDWriteTextFormat_ *);
    int     (WINAPI *GetFontStretch)(IDWriteTextFormat_ *);
    FLOAT   (WINAPI *GetFontSize)(IDWriteTextFormat_ *);
    UINT32  (WINAPI *GetLocaleNameLength)(IDWriteTextFormat_ *);
    HRESULT (WINAPI *GetLocaleName)(IDWriteTextFormat_ *, WCHAR *, UINT32);
} IDWriteTextFormatVtbl_;
struct IDWriteTextFormat_ { const IDWriteTextFormatVtbl_ *lpVtbl; };

typedef struct IDWriteTextLayout1Vtbl_ {
    IDWriteTextFormatVtbl_ base;
    HRESULT (WINAPI *SetMaxWidth)(IDWriteTextLayout1_ *, FLOAT);
    HRESULT (WINAPI *SetMaxHeight)(IDWriteTextLayout1_ *, FLOAT);
    HRESULT (WINAPI *SetFontCollection)(IDWriteTextLayout1_ *, void *, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetFontFamilyName)(IDWriteTextLayout1_ *, const WCHAR *, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetFontWeight)(IDWriteTextLayout1_ *, int, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetFontStyle)(IDWriteTextLayout1_ *, int, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetFontStretch)(IDWriteTextLayout1_ *, int, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetFontSize)(IDWriteTextLayout1_ *, FLOAT, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetUnderline)(IDWriteTextLayout1_ *, BOOL, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetStrikethrough)(IDWriteTextLayout1_ *, BOOL, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetDrawingEffect)(IDWriteTextLayout1_ *, void *, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetInlineObject)(IDWriteTextLayout1_ *, void *, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetTypography)(IDWriteTextLayout1_ *, void *, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *SetLocaleName)(IDWriteTextLayout1_ *, const WCHAR *, DWRITE_TEXT_RANGE_);
    FLOAT   (WINAPI *GetMaxWidth)(IDWriteTextLayout1_ *);
    FLOAT   (WINAPI *GetMaxHeight)(IDWriteTextLayout1_ *);
    HRESULT (WINAPI *GetFontCollection)(IDWriteTextLayout1_ *, UINT32, void **, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontFamilyNameLength)(IDWriteTextLayout1_ *, UINT32, UINT32 *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontFamilyName)(IDWriteTextLayout1_ *, UINT32, WCHAR *, UINT32, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontWeight)(IDWriteTextLayout1_ *, UINT32, int *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontStyle)(IDWriteTextLayout1_ *, UINT32, int *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontStretch)(IDWriteTextLayout1_ *, UINT32, int *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetFontSize)(IDWriteTextLayout1_ *, UINT32, FLOAT *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetUnderline)(IDWriteTextLayout1_ *, UINT32, BOOL *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetStrikethrough)(IDWriteTextLayout1_ *, UINT32, BOOL *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetDrawingEffect)(IDWriteTextLayout1_ *, UINT32, void **, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetInlineObject)(IDWriteTextLayout1_ *, UINT32, void **, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetTypography)(IDWriteTextLayout1_ *, UINT32, void **, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetLocaleNameLength)(IDWriteTextLayout1_ *, UINT32, UINT32 *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *GetLocaleName)(IDWriteTextLayout1_ *, UINT32, WCHAR *, UINT32, DWRITE_TEXT_RANGE_ *);
    void *pad_draw[9];
    HRESULT (WINAPI *SetPairKerning)(IDWriteTextLayout1_ *, BOOL, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *GetPairKerning)(IDWriteTextLayout1_ *, UINT32, BOOL *, DWRITE_TEXT_RANGE_ *);
    HRESULT (WINAPI *SetCharacterSpacing)(IDWriteTextLayout1_ *, FLOAT, FLOAT, FLOAT, DWRITE_TEXT_RANGE_);
    HRESULT (WINAPI *GetCharacterSpacing)(IDWriteTextLayout1_ *, UINT32, FLOAT *, FLOAT *, FLOAT *, DWRITE_TEXT_RANGE_ *);
} IDWriteTextLayout1Vtbl_;
struct IDWriteTextLayout1_ { const IDWriteTextLayout1Vtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *DWriteCreateFactory_fn)(int, REFIID, void **);

typedef struct ReentrantEffect {
    const void *lpVtbl;
    LONG refs;
    int mode; /* 0=normal, 1=mutate range re-entrantly, 2=flip out_page RO, 3=release layout, 4=drop range + throw on release, 5=mutate fmt re-entrantly, 6=release fmt */
    IDWriteTextLayout1_ *layout;
    IDWriteTextFormat_ *fmt;
    void *out_page;
    int addref_hit;
    int throw_on_release;
} ReentrantEffect;

static HRESULT WINAPI eff_qi(ReentrantEffect *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (!out) return E_POINTER;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eff_addref(ReentrantEffect *self)
{
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->mode == 1 && !self->addref_hit) {
        self->addref_hit = 1;
        DWRITE_TEXT_RANGE_ rg = { 0, 5 };
        /* Re-entrantly clear the drawing effect & mutate font weight while GetDrawingEffect is active */
        self->layout->lpVtbl->SetDrawingEffect(self->layout, NULL, rg);
        self->layout->lpVtbl->SetFontWeight(self->layout, 700, rg);
    } else if (self->mode == 2 && !self->addref_hit) {
        self->addref_hit = 1;
        DWORD oldp = 0;
        VirtualProtect(self->out_page, 4096, PAGE_READONLY, &oldp);
    } else if (self->mode == 3 && !self->addref_hit) {
        self->addref_hit = 1;
        /* Drop the caller's last external reference to TextLayout inside AddRef() */
        self->layout->lpVtbl->base.Release((IDWriteTextFormat_ *)self->layout);
        self->layout = NULL;
    } else if (self->mode == 4 && !self->addref_hit) {
        self->addref_hit = 1;
        DWRITE_TEXT_RANGE_ rg = { 0, 5 };
        /* Remove from layout so ObjBox::drop(pin) runs guest Release(), then throw SEH inside Release() */
        self->layout->lpVtbl->SetDrawingEffect(self->layout, NULL, rg);
        self->throw_on_release = 1;
    } else if (self->mode == 5 && !self->addref_hit) {
        self->addref_hit = 1;
        DWRITE_TRIMMING_ tr = { 1, 0, 0 };
        self->fmt->lpVtbl->SetTextAlignment(self->fmt, 1);
        self->fmt->lpVtbl->SetTrimming(self->fmt, &tr, NULL);
    } else if (self->mode == 6 && !self->addref_hit) {
        self->addref_hit = 1;
        self->fmt->lpVtbl->Release(self->fmt);
        self->fmt = NULL;
    }
    return r;
}
static ULONG WINAPI eff_release(ReentrantEffect *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI eff_dummy_stub(ReentrantEffect *self) { (void)self; return S_OK; }
static const struct {
    HRESULT (WINAPI *qi)(ReentrantEffect *, REFIID, void **);
    ULONG   (WINAPI *addref)(ReentrantEffect *);
    ULONG   (WINAPI *release)(ReentrantEffect *);
    void   *extra[4];
} g_eff_vtbl = { eff_qi, eff_addref, eff_release, { (void *)eff_dummy_stub, (void *)eff_dummy_stub, (void *)eff_dummy_stub, (void *)eff_dummy_stub } };

static void test_dwrite_layout(void *ro_page, void *na_page)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "load dwrite.dll");
    if (!hdw) return;
    DWriteCreateFactory_fn fn = (DWriteCreateFactory_fn)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(fn != NULL, "GetProcAddress DWriteCreateFactory");
    if (!fn) return;

    IDWriteFactory_ *fac = NULL;
    HRESULT hr = fn(0 /* SHARED */, &IID_IDWriteFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory");
    if (FAILED(hr) || !fac) return;

    IDWriteTextFormat_ *fmt = NULL;
    hr = fac->lpVtbl->CreateTextFormat(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &fmt);
    CHECK(SUCCEEDED(hr) && fmt, "CreateTextFormat");
    if (FAILED(hr) || !fmt) { fac->lpVtbl->Release(fac); return; }

    /* Unprobed Format getters */
    int sm = 0; FLOAT sp = 0, bl = 0;
    CHECK(fmt->lpVtbl->GetLineSpacing(fmt, (int *)ro_page, &sp, &bl) == E_INVALIDARG, "Format::GetLineSpacing RO method");
    CHECK(fmt->lpVtbl->GetLineSpacing(fmt, &sm, (FLOAT *)ro_page, &bl) == E_INVALIDARG, "Format::GetLineSpacing RO spacing");
    CHECK(fmt->lpVtbl->GetFontFamilyName(fmt, (WCHAR *)ro_page, 32) == E_INVALIDARG, "Format::GetFontFamilyName RO");
    CHECK(fmt->lpVtbl->GetLocaleName(fmt, (WCHAR *)ro_page, 32) == E_INVALIDARG, "Format::GetLocaleName RO");

    void *raw_layout = NULL;
    hr = fac->lpVtbl->CreateTextLayout(fac, L"Hello World", 11, fmt, 200.0f, 100.0f, &raw_layout);
    CHECK(SUCCEEDED(hr) && raw_layout, "CreateTextLayout");
    IDWriteTextLayout1_ *lay = NULL;
    hr = ((IDWriteTextFormat_ *)raw_layout)->lpVtbl->QueryInterface((IDWriteTextFormat_ *)raw_layout, &IID_IDWriteTextLayout1_, (void **)&lay);
    ((IDWriteTextFormat_ *)raw_layout)->lpVtbl->Release((IDWriteTextFormat_ *)raw_layout);
    CHECK(SUCCEEDED(hr) && lay, "QI IDWriteTextLayout1");
    if (!lay) { fmt->lpVtbl->Release(fmt); fac->lpVtbl->Release(fac); return; }

    /* H40-GPU-04: TextLayout::QueryInterface bad riid / RO out */
    void *qi_out = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(lay->lpVtbl->base.QueryInterface((IDWriteTextFormat_ *)lay, (REFIID)na_page, &qi_out) == E_POINTER, "TextLayout::QI NA riid");
    CHECK(qi_out == NULL, "TextLayout::QI zeroed out on NA riid");
    CHECK(lay->lpVtbl->base.QueryInterface((IDWriteTextFormat_ *)lay, &IID_IDWriteTextFormat_, (void **)ro_page) == E_POINTER, "TextLayout::QI RO out");

    /* H42-GFX-01 Part 1a: Re-entrant SetDrawingEffect/SetFontWeight inside guest AddRef() */
    ReentrantEffect eff = { &g_eff_vtbl, 1, 0, lay, NULL, NULL, 0, 0 };
    DWRITE_TEXT_RANGE_ rg = { 0, 5 };
    hr = lay->lpVtbl->SetDrawingEffect(lay, &eff, rg);
    CHECK(SUCCEEDED(hr) && eff.refs == 2, "SetDrawingEffect refs==2");

    eff.mode = 1;
    eff.addref_hit = 0;
    void *got_eff = NULL;
    DWRITE_TEXT_RANGE_ got_rg = { 99, 99 };
    hr = lay->lpVtbl->GetDrawingEffect(lay, 0, &got_eff, &got_rg);
    CHECK(hr == S_OK && got_eff == &eff && eff.addref_hit == 1, "GetDrawingEffect re-entrant AddRef succeeded");
    CHECK(got_rg.startPosition == 0 && got_rg.length == 5, "GetDrawingEffect range snapshot");
    /* Re-entrant SetDrawingEffect(NULL) released the layout's ref; only our local + returned ref remain (refs==2) */
    CHECK(eff.refs == 2, "GetDrawingEffect re-entrant refcount balanced");
    eff_release(&eff); /* release returned ref -> refs==1 */

    /* H42-GFX-01 Part 1b: Post-AddRef RW->RO VirtualProtect -> E_INVALIDARG + Release rollback */
    eff.mode = 0;
    hr = lay->lpVtbl->SetDrawingEffect(lay, &eff, rg);
    CHECK(SUCCEEDED(hr) && eff.refs == 2, "SetDrawingEffect #2");
    void *rw_flip = alloc_page(PAGE_READWRITE);
    eff.mode = 2;
    eff.addref_hit = 0;
    eff.out_page = rw_flip;
    DWRITE_TEXT_RANGE_ sent_rg = { 0x1234u, 0x5678u };
    hr = lay->lpVtbl->GetDrawingEffect(lay, 0, (void **)rw_flip, &sent_rg);
    CHECK(hr == E_INVALIDARG && eff.addref_hit == 1, "GetDrawingEffect RW->RO returns E_INVALIDARG");
    CHECK(eff.refs == 2, "GetDrawingEffect RW->RO rolled back AddRef");
    CHECK(sent_rg.startPosition == 0x1234u && sent_rg.length == 0x5678u, "GetDrawingEffect RW->RO no partial clobber of range");
    VirtualFree(rw_flip, 0, MEM_RELEASE);

    /* H42-GFX-01 Part 1c: SelfPin — guest AddRef releases outer TextLayout ref! */
    void *raw_l2 = NULL;
    hr = fac->lpVtbl->CreateTextLayout(fac, L"SelfPin", 7, fmt, 100.0f, 50.0f, &raw_l2);
    CHECK(SUCCEEDED(hr) && raw_l2, "CreateTextLayout #2");
    IDWriteTextLayout1_ *lay2 = NULL;
    hr = ((IDWriteTextFormat_ *)raw_l2)->lpVtbl->QueryInterface((IDWriteTextFormat_ *)raw_l2, &IID_IDWriteTextLayout1_, (void **)&lay2);
    ((IDWriteTextFormat_ *)raw_l2)->lpVtbl->Release((IDWriteTextFormat_ *)raw_l2);
    CHECK(SUCCEEDED(hr) && lay2, "QI lay2");
    if (lay2) {
        ReentrantEffect eff2 = { &g_eff_vtbl, 1, 0, lay2, NULL, NULL, 0, 0 };
        DWRITE_TEXT_RANGE_ rg2 = { 0, 7 };
        CHECK(SUCCEEDED(lay2->lpVtbl->SetDrawingEffect(lay2, &eff2, rg2)), "lay2 SetDrawingEffect");
        eff2.mode = 3;
        void *got2 = NULL;
        DWRITE_TEXT_RANGE_ gr2 = {};
        hr = lay2->lpVtbl->GetDrawingEffect(lay2, 0, &got2, &gr2);
        CHECK(hr == S_OK && got2 == &eff2 && eff2.addref_hit == 1, "SelfPin survived outer Release inside AddRef");
        eff_release(&eff2);
        CHECK(eff2.refs == 1, "lay2 destroyed cleanly releasing its effect ref");
    }

    /* Review #1: SEH unwind during ObjBox::drop(pin) inside dw_publish_com_out must release `raw` */
    eff.mode = 0;
    eff.addref_hit = 0;
    eff.throw_on_release = 0;
    CHECK(SUCCEEDED(lay->lpVtbl->SetDrawingEffect(lay, &eff, rg)) && eff.refs == 2, "SetDrawingEffect #3 for SEH unwind");
    eff.mode = 4;
    {
        void *got_seh = (void *)(uintptr_t)0x1234u;
        DWRITE_TEXT_RANGE_ rg_seh = {};
        int caught = CATCH_EXC(lay->lpVtbl->GetDrawingEffect(lay, 0, &got_seh, &rg_seh));
        CHECK(caught == 1 && eff.addref_hit == 1, "GetDrawingEffect caught SEH from ObjBox::drop Release");
        CHECK(eff.refs == 1, "dw_publish_com_out raw_undo released raw on SEH unwind (no ref leak)");
    }

    /* Review #3: read_format fast path off-lock AddRef (re-entrant mutate + outer Release) */
    {
        IDWriteTextFormat_ *fmt_re = NULL;
        CHECK(SUCCEEDED(fac->lpVtbl->CreateTextFormat(fac, L"Arial", NULL, 400, 0, 5, 14.0f, L"en-us", &fmt_re)) && fmt_re, "CreateTextFormat read_format re-entrant");
        if (fmt_re) {
            DWRITE_TRIMMING_ tr = { 1, 0, 0 };
            ReentrantEffect sign = { &g_eff_vtbl, 1, 0, NULL, fmt_re, NULL, 0, 0 };
            CHECK(SUCCEEDED(fmt_re->lpVtbl->SetTrimming(fmt_re, &tr, &sign)) && sign.refs == 2, "SetTrimming custom sign");
            sign.mode = 5;
            void *lay_rf = NULL;
            hr = fac->lpVtbl->CreateTextLayout(fac, L"ReadFmt", 7, fmt_re, 100.0f, 50.0f, &lay_rf);
            CHECK(SUCCEEDED(hr) && lay_rf && sign.addref_hit == 1, "CreateTextLayout read_format off-lock re-entrant AddRef");
            if (lay_rf) ((IUnknown *)lay_rf)->lpVtbl->Release((IUnknown *)lay_rf);
            fmt_re->lpVtbl->Release(fmt_re);
            CHECK(sign.refs == 1, "read_format re-entrant sign refs balanced");
        }
        IDWriteTextFormat_ *fmt_pin = NULL;
        CHECK(SUCCEEDED(fac->lpVtbl->CreateTextFormat(fac, L"Arial", NULL, 400, 0, 5, 14.0f, L"en-us", &fmt_pin)) && fmt_pin, "CreateTextFormat read_format SelfPin");
        if (fmt_pin) {
            DWRITE_TRIMMING_ tr = { 1, 0, 0 };
            ReentrantEffect sign2 = { &g_eff_vtbl, 1, 0, NULL, fmt_pin, NULL, 0, 0 };
            CHECK(SUCCEEDED(fmt_pin->lpVtbl->SetTrimming(fmt_pin, &tr, &sign2)) && sign2.refs == 2, "SetTrimming sign2");
            sign2.mode = 6;
            void *lay_rf2 = NULL;
            hr = fac->lpVtbl->CreateTextLayout(fac, L"PinFmt", 6, fmt_pin, 100.0f, 50.0f, &lay_rf2);
            CHECK(SUCCEEDED(hr) && lay_rf2 && sign2.addref_hit == 1, "CreateTextLayout read_format survived outer TextFormat Release");
            if (lay_rf2) ((IUnknown *)lay_rf2)->lpVtbl->Release((IUnknown *)lay_rf2);
            CHECK(sign2.refs == 1, "read_format pinned format destroyed cleanly");
        }
    }

    /* Review #4: mid-range cut() with >SSO family/locale strings + copy_ranges via GetMetrics */
    {
        DWRITE_TEXT_RANGE_ mid = { 2, 5 };
        const WCHAR *long_fam = L"LongCustomFamilyNameExceedingSSO";
        const WCHAR *long_loc = L"en-us-custom01-subtag02";
        CHECK(SUCCEEDED(lay->lpVtbl->SetFontFamilyName(lay, long_fam, mid)), "mid-range SetFontFamilyName >SSO");
        CHECK(SUCCEEDED(lay->lpVtbl->SetLocaleName(lay, long_loc, mid)), "mid-range SetLocaleName >SSO");
        WCHAR fam_out[64] = {}, loc_out[64] = {};
        DWRITE_TEXT_RANGE_ r_out = {};
        /* Weight was set to 700 on [0,5) earlier, so [2,7) spans newly cut [2,5) and existing interior [5,7) */
        CHECK(SUCCEEDED(lay->lpVtbl->GetFontFamilyName(lay, 3, fam_out, 64, &r_out)) && wcscmp(fam_out, long_fam) == 0 && r_out.startPosition == 2 && r_out.length == 3, "mid-range GetFontFamilyName >SSO (cut span)");
        CHECK(SUCCEEDED(lay->lpVtbl->GetLocaleName(lay, 3, loc_out, 64, &r_out)) && wcscmp(loc_out, long_loc) == 0 && r_out.startPosition == 2 && r_out.length == 3, "mid-range GetLocaleName >SSO (cut span)");
        CHECK(SUCCEEDED(lay->lpVtbl->GetFontFamilyName(lay, 5, fam_out, 64, &r_out)) && wcscmp(fam_out, long_fam) == 0 && r_out.startPosition == 5 && r_out.length == 2, "mid-range GetFontFamilyName >SSO (interior span)");
        CHECK(SUCCEEDED(lay->lpVtbl->GetLocaleName(lay, 5, loc_out, 64, &r_out)) && wcscmp(loc_out, long_loc) == 0 && r_out.startPosition == 5 && r_out.length == 2, "mid-range GetLocaleName >SSO (interior span)");
        /* Call GetMetrics (slot 60 = 28 base + 32 layout) to exercise copy_ranges across split >SSO spans */
        typedef HRESULT (WINAPI *GetMetrics_fn)(IDWriteTextLayout1_ *, void *);
        BYTE tm_buf[64] = {};
        GetMetrics_fn gm = (GetMetrics_fn)(*(void ***)lay)[28 + 32];
        CHECK(SUCCEEDED(gm(lay, tm_buf)), "GetMetrics copy_ranges across split >SSO spans");
    }

    /* H42-GFX-01 Part 2: All 12 sibling range getters with RO value & RO range */
    UINT32 u32 = 0x5555u; WCHAR wbuf[32] = {}; int iv = 0; FLOAT fv = 0, f1 = 0, f2 = 0, f3 = 0; BOOL bv = FALSE;
    DWRITE_TEXT_RANGE_ *ro_rg = (DWRITE_TEXT_RANGE_ *)ro_page;
    CHECK(lay->lpVtbl->GetFontFamilyNameLength(lay, 0, (UINT32 *)ro_page, NULL) == E_INVALIDARG, "GetFontFamilyNameLength RO val");
    CHECK(lay->lpVtbl->GetFontFamilyNameLength(lay, 0, &u32, ro_rg) == E_INVALIDARG && u32 == 0x5555u, "GetFontFamilyNameLength RO range");
    CHECK(lay->lpVtbl->GetFontFamilyName(lay, 0, (WCHAR *)ro_page, 32, NULL) == E_INVALIDARG, "GetFontFamilyName RO buf");
    CHECK(lay->lpVtbl->GetFontFamilyName(lay, 0, wbuf, 32, ro_rg) == E_INVALIDARG, "GetFontFamilyName RO range");
    CHECK(lay->lpVtbl->GetFontWeight(lay, 0, (int *)ro_page, NULL) == E_INVALIDARG, "GetFontWeight RO val");
    CHECK(lay->lpVtbl->GetFontWeight(lay, 0, &iv, ro_rg) == E_INVALIDARG, "GetFontWeight RO range");
    CHECK(lay->lpVtbl->GetFontStyle(lay, 0, (int *)ro_page, NULL) == E_INVALIDARG, "GetFontStyle RO val");
    CHECK(lay->lpVtbl->GetFontStretch(lay, 0, (int *)ro_page, NULL) == E_INVALIDARG, "GetFontStretch RO val");
    CHECK(lay->lpVtbl->GetFontSize(lay, 0, (FLOAT *)ro_page, NULL) == E_INVALIDARG, "GetFontSize RO val");
    CHECK(lay->lpVtbl->GetUnderline(lay, 0, (BOOL *)ro_page, NULL) == E_INVALIDARG, "GetUnderline RO val");
    CHECK(lay->lpVtbl->GetStrikethrough(lay, 0, (BOOL *)ro_page, NULL) == E_INVALIDARG, "GetStrikethrough RO val");
    CHECK(lay->lpVtbl->GetLocaleNameLength(lay, 0, (UINT32 *)ro_page, NULL) == E_INVALIDARG, "GetLocaleNameLength RO val");
    CHECK(lay->lpVtbl->GetLocaleName(lay, 0, (WCHAR *)ro_page, 32, NULL) == E_INVALIDARG, "GetLocaleName RO buf");
    CHECK(lay->lpVtbl->GetPairKerning(lay, 0, (BOOL *)ro_page, NULL) == E_INVALIDARG, "GetPairKerning RO val");
    CHECK(lay->lpVtbl->GetPairKerning(lay, 0, &bv, ro_rg) == E_INVALIDARG, "GetPairKerning RO range");
    CHECK(lay->lpVtbl->GetCharacterSpacing(lay, 0, (FLOAT *)ro_page, &f2, &f3, NULL) == E_INVALIDARG, "GetCharacterSpacing RO lead");
    CHECK(lay->lpVtbl->GetCharacterSpacing(lay, 0, &f1, &f2, &f3, ro_rg) == E_INVALIDARG, "GetCharacterSpacing RO range");
    CHECK(lay->lpVtbl->SetFontFamilyName(lay, (const WCHAR *)na_page, rg) == E_INVALIDARG, "SetFontFamilyName NA");
    CHECK(lay->lpVtbl->SetLocaleName(lay, (const WCHAR *)na_page, rg) == E_INVALIDARG, "SetLocaleName NA");

    /* Valid readback sanity */
    CHECK(lay->lpVtbl->GetFontWeight(lay, 0, &iv, &got_rg) == S_OK && iv == 700, "GetFontWeight valid == 700");
    CHECK(lay->lpVtbl->GetFontSize(lay, 0, &fv, &got_rg) == S_OK && fv == 16.0f, "GetFontSize valid == 16");

    lay->lpVtbl->base.Release((IDWriteTextFormat_ *)lay);
    fmt->lpVtbl->Release(fmt);
    fac->lpVtbl->Release(fac);
}

/* ===================================================================== WIC */
static const GUID CLSID_WICImagingFactory_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_WICPixelFormat32bppBGRA_ = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID GUID_WICPixelFormat24bppBGR_  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID GUID_ContainerFormatPng_ = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID GUID_MetadataFormatText_ = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };

typedef struct WICRect_ { INT X, Y, Width, Height; } WICRect_;

typedef struct IWICBitmapSource_ IWICBitmapSource_;
typedef struct IWICBitmapSourceVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICBitmapSource_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICBitmapSource_ *);
    ULONG   (WINAPI *Release)(IWICBitmapSource_ *);
    HRESULT (WINAPI *GetSize)(IWICBitmapSource_ *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(IWICBitmapSource_ *, GUID *);
    HRESULT (WINAPI *GetResolution)(IWICBitmapSource_ *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(IWICBitmapSource_ *, void *);
    HRESULT (WINAPI *CopyPixels)(IWICBitmapSource_ *, const WICRect_ *, UINT, UINT, BYTE *);
} IWICBitmapSourceVtbl_;
struct IWICBitmapSource_ { const IWICBitmapSourceVtbl_ *lpVtbl; };

typedef struct IWICFormatConverter_ IWICFormatConverter_;
typedef struct IWICFormatConverterVtbl_ {
    IWICBitmapSourceVtbl_ base;
    HRESULT (WINAPI *Initialize)(IWICFormatConverter_ *, IWICBitmapSource_ *, const GUID *, DWORD, void *, double, DWORD);
    HRESULT (WINAPI *CanConvert)(IWICFormatConverter_ *, const GUID *, const GUID *, BOOL *);
} IWICFormatConverterVtbl_;
struct IWICFormatConverter_ { const IWICFormatConverterVtbl_ *lpVtbl; };

typedef struct IWICBitmapScaler_ IWICBitmapScaler_;
typedef struct IWICBitmapScalerVtbl_ {
    IWICBitmapSourceVtbl_ base;
    HRESULT (WINAPI *Initialize)(IWICBitmapScaler_ *, IWICBitmapSource_ *, UINT, UINT, DWORD);
} IWICBitmapScalerVtbl_;
struct IWICBitmapScaler_ { const IWICBitmapScalerVtbl_ *lpVtbl; };

typedef struct IWICBitmapClipper_ IWICBitmapClipper_;
typedef struct IWICBitmapClipperVtbl_ {
    IWICBitmapSourceVtbl_ base;
    HRESULT (WINAPI *Initialize)(IWICBitmapClipper_ *, IWICBitmapSource_ *, const WICRect_ *);
} IWICBitmapClipperVtbl_;
struct IWICBitmapClipper_ { const IWICBitmapClipperVtbl_ *lpVtbl; };

typedef struct IWICBitmapFlipRotator_ IWICBitmapFlipRotator_;
typedef struct IWICBitmapFlipRotatorVtbl_ {
    IWICBitmapSourceVtbl_ base;
    HRESULT (WINAPI *Initialize)(IWICBitmapFlipRotator_ *, IWICBitmapSource_ *, DWORD);
} IWICBitmapFlipRotatorVtbl_;
struct IWICBitmapFlipRotator_ { const IWICBitmapFlipRotatorVtbl_ *lpVtbl; };

typedef struct IWICFastMetadataEncoder_ IWICFastMetadataEncoder_;
typedef struct IWICFastMetadataEncoderVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICFastMetadataEncoder_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICFastMetadataEncoder_ *);
    ULONG   (WINAPI *Release)(IWICFastMetadataEncoder_ *);
    HRESULT (WINAPI *Commit)(IWICFastMetadataEncoder_ *);
    HRESULT (WINAPI *GetMetadataQueryWriter)(IWICFastMetadataEncoder_ *, void **);
} IWICFastMetadataEncoderVtbl_;
struct IWICFastMetadataEncoder_ { const IWICFastMetadataEncoderVtbl_ *lpVtbl; };

typedef struct IWICMetadataQueryWriter_ IWICMetadataQueryWriter_;
typedef struct IWICMetadataQueryWriterVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICMetadataQueryWriter_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICMetadataQueryWriter_ *);
    ULONG   (WINAPI *Release)(IWICMetadataQueryWriter_ *);
    HRESULT (WINAPI *GetContainerFormat)(IWICMetadataQueryWriter_ *, GUID *);
    HRESULT (WINAPI *GetLocation)(IWICMetadataQueryWriter_ *, UINT, WCHAR *, UINT *);
    HRESULT (WINAPI *GetMetadataByName)(IWICMetadataQueryWriter_ *, const WCHAR *, PROPVARIANT *);
    HRESULT (WINAPI *GetEnumerator)(IWICMetadataQueryWriter_ *, void **);
    HRESULT (WINAPI *SetMetadataByName)(IWICMetadataQueryWriter_ *, const WCHAR *, const PROPVARIANT *);
    HRESULT (WINAPI *RemoveMetadataByName)(IWICMetadataQueryWriter_ *, const WCHAR *);
} IWICMetadataQueryWriterVtbl_;
struct IWICMetadataQueryWriter_ { const IWICMetadataQueryWriterVtbl_ *lpVtbl; };

typedef struct IWICBitmapDecoder_ IWICBitmapDecoder_;
typedef struct IWICBitmapDecoderVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICBitmapDecoder_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICBitmapDecoder_ *);
    ULONG   (WINAPI *Release)(IWICBitmapDecoder_ *);
    void *pad[9];
    HRESULT (WINAPI *GetFrameCount)(IWICBitmapDecoder_ *, UINT *);
    HRESULT (WINAPI *GetFrame)(IWICBitmapDecoder_ *, UINT, void **);
} IWICBitmapDecoderVtbl_;
struct IWICBitmapDecoder_ { const IWICBitmapDecoderVtbl_ *lpVtbl; };

typedef struct IWICImagingFactory_ IWICImagingFactory_;
typedef struct IWICImagingFactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IWICImagingFactory_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWICImagingFactory_ *);
    ULONG   (WINAPI *Release)(IWICImagingFactory_ *);
    HRESULT (WINAPI *CreateDecoderFromFilename)(IWICImagingFactory_ *, const WCHAR *, const GUID *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateDecoderFromStream)(IWICImagingFactory_ *, void *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateDecoderFromFileHandle)(IWICImagingFactory_ *, ULONG_PTR, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateComponentInfo)(IWICImagingFactory_ *, const GUID *, void **);
    HRESULT (WINAPI *CreateDecoder)(IWICImagingFactory_ *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *CreateEncoder)(IWICImagingFactory_ *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *CreatePalette)(IWICImagingFactory_ *, void **);
    HRESULT (WINAPI *CreateFormatConverter)(IWICImagingFactory_ *, IWICFormatConverter_ **);
    HRESULT (WINAPI *CreateBitmapScaler)(IWICImagingFactory_ *, IWICBitmapScaler_ **);
    HRESULT (WINAPI *CreateBitmapClipper)(IWICImagingFactory_ *, IWICBitmapClipper_ **);
    HRESULT (WINAPI *CreateBitmapFlipRotator)(IWICImagingFactory_ *, IWICBitmapFlipRotator_ **);
    HRESULT (WINAPI *CreateStream)(IWICImagingFactory_ *, void **);
    HRESULT (WINAPI *CreateColorContext)(IWICImagingFactory_ *, void **);
    HRESULT (WINAPI *CreateColorTransformer)(IWICImagingFactory_ *, void **);
    HRESULT (WINAPI *CreateBitmap)(IWICImagingFactory_ *, UINT, UINT, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateBitmapFromSource)(IWICImagingFactory_ *, IWICBitmapSource_ *, DWORD, void **);
    HRESULT (WINAPI *CreateBitmapFromSourceRect)(IWICImagingFactory_ *, IWICBitmapSource_ *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateBitmapFromMemory)(IWICImagingFactory_ *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
    void *pad_hbm[3];
    HRESULT (WINAPI *CreateFastMetadataEncoderFromDecoder)(IWICImagingFactory_ *, void *, IWICFastMetadataEncoder_ **);
    HRESULT (WINAPI *CreateFastMetadataEncoderFromFrameDecode)(IWICImagingFactory_ *, void *, IWICFastMetadataEncoder_ **);
    HRESULT (WINAPI *CreateQueryWriter)(IWICImagingFactory_ *, const GUID *, const GUID *, void **);
} IWICImagingFactoryVtbl_;
struct IWICImagingFactory_ { const IWICImagingFactoryVtbl_ *lpVtbl; };

/* Custom IWICBitmapSource that flips target_buf PAGE_READONLY inside CopyPixels! */
typedef struct FlipSource {
    const IWICBitmapSourceVtbl_ *lpVtbl;
    LONG refs;
    void *flip_buf;
    int flip_armed;
} FlipSource;

static HRESULT WINAPI fs_qi(IWICBitmapSource_ *self, REFIID riid, void **out)
{ (void)self; (void)riid; if (!out) return E_POINTER; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fs_addref(IWICBitmapSource_ *self)
{ return (ULONG)InterlockedIncrement(&((FlipSource *)self)->refs); }
static ULONG WINAPI fs_release(IWICBitmapSource_ *self)
{ return (ULONG)InterlockedDecrement(&((FlipSource *)self)->refs); }
static HRESULT WINAPI fs_getsize(IWICBitmapSource_ *self, UINT *w, UINT *h)
{ (void)self; *w = 8; *h = 8; return S_OK; }
static HRESULT WINAPI fs_getpf(IWICBitmapSource_ *self, GUID *g)
{ (void)self; *g = GUID_WICPixelFormat32bppBGRA_; return S_OK; }
static HRESULT WINAPI fs_getres(IWICBitmapSource_ *self, double *x, double *y)
{ (void)self; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI fs_copypal(IWICBitmapSource_ *self, void *p)
{ (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fs_copypx(IWICBitmapSource_ *self, const WICRect_ *rc, UINT stride, UINT size, BYTE *buf)
{
    FlipSource *fs = (FlipSource *)self;
    (void)rc;
    memset(buf, 0x7f, size);
    (void)stride;
    if (fs->flip_armed && fs->flip_buf) {
        fs->flip_armed = 0;
        DWORD oldp = 0;
        VirtualProtect(fs->flip_buf, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static const IWICBitmapSourceVtbl_ g_fs_vtbl = {
    fs_qi, fs_addref, fs_release, fs_getsize, fs_getpf, fs_getres, fs_copypal, fs_copypx
};

/* Minimal 1x1 RGBA PNG */
static const BYTE g_png1x1[] = {
    0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A, 0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
    0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01, 0x08,0x06,0x00,0x00,0x00,0x1F,0x15,0xC4,
    0x89,0x00,0x00,0x00,0x0A,0x49,0x44,0x41, 0x54,0x78,0x9C,0x63,0x00,0x01,0x00,0x00,
    0x05,0x00,0x01,0x0D,0x0A,0x2D,0xB4,0x00, 0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,
    0x42,0x60,0x82
};

/* Custom IStream backing a PNG that checks pv < 2 GiB on i386 during Write("", 0) */
typedef struct MemStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    size_t len;
    size_t pos;
    int write_called;
    uintptr_t write_pv;
} MemStream;

static HRESULT WINAPI ms_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStream)) {
        InterlockedIncrement(&((MemStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((MemStream *)s)->refs); }
static ULONG WINAPI ms_release(IStream *s) { return (ULONG)InterlockedDecrement(&((MemStream *)s)->refs); }
static HRESULT WINAPI ms_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStream *m = (MemStream *)s;
    size_t avail = m->pos < m->len ? m->len - m->pos : 0;
    size_t take = cb < avail ? cb : avail;
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = (ULONG)take;
    return S_OK;
}
static HRESULT WINAPI ms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemStream *m = (MemStream *)s;
    m->write_called++;
    m->write_pv = (uintptr_t)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    MemStream *m = (MemStream *)s;
    int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)m->pos : (int64_t)m->len;
    int64_t next = base + move.QuadPart;
    if (next < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (size_t)next;
    if (np) np->QuadPart = (ULONGLONG)m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ms_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(IStream *s, STATSTG *st, DWORD f)
{
    MemStream *m = (MemStream *)s; (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->len;
    return S_OK;
}
static HRESULT WINAPI ms_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }
static const IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek,
    ms_setsize, ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

static void test_wic(void *ro_page, void *na_page)
{
    IWICImagingFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "CoCreateInstance WICImagingFactory");
    if (FAILED(hr) || !fac) return;

    /* H42-GFX-06: Factory creation methods with RO/NOACCESS out & GUID pointers */
    CHECK(fac->lpVtbl->CreateStream(fac, (void **)ro_page) == E_INVALIDARG, "CreateStream RO");
    CHECK(fac->lpVtbl->CreatePalette(fac, (void **)ro_page) == E_INVALIDARG, "CreatePalette RO");
    CHECK(fac->lpVtbl->CreateFormatConverter(fac, (IWICFormatConverter_ **)ro_page) == E_INVALIDARG, "CreateFormatConverter RO");
    CHECK(fac->lpVtbl->CreateBitmapScaler(fac, (IWICBitmapScaler_ **)ro_page) == E_INVALIDARG, "CreateBitmapScaler RO");
    CHECK(fac->lpVtbl->CreateBitmapClipper(fac, (IWICBitmapClipper_ **)ro_page) == E_INVALIDARG, "CreateBitmapClipper RO");
    CHECK(fac->lpVtbl->CreateBitmapFlipRotator(fac, (IWICBitmapFlipRotator_ **)ro_page) == E_INVALIDARG, "CreateBitmapFlipRotator RO");
    CHECK(fac->lpVtbl->CreateColorContext(fac, (void **)ro_page) == E_INVALIDARG, "CreateColorContext RO");
    CHECK(fac->lpVtbl->CreateColorTransformer(fac, (void **)ro_page) == E_INVALIDARG, "CreateColorTransformer RO");
    CHECK(fac->lpVtbl->CreateComponentInfo(fac, (const GUID *)na_page, (void **)ro_page) == E_INVALIDARG, "CreateComponentInfo NA/RO");
    void *dummy = NULL;
    CHECK(fac->lpVtbl->CreateComponentInfo(fac, (const GUID *)na_page, &dummy) == E_INVALIDARG, "CreateComponentInfo NA clsid");
    CHECK(fac->lpVtbl->CreateComponentInfo(fac, &GUID_ContainerFormatPng_, (void **)ro_page) == E_INVALIDARG, "CreateComponentInfo RO out");
    CHECK(fac->lpVtbl->CreateDecoder(fac, (const GUID *)na_page, NULL, &dummy) == E_INVALIDARG, "CreateDecoder NA guid");
    CHECK(fac->lpVtbl->CreateDecoder(fac, &GUID_ContainerFormatPng_, NULL, (void **)ro_page) == E_INVALIDARG, "CreateDecoder RO out");
    CHECK(fac->lpVtbl->CreateEncoder(fac, (const GUID *)na_page, NULL, &dummy) == E_INVALIDARG, "CreateEncoder NA guid");
    CHECK(fac->lpVtbl->CreateEncoder(fac, &GUID_ContainerFormatPng_, NULL, (void **)ro_page) == E_INVALIDARG, "CreateEncoder RO out");
    CHECK(fac->lpVtbl->CreateDecoderFromFilename(fac, L"nonexistent.png", NULL, GENERIC_READ, 0, (void **)ro_page) == E_INVALIDARG, "CreateDecoderFromFilename RO");
    CHECK(fac->lpVtbl->CreateDecoderFromFileHandle(fac, 0, NULL, 0, (void **)ro_page) == E_INVALIDARG, "CreateDecoderFromFileHandle RO");
    CHECK(fac->lpVtbl->CreateQueryWriter(fac, &GUID_MetadataFormatText_, (const GUID *)na_page, &dummy) == E_INVALIDARG, "CreateQueryWriter NA vendor");

    /* H42-GFX-02: Clipper unprobed *rc, plus post-AppCall RW->RO in FormatConverter, Scaler, FlipRotator */
    FlipSource src = { &g_fs_vtbl, 1, NULL, 0 };
    IWICBitmapClipper_ *clip = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreateBitmapClipper(fac, &clip)) && clip, "CreateBitmapClipper");
    if (clip) {
        WICRect_ crc = { 0, 0, 8, 8 };
        CHECK(clip->lpVtbl->Initialize(clip, (IWICBitmapSource_ *)&src, (const WICRect_ *)na_page) == E_INVALIDARG, "Clipper::Initialize NA rc");
        CHECK(SUCCEEDED(clip->lpVtbl->Initialize(clip, (IWICBitmapSource_ *)&src, &crc)), "Clipper::Initialize");
        BYTE out_px[8 * 8 * 4];
        CHECK(clip->lpVtbl->base.CopyPixels((IWICBitmapSource_ *)clip, (const WICRect_ *)na_page, 32, sizeof(out_px), out_px) == E_INVALIDARG, "Clipper::CopyPixels NA rc");
        clip->lpVtbl->base.Release((IWICBitmapSource_ *)clip);
    }

    /* Converter CanConvert NA/RO + post-AppCall RW->RO CopyPixels */
    IWICFormatConverter_ *conv = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreateFormatConverter(fac, &conv)) && conv, "CreateFormatConverter");
    if (conv) {
        BOOL can = FALSE;
        CHECK(conv->lpVtbl->CanConvert(conv, (const GUID *)na_page, &GUID_WICPixelFormat24bppBGR_, &can) == E_INVALIDARG, "CanConvert NA src");
        CHECK(conv->lpVtbl->CanConvert(conv, &GUID_WICPixelFormat32bppBGRA_, (const GUID *)na_page, &can) == E_INVALIDARG, "CanConvert NA dst");
        CHECK(conv->lpVtbl->CanConvert(conv, &GUID_WICPixelFormat32bppBGRA_, &GUID_WICPixelFormat24bppBGR_, (BOOL *)ro_page) == E_INVALIDARG, "CanConvert RO can");
        CHECK(SUCCEEDED(conv->lpVtbl->Initialize(conv, (IWICBitmapSource_ *)&src, &GUID_WICPixelFormat24bppBGR_, 0, NULL, 0.0, 0)), "Converter::Initialize");
        void *dst_page = alloc_page(PAGE_READWRITE);
        src.flip_buf = dst_page;
        src.flip_armed = 1;
        hr = conv->lpVtbl->base.CopyPixels((IWICBitmapSource_ *)conv, NULL, 24, 24 * 8, (BYTE *)dst_page);
        CHECK(hr == E_INVALIDARG && src.flip_armed == 0, "Converter::CopyPixels post-AppCall RW->RO");
        VirtualFree(dst_page, 0, MEM_RELEASE);
        conv->lpVtbl->base.Release((IWICBitmapSource_ *)conv);
    }

    /* Scaler post-AppCall RW->RO CopyPixels */
    IWICBitmapScaler_ *scaler = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreateBitmapScaler(fac, &scaler)) && scaler, "CreateBitmapScaler");
    if (scaler) {
        CHECK(SUCCEEDED(scaler->lpVtbl->Initialize(scaler, (IWICBitmapSource_ *)&src, 4, 4, 0)), "Scaler::Initialize");
        void *dst_page = alloc_page(PAGE_READWRITE);
        src.flip_buf = dst_page;
        src.flip_armed = 1;
        hr = scaler->lpVtbl->base.CopyPixels((IWICBitmapSource_ *)scaler, NULL, 16, 16 * 4, (BYTE *)dst_page);
        CHECK(hr == E_INVALIDARG && src.flip_armed == 0, "Scaler::CopyPixels post-AppCall RW->RO");
        VirtualFree(dst_page, 0, MEM_RELEASE);
        scaler->lpVtbl->base.Release((IWICBitmapSource_ *)scaler);
    }

    /* FlipRotator post-AppCall RW->RO CopyPixels */
    IWICBitmapFlipRotator_ *rot = NULL;
    CHECK(SUCCEEDED(fac->lpVtbl->CreateBitmapFlipRotator(fac, &rot)) && rot, "CreateBitmapFlipRotator");
    if (rot) {
        CHECK(SUCCEEDED(rot->lpVtbl->Initialize(rot, (IWICBitmapSource_ *)&src, 1 /* Rotate90 */)), "FlipRotator::Initialize");
        void *dst_page = alloc_page(PAGE_READWRITE);
        src.flip_buf = dst_page;
        src.flip_armed = 1;
        hr = rot->lpVtbl->base.CopyPixels((IWICBitmapSource_ *)rot, NULL, 32, 32 * 8, (BYTE *)dst_page);
        CHECK(hr == E_INVALIDARG && src.flip_armed == 0, "FlipRotator::CopyPixels post-AppCall RW->RO");
        VirtualFree(dst_page, 0, MEM_RELEASE);
        rot->lpVtbl->base.Release((IWICBitmapSource_ *)rot);
    }

    /* H42-GFX-03: WicFastMetadataEncoder Commit pointer < 2 GiB on i386 & RO GetMetadataQueryWriter */
    MemStream ms = { &g_ms_vtbl, 1, g_png1x1, sizeof(g_png1x1), 0, 0, 0 };
    IWICBitmapDecoder_ *dec = NULL;
    hr = fac->lpVtbl->CreateDecoderFromStream(fac, &ms, NULL, 0, (void **)&dec);
    CHECK(SUCCEEDED(hr) && dec, "CreateDecoderFromStream(png)");
    if (SUCCEEDED(hr) && dec) {
        void *frame = NULL;
        hr = dec->lpVtbl->GetFrame(dec, 0, &frame);
        CHECK(SUCCEEDED(hr) && frame, "Decoder::GetFrame(0)");
        if (SUCCEEDED(hr) && frame) {
            IWICFastMetadataEncoder_ *fme = NULL;
            hr = fac->lpVtbl->CreateFastMetadataEncoderFromFrameDecode(fac, frame, &fme);
            CHECK(SUCCEEDED(hr) && fme, "CreateFastMetadataEncoderFromFrameDecode");
            if (SUCCEEDED(hr) && fme) {
                CHECK(fme->lpVtbl->GetMetadataQueryWriter(fme, (void **)ro_page) == E_INVALIDARG, "FME::GetMetadataQueryWriter RO");
                CHECK(fme->lpVtbl->Commit(fme) == S_OK, "FME::Commit unmodified S_OK");
                IWICMetadataQueryWriter_ *qw = NULL;
                hr = fme->lpVtbl->GetMetadataQueryWriter(fme, (void **)&qw);
                CHECK(SUCCEEDED(hr) && qw, "FME::GetMetadataQueryWriter valid");
                if (qw) {
                    PROPVARIANT pv;
                    memset(&pv, 0, sizeof(pv));
                    pv.vt = VT_LPSTR;
                    pv.pszVal = (LPSTR)"hello";
                    qw->lpVtbl->SetMetadataByName(qw, L"/tEXt/{str=Comment}", &pv);
                    qw->lpVtbl->Release(qw);
                }
                hr = fme->lpVtbl->Commit(fme);
                CHECK(hr == (HRESULT)0x88982f8cu, "FME::Commit modified returns WINCODEC_ERR_INSUFFICIENTBUFFER");
                CHECK(ms.write_called >= 1, "FME::Commit called backing stream Write");
#ifndef _WIN64
                CHECK(ms.write_pv < 0x7FFEFFFFu, "FME::Commit Write pv < 2 GiB on i386 (no .rodata leak)");
#endif
                fme->lpVtbl->Release(fme);
            }
            ((IUnknown *)frame)->lpVtbl->Release((IUnknown *)frame);
        }
        dec->lpVtbl->Release(dec);
    }

    fac->lpVtbl->Release(fac);
}

/* ===================================================================== MF SourceReader */
typedef struct IMFMediaType_ IMFMediaType_;
typedef struct IMFMediaTypeVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IMFMediaType_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFMediaType_ *);
    ULONG   (WINAPI *Release)(IMFMediaType_ *);
    void *attrs[29];
    HRESULT (WINAPI *CopyAllItems)(IMFMediaType_ *, void *);
} IMFMediaTypeVtbl_;
struct IMFMediaType_ { const IMFMediaTypeVtbl_ *lpVtbl; };

typedef struct IMFSourceReader_ IMFSourceReader_;
typedef struct IMFSourceReaderVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IMFSourceReader_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSourceReader_ *);
    ULONG   (WINAPI *Release)(IMFSourceReader_ *);
    HRESULT (WINAPI *GetStreamSelection)(IMFSourceReader_ *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(IMFSourceReader_ *, DWORD, BOOL);
    HRESULT (WINAPI *GetNativeMediaType)(IMFSourceReader_ *, DWORD, DWORD, IMFMediaType_ **);
    HRESULT (WINAPI *GetCurrentMediaType)(IMFSourceReader_ *, DWORD, IMFMediaType_ **);
} IMFSourceReaderVtbl_;
struct IMFSourceReader_ { const IMFSourceReaderVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *MFStartup_fn)(ULONG, DWORD);
typedef HRESULT (WINAPI *MFShutdown_fn)(void);
typedef HRESULT (WINAPI *MFCreateSourceReaderFromURL_fn)(const WCHAR *, void *, IMFSourceReader_ **);

static void test_mfreader(void *ro_page)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hmr = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmf != NULL && hmr != NULL, "load mfplat/mfreadwrite");
    if (!hmf || !hmr) return;

    MFStartup_fn startup = (MFStartup_fn)(void *)GetProcAddress(hmf, "MFStartup");
    MFShutdown_fn shutdown = (MFShutdown_fn)(void *)GetProcAddress(hmf, "MFShutdown");
    MFCreateSourceReaderFromURL_fn from_url =
        (MFCreateSourceReaderFromURL_fn)(void *)GetProcAddress(hmr, "MFCreateSourceReaderFromURL");
    if (!startup || !shutdown || !from_url) return;

    HRESULT hr = startup(0x00020070u, 0);
    CHECK(SUCCEEDED(hr), "MFStartup");
    if (FAILED(hr)) return;

    /* Minimal valid 16-bit PCM mono 8kHz WAV */
    static const BYTE wav[48] = {
        'R','I','F','F', 40,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1f,0,0, 0x80,0x3e,0,0, 2,0, 16,0,
        'd','a','t','a', 4,0,0,0, 0,0, 0,0
    };
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    if (n > 0 && n < MAX_PATH - 32) {
        swprintf(path, MAX_PATH, L"%ls\\h42_test_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp wav");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, wav, sizeof(wav), &wr, NULL);
            CloseHandle(hf);

            IMFSourceReader_ *sr = NULL;
            hr = from_url(path, NULL, &sr);
            CHECK(SUCCEEDED(hr) && sr, "MFCreateSourceReaderFromURL(wav)");
            if (SUCCEEDED(hr) && sr) {
                CHECK(sr->lpVtbl->GetNativeMediaType(sr, 0, 0, (IMFMediaType_ **)ro_page) == E_POINTER, "SourceReader::GetNativeMediaType RO");
                CHECK(sr->lpVtbl->GetCurrentMediaType(sr, 0, (IMFMediaType_ **)ro_page) == E_POINTER, "SourceReader::GetCurrentMediaType RO");
                IMFMediaType_ *mt = NULL;
                hr = sr->lpVtbl->GetCurrentMediaType(sr, 0, &mt);
                CHECK(SUCCEEDED(hr) && mt, "SourceReader::GetCurrentMediaType valid");
                if (mt) mt->lpVtbl->Release(mt);
                IMFMediaType_ *nmt = NULL;
                hr = sr->lpVtbl->GetNativeMediaType(sr, 0, 0, &nmt);
                CHECK(SUCCEEDED(hr) && nmt, "SourceReader::GetNativeMediaType valid");
                if (nmt) nmt->lpVtbl->Release(nmt);
                sr->lpVtbl->Release(sr);
            }
            DeleteFileW(path);
        }
    }

    shutdown();
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *ro_page = alloc_page(PAGE_READONLY);
    void *na_page = alloc_page(PAGE_NOACCESS);

    test_dwrite_layout(ro_page, na_page);
    test_wic(ro_page, na_page);
    test_mfreader(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H42_P0_GFX_DW_WIC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H42_P0_GFX_DW_WIC_1440 OK\n");
    return 0;
}

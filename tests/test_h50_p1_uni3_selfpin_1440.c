/*
 * Dual-arch regression test for Hunt 50 P1 H50-UNI-03 (tt::SelfPin<T> + tt::ComBoxNode),
 * H50-UNI-04 (guest-staged IStream partial read/write in ole32_propset, oleaut32_ext, propsys),
 * and H50-UNI-08 (msxml bstr8/bstr8n + oleaut32_ext u16_to_bstr).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <propsys.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H50_SEH 0xE0500001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h50_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H50_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Partial-transfer + low-address-verifying guest IStream ---- */
typedef struct PartialStream {
    IStream iface;
    volatile LONG refs;
    BYTE *buf;
    ULONG size;
    ULONG cap;
    ULONG pos;
    ULONG max_read;
    ULONG max_write;
    ULONG read_calls;
    ULONG write_calls;
    ULONG bad_ptr_count;
    BOOL raise_on_read;
    BOOL raise_on_write;
    ULONG fail_read_after; /* if > 0, return E_FAIL on Read after this many bytes read */
    HANDLE block_ev;     /* if set, Read signals ready_ev and waits here (for TerminateThread test) */
    HANDLE ready_ev;
    volatile LONG rel_during_term;
} PartialStream;

static void check_guest_ptr(PartialStream *s, const void *p)
{
    if (!p) return;
    if (sizeof(void *) == 4 && ((uintptr_t)p >= 0x80000000u)) {
        s->bad_ptr_count++;
    }
}

static HRESULT WINAPI ps_qi(IStream *iface, REFIID riid, void **ppv)
{
    PartialStream *s = (PartialStream *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) ||
        IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&s->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IStream *iface)
{
    return (ULONG)InterlockedIncrement(&((PartialStream *)iface)->refs);
}
static ULONG WINAPI ps_release(IStream *iface)
{
    PartialStream *s = (PartialStream *)iface;
    if (s->block_ev) InterlockedIncrement(&s->rel_during_term);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI ps_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *s = (PartialStream *)iface;
    s->read_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbRead);
    if (pcbRead) *pcbRead = 0;
    if (s->block_ev) {
        if (s->ready_ev) SetEvent(s->ready_ev);
        WaitForSingleObject(s->block_ev, 5000);
        return E_ABORT;
    }
    if (s->raise_on_read) RaiseException(EXC_H50_SEH, 0, 0, NULL);
    if (s->fail_read_after && s->pos >= s->fail_read_after) return E_FAIL;
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    if (s->pos >= s->size) return S_FALSE;
    ULONG avail = s->size - s->pos;
    ULONG want = cb < avail ? cb : avail;
    if (s->max_read && want > s->max_read) want = s->max_read;
    if (want) memcpy(pv, s->buf + s->pos, want);
    s->pos += want;
    if (pcbRead) *pcbRead = want;
    return want > 0 ? S_OK : S_FALSE;
}
static HRESULT WINAPI ps_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *s = (PartialStream *)iface;
    s->write_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbWritten);
    if (pcbWritten) *pcbWritten = 0;
    if (s->raise_on_write) RaiseException(EXC_H50_SEH, 0, 0, NULL);
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    ULONG want = cb;
    if (s->max_write && want > s->max_write) want = s->max_write;
    ULONG end = s->pos + want;
    if (end > s->cap) {
        ULONG ncap = s->cap ? s->cap * 2 : 1024;
        while (ncap < end) ncap *= 2;
        BYTE *nb = (BYTE *)realloc(s->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = ncap;
    }
    if (want) memcpy(s->buf + s->pos, pv, want);
    s->pos += want;
    if (s->pos > s->size) s->size = s->pos;
    if (pcbWritten) *pcbWritten = want;
    return S_OK;
}
static HRESULT WINAPI ps_seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    PartialStream *s = (PartialStream *)iface;
    check_guest_ptr(s, newpos);
    LONGLONG base = 0;
    if (origin == STREAM_SEEK_SET) base = 0;
    else if (origin == STREAM_SEEK_CUR) base = (LONGLONG)s->pos;
    else if (origin == STREAM_SEEK_END) base = (LONGLONG)s->size;
    else return STG_E_INVALIDFUNCTION;
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)np;
    return S_OK;
}
static HRESULT WINAPI ps_setsize(IStream *iface, ULARGE_INTEGER libNewSize)
{
    PartialStream *s = (PartialStream *)iface;
    ULONG n = (ULONG)libNewSize.QuadPart;
    if (n > s->cap) {
        BYTE *nb = (BYTE *)realloc(s->buf, n);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = n;
    }
    if (n > s->size) memset(s->buf + s->size, 0, n - s->size);
    s->size = n;
    return S_OK;
}
static HRESULT WINAPI ps_copyto(IStream *i, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{
    (void)i; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL;
}
static HRESULT WINAPI ps_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI ps_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ps_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{
    (void)i; (void)o; (void)c; (void)t; return STG_E_INVALIDFUNCTION;
}
static HRESULT WINAPI ps_stat(IStream *iface, STATSTG *st, DWORD flags)
{
    PartialStream *s = (PartialStream *)iface;
    (void)flags;
    check_guest_ptr(s, st);
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    st->grfMode = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    return S_OK;
}
static HRESULT WINAPI ps_clone(IStream *i, IStream **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release,
    ps_read, ps_write, ps_seek, ps_setsize, ps_copyto,
    ps_commit, ps_revert, ps_lock, ps_lock, ps_stat, ps_clone
};

static void ps_init(PartialStream *s, ULONG max_r, ULONG max_w)
{
    memset(s, 0, sizeof *s);
    s->iface.lpVtbl = &g_ps_vtbl;
    s->refs = 1;
    s->max_read = max_r;
    s->max_write = max_w;
}
static void ps_free(PartialStream *s)
{
    free(s->buf);
    s->buf = NULL;
}

/* ---- 1. ole32_propset: partial IStream read/write + SEH unwind ---- */
static void test_ole32_propset(void)
{
    PartialStream stm;
    ps_init(&stm, 7, 5);

    IPropertyStorage *ps = NULL;
    HRESULT hr = StgCreatePropStg((IUnknown *)&stm.iface, &FMTID_UserDefinedProperties,
                                  NULL, PROPSETFLAG_DEFAULT, 0, &ps);
    CHECK(hr == S_OK && ps != NULL, "StgCreatePropStg hr=0x%lx", (unsigned long)hr);
    CHECK(stm.write_calls > 1, "partial writes exercised (%lu)", (unsigned long)stm.write_calls);
    CHECK(stm.bad_ptr_count == 0, "all IStream ptrs <2GiB (bad=%lu)", (unsigned long)stm.bad_ptr_count);

    if (ps) {
        PROPSPEC specs[2];
        PROPVARIANT vals[2];
        specs[0].ulKind = PRSPEC_PROPID;
        specs[0].propid = 10;
        specs[1].ulKind = PRSPEC_LPWSTR;
        specs[1].lpwstr = (LPOLESTR)L"PartialKey";
        PropVariantInit(&vals[0]);
        PropVariantInit(&vals[1]);
        vals[0].vt = VT_I4;
        vals[0].lVal = 0x12345678;
        vals[1].vt = VT_LPWSTR;
        vals[1].pwszVal = (LPWSTR)L"Hello Partial PropertySet Stream!";

        hr = IPropertyStorage_WriteMultiple(ps, 2, specs, vals, 100);
        CHECK(hr == S_OK, "WriteMultiple hr=0x%lx", (unsigned long)hr);
        hr = IPropertyStorage_Commit(ps, STGC_DEFAULT);
        CHECK(hr == S_OK, "Commit hr=0x%lx", (unsigned long)hr);

        /* SEH unwind inside Commit must not leak or corrupt PropStg */
        vals[0].lVal = 999;
        IPropertyStorage_WriteMultiple(ps, 1, &specs[0], &vals[0], 100);
        stm.raise_on_write = TRUE;
        int caught = 0;
        RUN_CATCH(caught, (void)IPropertyStorage_Commit(ps, STGC_DEFAULT));
        CHECK(caught == 1, "Commit SEH caught");
        stm.raise_on_write = FALSE;

        IPropertyStorage_Release(ps);
    }

    /* Re-open via partial 7-byte reads */
    stm.pos = 0;
    stm.read_calls = 0;
    IPropertyStorage *ps2 = NULL;
    hr = StgOpenPropStg((IUnknown *)&stm.iface, &FMTID_UserDefinedProperties,
                        PROPSETFLAG_DEFAULT, 0, &ps2);
    CHECK(hr == S_OK && ps2 != NULL, "StgOpenPropStg hr=0x%lx", (unsigned long)hr);
    CHECK(stm.read_calls > 1, "partial reads exercised (%lu)", (unsigned long)stm.read_calls);
    CHECK(stm.bad_ptr_count == 0, "all IStream ptrs <2GiB after read (bad=%lu)", (unsigned long)stm.bad_ptr_count);

    if (ps2) {
        PROPSPEC specs[2];
        PROPVARIANT out[2];
        specs[0].ulKind = PRSPEC_PROPID;
        specs[0].propid = 10;
        specs[1].ulKind = PRSPEC_LPWSTR;
        specs[1].lpwstr = (LPOLESTR)L"PartialKey";
        memset(out, 0, sizeof out);
        hr = IPropertyStorage_ReadMultiple(ps2, 2, specs, out);
        CHECK(hr == S_OK, "ReadMultiple hr=0x%lx", (unsigned long)hr);
        CHECK(out[0].vt == VT_I4 && out[0].lVal == 999, "prop 0 vt=%u val=%ld", out[0].vt, (long)out[0].lVal);
        CHECK(out[1].vt == VT_LPWSTR && out[1].pwszVal &&
              wcscmp(out[1].pwszVal, L"Hello Partial PropertySet Stream!") == 0, "prop 1 string match");
        FreePropVariantArray(2, out);
        IPropertyStorage_Release(ps2);
    }
    ps_free(&stm);
}

/* ---- 2. oleaut32_ext: OleFont + OlePicture partial IStream read/write + SEH ---- */
static void test_oleaut32_streams(void)
{
    /* 2a. StdFont IPersistStream Save/Load with 5-byte writes & 7-byte reads */
    FONTDESC fd;
    memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = (LPOLESTR)L"Segoe UI Test";
    fd.cySize.int64 = 120000;
    fd.sWeight = 700;
    fd.sCharset = 0;
    fd.fItalic = TRUE;
    fd.fUnderline = TRUE;
    fd.fStrikethrough = FALSE;

    IFont *font1 = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font1);
    CHECK(hr == S_OK && font1 != NULL, "OleCreateFontIndirect hr=0x%lx", (unsigned long)hr);

    PartialStream fstm;
    ps_init(&fstm, 7, 5);
    if (font1) {
        IPersistStream *pstm = NULL;
        hr = IFont_QueryInterface(font1, &IID_IPersistStream, (void **)&pstm);
        CHECK(hr == S_OK && pstm != NULL, "Font QI IPersistStream hr=0x%lx", (unsigned long)hr);
        if (pstm) {
            hr = IPersistStream_Save(pstm, &fstm.iface, TRUE);
            CHECK(hr == S_OK, "Font IPersistStream::Save partial hr=0x%lx", (unsigned long)hr);
            CHECK(fstm.write_calls > 1, "Font Save used partial writes (%lu)", (unsigned long)fstm.write_calls);
            CHECK(fstm.bad_ptr_count == 0, "Font Save ptrs <2GiB");
            IPersistStream_Release(pstm);
        }
        IFont_Release(font1);
    }

    fstm.pos = 0;
    FONTDESC fd2;
    memset(&fd2, 0, sizeof fd2);
    fd2.cbSizeofstruct = sizeof fd2;
    fd2.lpstrName = (LPOLESTR)L"Arial";
    fd2.cySize.int64 = 80000;
    IFont *font2 = NULL;
    hr = OleCreateFontIndirect(&fd2, &IID_IFont, (void **)&font2);
    if (hr == S_OK && font2) {
        IPersistStream *pstm2 = NULL;
        hr = IFont_QueryInterface(font2, &IID_IPersistStream, (void **)&pstm2);
        if (hr == S_OK && pstm2) {
            hr = IPersistStream_Load(pstm2, &fstm.iface);
            CHECK(hr == S_OK, "Font IPersistStream::Load partial hr=0x%lx", (unsigned long)hr);
            CHECK(fstm.read_calls > 1, "Font Load used partial reads (%lu)", (unsigned long)fstm.read_calls);
            CHECK(fstm.bad_ptr_count == 0, "Font Load ptrs <2GiB");
            BSTR name = NULL;
            BOOL italic = FALSE, under = FALSE;
            SHORT weight = 0;
            IFont_get_Name(font2, &name);
            IFont_get_Italic(font2, &italic);
            IFont_get_Underline(font2, &under);
            IFont_get_Weight(font2, &weight);
            CHECK(name && wcscmp(name, L"Segoe UI Test") == 0, "Font name round-trip");
            CHECK(italic == TRUE && under == TRUE && weight == 700, "Font attrs round-trip");
            if (name) SysFreeString(name);
            IPersistStream_Release(pstm2);
        }
        IFont_Release(font2);
    }
    ps_free(&fstm);

    /* 2b. IPicture SaveAsFile + OleLoadPicture with partial 5B write / 7B read + SEH */
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 2;
    bmi.bmiHeader.biHeight = 2;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 24;
    void *bits = NULL;
    HBITMAP hbmp = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hbmp != NULL, "CreateDIBSection");
    if (hbmp) {
        PICTDESC pd;
        memset(&pd, 0, sizeof pd);
        pd.cbSizeofstruct = sizeof pd;
        pd.picType = PICTYPE_BITMAP;
        pd.bmp.hbitmap = hbmp;
        IPicture *pic1 = NULL;
        hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic1);
        CHECK(hr == S_OK && pic1 != NULL, "OleCreatePictureIndirect hr=0x%lx", (unsigned long)hr);
        if (pic1) {
            PartialStream pstm;
            ps_init(&pstm, 7, 5);
            LONG saved_sz = 0;
            hr = IPicture_SaveAsFile(pic1, &pstm.iface, TRUE, &saved_sz);
            CHECK(hr == S_OK && saved_sz > 54 && (ULONG)saved_sz == pstm.size,
                  "SaveAsFile partial hr=0x%lx sz=%ld buf=%lu", (unsigned long)hr, (long)saved_sz, (unsigned long)pstm.size);
            CHECK(pstm.write_calls > 5, "SaveAsFile used partial writes (%lu)", (unsigned long)pstm.write_calls);
            CHECK(pstm.bad_ptr_count == 0, "SaveAsFile ptrs <2GiB");

            pstm.pos = 0;
            IPicture *pic2 = NULL;
            hr = OleLoadPicture(&pstm.iface, 0, TRUE, &IID_IPicture, (void **)&pic2);
            CHECK(hr == S_OK && pic2 != NULL, "OleLoadPicture partial hr=0x%lx", (unsigned long)hr);
            CHECK(pstm.read_calls > 5, "OleLoadPicture used partial reads (%lu)", (unsigned long)pstm.read_calls);
            CHECK(pstm.bad_ptr_count == 0, "OleLoadPicture ptrs <2GiB");
            if (pic2) {
                SHORT ptype = 0;
                IPicture_get_Type(pic2, &ptype);
                CHECK(ptype == PICTYPE_BITMAP, "Loaded pic type=%d", ptype);

                /* SEH unwind inside IPersistStream::Load on pic2 (tests SelfPin!) */
                IPersistStream *pps = NULL;
                if (IPicture_QueryInterface(pic2, &IID_IPersistStream, (void **)&pps) == S_OK && pps) {
                    pstm.pos = 0;
                    pstm.raise_on_read = TRUE;
                    int caught = 0;
                    RUN_CATCH(caught, (void)IPersistStream_Load(pps, &pstm.iface));
                    CHECK(caught == 1, "IPicture IPersistStream::Load SEH caught");
                    pstm.raise_on_read = FALSE;
                    IPersistStream_Release(pps);
                }
                IPicture_Release(pic2);
            }
            /* Mid-header Read error after 4 partial bytes must fail OleLoadPicture */
            pstm.pos = 0;
            pstm.max_read = 4;
            pstm.fail_read_after = 4;
            IPicture *bad_pic = NULL;
            hr = OleLoadPicture(&pstm.iface, 0, TRUE, &IID_IPicture, (void **)&bad_pic);
            CHECK(FAILED(hr) && bad_pic == NULL, "mid-header Read error rejected hr=0x%lx", (unsigned long)hr);
            pstm.fail_read_after = 0;
            pstm.max_read = 7;

            ps_free(&pstm);
            IPicture_Release(pic1);
        } else {
            DeleteObject(hbmp);
        }
    }
}

/* ---- 3. propsys: MemoryPropertyStore partial IStream Save/Load + SEH + TerminateThread ---- */
typedef HRESULT (WINAPI *PFN_PSCreateMemoryPropertyStore)(REFIID, void **);

typedef struct TermArg {
    IPersistStream *pps;
    PartialStream *stm;
} TermArg;

static DWORD WINAPI term_load_thread(LPVOID param)
{
    TermArg *a = (TermArg *)param;
    (void)IPersistStream_Load(a->pps, &a->stm->iface);
    return 0;
}

static void test_propsys_streams_and_selfpin(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    PFN_PSCreateMemoryPropertyStore pCreate =
        hps ? (PFN_PSCreateMemoryPropertyStore)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    CHECK(pCreate != NULL, "PSCreateMemoryPropertyStore loaded");
    if (!pCreate) return;

    IPropertyStore *store1 = NULL;
    HRESULT hr = pCreate(&IID_IPropertyStore, (void **)&store1);
    CHECK(hr == S_OK && store1 != NULL, "PSCreateMemoryPropertyStore hr=0x%lx", (unsigned long)hr);
    if (!store1) return;

    PROPERTYKEY pk1 = { { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, 2 };
    PROPERTYKEY pk2 = { { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, 3 };
    PROPVARIANT pv1, pv2;
    PropVariantInit(&pv1);
    PropVariantInit(&pv2);
    pv1.vt = VT_UI4;
    pv1.ulVal = 0xCAFEBABEu;
    pv2.vt = VT_LPWSTR;
    pv2.pwszVal = (LPWSTR)L"Propsys Partial Stream Roundtrip Payload";
    CHECK(IPropertyStore_SetValue(store1, &pk1, &pv1) == S_OK, "SetValue pk1");
    CHECK(IPropertyStore_SetValue(store1, &pk2, &pv2) == S_OK, "SetValue pk2");

    PartialStream stm;
    ps_init(&stm, 7, 5);
    IPersistStream *pps1 = NULL;
    hr = IPropertyStore_QueryInterface(store1, &IID_IPersistStream, (void **)&pps1);
    CHECK(hr == S_OK && pps1 != NULL, "QI IPersistStream hr=0x%lx", (unsigned long)hr);
    if (pps1) {
        hr = IPersistStream_Save(pps1, &stm.iface, TRUE);
        CHECK(hr == S_OK, "Propsys IPersistStream::Save partial hr=0x%lx", (unsigned long)hr);
        CHECK(stm.write_calls > 10, "Propsys Save partial writes (%lu)", (unsigned long)stm.write_calls);
        CHECK(stm.bad_ptr_count == 0, "Propsys Save ptrs <2GiB");
        IPersistStream_Release(pps1);
    }
    IPropertyStore_Release(store1);

    /* Load into a fresh MemoryPropertyStore with 7-byte partial reads */
    IPropertyStore *store2 = NULL;
    hr = pCreate(&IID_IPropertyStore, (void **)&store2);
    CHECK(hr == S_OK && store2 != NULL, "PSCreateMemoryPropertyStore #2");
    if (store2) {
        IPersistStream *pps2 = NULL;
        hr = IPropertyStore_QueryInterface(store2, &IID_IPersistStream, (void **)&pps2);
        if (hr == S_OK && pps2) {
            stm.pos = 0;
            hr = IPersistStream_Load(pps2, &stm.iface);
            CHECK(hr == S_OK, "Propsys IPersistStream::Load partial hr=0x%lx", (unsigned long)hr);
            CHECK(stm.read_calls > 10, "Propsys Load partial reads (%lu)", (unsigned long)stm.read_calls);
            CHECK(stm.bad_ptr_count == 0, "Propsys Load ptrs <2GiB");

            PROPVARIANT out1, out2;
            PropVariantInit(&out1);
            PropVariantInit(&out2);
            CHECK(IPropertyStore_GetValue(store2, &pk1, &out1) == S_OK &&
                  out1.vt == VT_UI4 && out1.ulVal == 0xCAFEBABEu, "Propsys pk1 value match");
            CHECK(IPropertyStore_GetValue(store2, &pk2, &out2) == S_OK &&
                  out2.vt == VT_LPWSTR && out2.pwszVal &&
                  wcscmp(out2.pwszVal, L"Propsys Partial Stream Roundtrip Payload") == 0,
                  "Propsys pk2 string match");
            PropVariantClear(&out1);
            PropVariantClear(&out2);

            /* SEH unwind inside Propsys IPersistStream::Load (tests tt::SelfPin<MemoryPropertyStore>) */
            stm.pos = 0;
            stm.raise_on_read = TRUE;
            int caught = 0;
            RUN_CATCH(caught, (void)IPersistStream_Load(pps2, &stm.iface));
            CHECK(caught == 1, "Propsys Load SEH caught");
            stm.raise_on_read = FALSE;

            /* TerminateThread while thread holds tt::SelfPin inside Load: must not crash or hang */
            PartialStream bstm;
            ps_init(&bstm, 7, 5);
            bstm.block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            bstm.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            TermArg targ = { pps2, &bstm };
            HANDLE ht = CreateThread(NULL, 0, term_load_thread, &targ, 0, NULL);
            CHECK(ht != NULL, "CreateThread for TerminateThread SelfPin test");
            if (ht) {
                DWORD wr = WaitForSingleObject(bstm.ready_ev, 3000);
                CHECK(wr == WAIT_OBJECT_0, "worker entered guest IStream::Read");
                CHECK(TerminateThread(ht, 42) != 0, "TerminateThread");
                DWORD jw = WaitForSingleObject(ht, 3000);
                CHECK(jw == WAIT_OBJECT_0, "terminated thread exited cleanly");
                CloseHandle(ht);
            }
            CloseHandle(bstm.block_ev);
            CloseHandle(bstm.ready_ev);
            ps_free(&bstm);

            IPersistStream_Release(pps2);
        }
        IPropertyStore_Release(store2);
    }
    ps_free(&stm);
}

/* ---- 4. msxml bstr8/bstr8n + XML entity escaping round-trip ---- */
static void test_msxml_bstr_and_xml(void)
{
    static const GUID clsid_dom60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_dom60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    IXMLDOMDocument2_put_async(doc, VARIANT_FALSE);
    BSTR xml_in = SysAllocString(L"<root attr=\"a&apos;b&quot;c&amp;d\">x&lt;y&gt;z &apos;quote&apos; \x00E9</root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = IXMLDOMDocument2_loadXML(doc, xml_in, &ok);
    SysFreeString(xml_in);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML hr=0x%lx ok=%d", (unsigned long)hr, (int)ok);

    IXMLDOMElement *root = NULL;
    hr = IXMLDOMDocument2_get_documentElement(doc, &root);
    CHECK(hr == S_OK && root != NULL, "get_documentElement");
    if (root) {
        BSTR txt = NULL;
        hr = IXMLDOMElement_get_text(root, &txt);
        CHECK(hr == S_OK && txt && wcscmp(txt, L"x<y>z 'quote' \x00E9") == 0,
              "msxml bstr8n UTF-8->BSTR round-trip");
        if (txt) SysFreeString(txt);

        BSTR aname = SysAllocString(L"attr");
        VARIANT aval;
        VariantInit(&aval);
        hr = IXMLDOMElement_getAttribute(root, aname, &aval);
        SysFreeString(aname);
        CHECK(hr == S_OK && aval.vt == VT_BSTR && aval.bstrVal &&
              wcscmp(aval.bstrVal, L"a'b\"c&d") == 0, "msxml attr entities round-trip");
        VariantClear(&aval);

        BSTR xout = NULL;
        hr = IXMLDOMElement_get_xml(root, &xout);
        CHECK(hr == S_OK && xout && wcsstr(xout, L"&amp;") != NULL &&
              wcsstr(xout, L"&lt;") != NULL && wcsstr(xout, L"&gt;") != NULL,
              "msxml get_xml escaped entities");
        if (xout) SysFreeString(xout);

        IXMLDOMElement_Release(root);
    }
    IXMLDOMDocument2_Release(doc);
}

/* ---- 5. ole32_ext DataCache (tt::ComBoxNode + tt::SelfPin<DataCacheInner>) ---- */
static void test_ole32_datacache(void)
{
    static const GUID k_null = { 0 };
    IOleCache2 *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &k_null, &IID_IOleCache2, (void **)&cache);
    CHECK(hr == S_OK && cache != NULL, "CreateDataCache hr=0x%lx", (unsigned long)hr);
    if (!cache) return;

    FORMATETC fmt;
    memset(&fmt, 0, sizeof fmt);
    fmt.cfFormat = CF_TEXT;
    fmt.dwAspect = DVASPECT_CONTENT;
    fmt.lindex = -1;
    fmt.tymed = TYMED_HGLOBAL;
    DWORD conn = 0;
    hr = IOleCache2_Cache(cache, &fmt, 0, &conn);
    CHECK(SUCCEEDED(hr) && conn != 0, "DataCache::Cache hr=0x%lx conn=%lu", (unsigned long)hr, (unsigned long)conn);
    if (conn) {
        hr = IOleCache2_Uncache(cache, conn);
        CHECK(hr == S_OK, "DataCache::Uncache hr=0x%lx", (unsigned long)hr);
    }
    IOleCache2_Release(cache);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, h50_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_ole32_propset();
    test_oleaut32_streams();
    test_propsys_streams_and_selfpin();
    test_msxml_bstr_and_xml();
    test_ole32_datacache();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H50_P1_UNI3_SELFPIN_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P1_UNI3_SELFPIN_1440 OK (%d checks)\n", g_pass);
    return 0;
}

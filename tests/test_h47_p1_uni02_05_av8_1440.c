/*
 * Regression test for Hunt 47 P1 batch:
 *  - H47-UNI-02 (src/util/istream_read.h, src/ole32_ole1.cpp, src/shlwapi_stream.cpp, src/mlang.cpp):
 *      guest-staged (<2 GiB on i386) buffers/scalars & partial-transfer loops on IStream Read/Write/Stat/Seek.
 *  - H47-UNI-05 + H47-AV-06 (src/ntdll_csr.cpp, src/ntdll_rtl_range.cpp, src/usp10.cpp, src/dbgeng.cpp):
 *      removal of artificial ceilings (64 MiB / 1M CSR, 1M RtlHashTable buckets, dbgeng module/path caps)
 *      and usp10 locked STL + fault-safe out-param rollback + zero-alloc idle cache eviction.
 *  - H47-AV-08 (src/console_output.cpp, src/ntdll.cpp):
 *      fault-safe guest buffer copies under concurrent VirtualProtect for console cell I/O,
 *      NtQueryInformationFile, and NtQueryVirtualMemory.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

/* ---- Guest-checked PartialStream (verifies <2 GiB on i386 and splits Read/Write into small chunks) ---- */

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    ULONG size;
    ULONG cap;
    ULONG pos;
    ULONG max_read;
    ULONG max_write;
    int stat_notimpl;
    int fail_short_write;
    int saw_bad_ptr;
    int read_calls;
    int write_calls;
    int stat_calls;
    int seek_calls;
} PartialStream;

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

static HRESULT STDMETHODCALLTYPE ps_QI(IStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ps_AddRef(IStream *iface)
{
    PartialStream *s = (PartialStream *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG STDMETHODCALLTYPE ps_Release(IStream *iface)
{
    PartialStream *s = (PartialStream *)iface;
    return (ULONG)InterlockedDecrement(&s->refs);
}

static HRESULT STDMETHODCALLTYPE ps_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *s = (PartialStream *)iface;
    s->read_calls++;
    if (!ptr_guest_ok(pv) || (pcbRead && !ptr_guest_ok(pcbRead))) {
        s->saw_bad_ptr = 1;
        return STG_E_INVALIDPOINTER;
    }
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (s->max_read && take > s->max_read) take = s->max_read;
    if (take) {
        memcpy(pv, s->data + s->pos, take);
        s->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return (take < cb && avail == take) ? S_FALSE : S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *s = (PartialStream *)iface;
    s->write_calls++;
    if (!ptr_guest_ok(pv) || (pcbWritten && !ptr_guest_ok(pcbWritten))) {
        s->saw_bad_ptr = 1;
        return STG_E_INVALIDPOINTER;
    }
    if (s->fail_short_write) {
        if (pcbWritten) *pcbWritten = 0;
        return S_OK;
    }
    ULONG take = cb;
    if (s->max_write && take > s->max_write) take = s->max_write;
    if (s->pos + take > s->cap) {
        ULONG ncap = s->cap ? s->cap * 2 : 256;
        while (ncap < s->pos + take) ncap *= 2;
        BYTE *nb = (BYTE *)realloc(s->data, ncap);
        if (!nb) return E_OUTOFMEMORY;
        s->data = nb;
        s->cap = ncap;
    }
    if (take) {
        memcpy(s->data + s->pos, pv, take);
        s->pos += take;
        if (s->pos > s->size) s->size = s->pos;
    }
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_Seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    PartialStream *s = (PartialStream *)iface;
    s->seek_calls++;
    if (newpos && !ptr_guest_ok(newpos)) {
        s->saw_bad_ptr = 1;
        return STG_E_INVALIDPOINTER;
    }
    int64_t base = 0;
    if (origin == STREAM_SEEK_SET) base = 0;
    else if (origin == STREAM_SEEK_CUR) base = (int64_t)s->pos;
    else if (origin == STREAM_SEEK_END) base = (int64_t)s->size;
    else return STG_E_INVALIDFUNCTION;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_SetSize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_CopyTo(IStream *iface, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)iface; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_Commit(IStream *iface, DWORD f) { (void)iface; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ps_Revert(IStream *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_Lock(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)iface; (void)a; (void)b; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ps_Unlock(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t)
{ (void)iface; (void)a; (void)b; (void)t; return E_NOTIMPL; }

static HRESULT STDMETHODCALLTYPE ps_Stat(IStream *iface, STATSTG *st, DWORD flags)
{
    PartialStream *s = (PartialStream *)iface;
    s->stat_calls++;
    (void)flags;
    if (!ptr_guest_ok(st)) {
        s->saw_bad_ptr = 1;
        return STG_E_INVALIDPOINTER;
    }
    if (s->stat_notimpl) return E_NOTIMPL;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE ps_Clone(IStream *iface, IStream **out) { (void)iface; (void)out; return E_NOTIMPL; }

static IStreamVtbl g_ps_vtbl = {
    ps_QI, ps_AddRef, ps_Release,
    ps_Read, ps_Write, ps_Seek, ps_SetSize, ps_CopyTo,
    ps_Commit, ps_Revert, ps_Lock, ps_Unlock, ps_Stat, ps_Clone
};

static void ps_init(PartialStream *s, ULONG max_r, ULONG max_w)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_ps_vtbl;
    s->refs = 1;
    s->max_read = max_r;
    s->max_write = max_w;
}

static void ps_free(PartialStream *s)
{
    free(s->data);
    s->data = NULL;
}

/* ---- Mock IStorage returning our PartialStream for "\1Ole" ---- */

typedef struct {
    IStorageVtbl *lpVtbl;
    LONG refs;
    PartialStream *stm;
    int created;
} MockStorage;

static HRESULT STDMETHODCALLTYPE ms_QI(IStorage *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) { *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_AddRef(IStorage *i) { return (ULONG)InterlockedIncrement(&((MockStorage *)i)->refs); }
static ULONG STDMETHODCALLTYPE ms_Release(IStorage *i) { return (ULONG)InterlockedDecrement(&((MockStorage *)i)->refs); }
static HRESULT STDMETHODCALLTYPE ms_CreateStream(IStorage *i, const OLECHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream **pp)
{
    MockStorage *m = (MockStorage *)i;
    (void)name; (void)r1; (void)r2;
    if (m->created && !(mode & STGM_CREATE)) return STG_E_FILEALREADYEXISTS;
    m->created = 1;
    if (mode & STGM_CREATE) { m->stm->size = 0; m->stm->pos = 0; }
    ps_AddRef((IStream *)m->stm);
    *pp = (IStream *)m->stm;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_OpenStream(IStorage *i, const OLECHAR *name, void *r1, DWORD mode, DWORD r2, IStream **pp)
{
    MockStorage *m = (MockStorage *)i;
    (void)name; (void)r1; (void)mode; (void)r2;
    if (!m->created) return STG_E_FILENOTFOUND;
    m->stm->pos = 0;
    ps_AddRef((IStream *)m->stm);
    *pp = (IStream *)m->stm;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_Stub(IStorage *i, ...) { (void)i; return E_NOTIMPL; }

static IStorageVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release,
    ms_CreateStream, ms_OpenStream,
    (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub,
    (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub,
    (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub, (void *)ms_Stub,
    (void *)ms_Stub
};

/* ---- 1. H47-UNI-02 tests: shlwapi_stream, ole32_ole1, mlang ---- */

static void test_h47_uni02_streams(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE ml = LoadLibraryA("mlang.dll");
    CHECK(shl != NULL && ole != NULL && ml != NULL);
    if (!shl || !ole || !ml) return;

    /* 1a. shlwapi: IStream_Write / IStream_Reset / IStream_Read / IStream_Size / SHIsEmptyStream / SH*DataBlockList */
    typedef HRESULT (WINAPI *pIStream_Read_t)(IStream *, void *, ULONG);
    typedef HRESULT (WINAPI *pIStream_Write_t)(IStream *, const void *, ULONG);
    typedef HRESULT (WINAPI *pIStream_Reset_t)(IStream *);
    typedef HRESULT (WINAPI *pIStream_Size_t)(IStream *, ULARGE_INTEGER *);
    typedef BOOL    (WINAPI *pSHIsEmptyStream_t)(IStream *);
    typedef BOOL    (WINAPI *pSHAddDataBlock_t)(void **, const void *);
    typedef void    (WINAPI *pSHFreeDataBlockList_t)(void *);
    typedef HRESULT (WINAPI *pSHWriteDataBlockList_t)(IStream *, void *);
    typedef HRESULT (WINAPI *pSHReadDataBlockList_t)(IStream *, void **);
    typedef void   *(WINAPI *pSHFindDataBlock_t)(void *, DWORD);

    pIStream_Read_t  fn_read  = (pIStream_Read_t)GetProcAddress(shl, "IStream_Read");
    pIStream_Write_t fn_write = (pIStream_Write_t)GetProcAddress(shl, "IStream_Write");
    pIStream_Reset_t fn_reset = (pIStream_Reset_t)GetProcAddress(shl, "IStream_Reset");
    pIStream_Size_t  fn_size  = (pIStream_Size_t)GetProcAddress(shl, "IStream_Size");
    pSHIsEmptyStream_t fn_empty = (pSHIsEmptyStream_t)GetProcAddress(shl, "SHIsEmptyStream");
    pSHAddDataBlock_t fn_db_add = (pSHAddDataBlock_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)20);
    pSHFreeDataBlockList_t fn_db_free = (pSHFreeDataBlockList_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)19);
    pSHWriteDataBlockList_t fn_db_wr = (pSHWriteDataBlockList_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)17);
    pSHReadDataBlockList_t fn_db_rd = (pSHReadDataBlockList_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)18);
    pSHFindDataBlock_t fn_db_find = (pSHFindDataBlock_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)22);
    CHECK(fn_read && fn_write && fn_reset && fn_size && fn_empty);
    CHECK(fn_db_add && fn_db_free && fn_db_wr && fn_db_rd && fn_db_find);

    if (fn_read && fn_write && fn_reset && fn_size && fn_empty) {
        PartialStream s;
        ps_init(&s, 3, 5);
        const char msg[] = "Partial-chunk-IStream-payload-0123456";
        char out[sizeof(msg)] = { 0 };
        ULARGE_INTEGER sz = { 0 };

        CHECK(fn_empty((IStream *)&s) == TRUE);
        CHECK(fn_write((IStream *)&s, msg, (ULONG)sizeof(msg)) == S_OK);
        CHECK(s.write_calls > 1);
        CHECK(fn_size((IStream *)&s, &sz) == S_OK && sz.QuadPart == sizeof(msg));
        CHECK(fn_empty((IStream *)&s) == FALSE);

        CHECK(fn_reset((IStream *)&s) == S_OK);
        s.stat_notimpl = 1;
        s.max_read = 4;
        CHECK(fn_empty((IStream *)&s) == FALSE);
        CHECK(s.pos == 0);

        s.max_read = 3;
        CHECK(fn_read((IStream *)&s, out, (ULONG)sizeof(msg)) == S_OK);
        CHECK(s.read_calls > 1);
        CHECK(memcmp(out, msg, sizeof(msg)) == 0);
        CHECK(!s.saw_bad_ptr);
        ps_free(&s);
    }

    if (fn_db_add && fn_db_free && fn_db_wr && fn_db_rd && fn_db_find) {
        struct { DWORD sz, sig; char payload[12]; } item = { 20, 0xA0001234u, "BlockData12" };
        void *dblist = NULL, *dblist2 = NULL;
        CHECK(fn_db_add(&dblist, &item) == TRUE && dblist != NULL);

        PartialStream s;
        ps_init(&s, 3, 5);
        CHECK(fn_db_wr((IStream *)&s, dblist) == S_OK);
        CHECK(s.write_calls > 1);
        s.pos = 0;
        CHECK(fn_db_rd((IStream *)&s, &dblist2) == S_OK && dblist2 != NULL);
        CHECK(s.read_calls > 1);
        void *found = fn_db_find(dblist2, 0xA0001234u);
        CHECK(found != NULL && memcmp((char *)found + 8, "BlockData12", 12) == 0);
        CHECK(!s.saw_bad_ptr);

        /* Oversized (>0xFFFF) header triggers Seek rewind using guest-staged pos */
        DWORD huge = 0x20000u;
        s.pos = 0; s.size = 0;
        CHECK(ps_Write((IStream *)&s, &huge, 4, NULL) == S_OK);
        s.pos = 0; s.seek_calls = 0;
        CHECK(fn_db_rd((IStream *)&s, &dblist2) == S_OK);
        CHECK(s.seek_calls >= 2 && s.pos == 0 && !s.saw_bad_ptr);

        fn_db_free(dblist);
        if (dblist2) fn_db_free(dblist2);
        ps_free(&s);
    }

    /* 1a2. shlwapi FileStream::CopyTo into guest-checked PartialStream (staged &put + partial writes) */
    {
        typedef HRESULT (WINAPI *pSHCreateStreamOnFileA_t)(LPCSTR, DWORD, IStream **);
        pSHCreateStreamOnFileA_t fn_csf = (pSHCreateStreamOnFileA_t)GetProcAddress(shl, "SHCreateStreamOnFileA");
        CHECK(fn_csf != NULL);
        if (fn_csf) {
            char tdir[MAX_PATH], tfile[MAX_PATH];
            GetTempPathA(sizeof(tdir), tdir);
            GetTempFileNameA(tdir, "cp2", 0, tfile);
            const char fpayload[] = "FileStream-CopyTo-PartialStream-Payload!";
            HANDLE fh = CreateFileA(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD bw = 0;
            CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, fpayload, (DWORD)(sizeof(fpayload) - 1), &bw, NULL));
            if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);

            IStream *fstm = NULL;
            CHECK(fn_csf(tfile, STGM_READ | STGM_SHARE_DENY_NONE, &fstm) == S_OK && fstm != NULL);
            if (fstm) {
                PartialStream dst;
                ps_init(&dst, 64, 5);
                ULARGE_INTEGER cb, rd, wr;
                cb.QuadPart = sizeof(fpayload) - 1;
                rd.QuadPart = wr.QuadPart = 0;
                CHECK(IStream_CopyTo(fstm, (IStream *)&dst, cb, &rd, &wr) == S_OK);
                CHECK(rd.QuadPart == sizeof(fpayload) - 1 && wr.QuadPart == sizeof(fpayload) - 1);
                CHECK(dst.write_calls > 1 && !dst.saw_bad_ptr);
                CHECK(dst.size == sizeof(fpayload) - 1 && memcmp(dst.data, fpayload, sizeof(fpayload) - 1) == 0);
                ps_free(&dst);
                IStream_Release(fstm);
            }
            DeleteFileA(tfile);
        }
    }

    /* 1b. ole32_ole1: SetDocumentBitStg / GetDocumentBitStg / WriteOleStg / ReadOleStg */
    typedef HRESULT (WINAPI *pSetDocBit_t)(IStorage *, BOOL);
    typedef HRESULT (WINAPI *pGetDocBit_t)(IStorage *);
    typedef HRESULT (WINAPI *pWriteOleStg_t)(IStorage *, void *, DWORD, IStream **);
    typedef HRESULT (WINAPI *pReadOleStg_t)(IStorage *, DWORD *, DWORD *, DWORD *, void **, IStream **);
    pSetDocBit_t fn_setdoc = (pSetDocBit_t)GetProcAddress(ole, "SetDocumentBitStg");
    pGetDocBit_t fn_getdoc = (pGetDocBit_t)GetProcAddress(ole, "GetDocumentBitStg");
    pWriteOleStg_t fn_wrole = (pWriteOleStg_t)GetProcAddress(ole, "WriteOleStg");
    pReadOleStg_t fn_rdole = (pReadOleStg_t)GetProcAddress(ole, "ReadOleStg");
    CHECK(fn_setdoc && fn_getdoc && fn_wrole && fn_rdole);
    if (fn_setdoc && fn_getdoc && fn_wrole && fn_rdole) {
        PartialStream s;
        ps_init(&s, 3, 5);
        MockStorage stg = { &g_ms_vtbl, 1, &s, 0 };
        CHECK(fn_setdoc((IStorage *)&stg, TRUE) == S_OK);
        CHECK(fn_getdoc((IStorage *)&stg) == S_OK);
        CHECK(fn_setdoc((IStorage *)&stg, FALSE) == S_OK);
        CHECK(fn_getdoc((IStorage *)&stg) == S_FALSE);
        CHECK(fn_wrole((IStorage *)&stg, NULL, 0x12345678u, NULL) == S_OK);
        DWORD flags = 99, uopt = 99, resv = 0;
        CHECK(fn_rdole((IStorage *)&stg, &flags, &uopt, &resv, NULL, NULL) == S_OK);
        CHECK(resv == 0x12345678u);
        CHECK(s.read_calls > 1 && s.write_calls > 1 && s.seek_calls > 0 && !s.saw_bad_ptr);
        ps_free(&s);
    }

    /* 1c. mlang: ConvertStringInIStream & DetectCodepageInIStream on PartialStream */
    typedef HRESULT (WINAPI *pCoInit_t)(void *);
    typedef void    (WINAPI *pCoUninit_t)(void);
    typedef HRESULT (WINAPI *pCoCreate_t)(REFCLSID, void *, DWORD, REFIID, void **);
    pCoInit_t fn_coinit = (pCoInit_t)GetProcAddress(ole, "CoInitialize");
    pCoUninit_t fn_couninit = (pCoUninit_t)GetProcAddress(ole, "CoUninitialize");
    pCoCreate_t fn_cocreate = (pCoCreate_t)GetProcAddress(ole, "CoCreateInstance");
    if (fn_coinit && fn_couninit && fn_cocreate) {
        static const GUID CLSID_CMultiLanguage_ = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F, 0xEA, 0x00, 0xAA, 0x00, 0x3F, 0x86, 0x46 } };
        static const GUID IID_IMultiLanguage2_  = { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7, 0xEC, 0x00, 0xC0, 0x4F, 0x8F, 0x5D, 0x9A } };
        typedef struct { UINT nLangID, nCodePage; INT nDocPercent, nConfidence; } DetectInfo_;
        typedef HRESULT (WINAPI *fn_conv_t)(void *, DWORD *, DWORD, WCHAR *, DWORD, DWORD, IStream *, IStream *);
        typedef HRESULT (WINAPI *fn_det_t)(void *, DWORD, DWORD, IStream *, DetectInfo_ *, int *);
        typedef ULONG   (WINAPI *fn_rel_t)(void *);

        (void)fn_coinit(NULL);
        void *ml2 = NULL;
        HRESULT hr = fn_cocreate(&CLSID_CMultiLanguage_, NULL, CLSCTX_INPROC_SERVER, &IID_IMultiLanguage2_, &ml2);
        CHECK(hr == S_OK && ml2 != NULL);
        if (ml2) {
            void **vt = *(void ***)ml2;
            fn_conv_t conv_stm = (fn_conv_t)vt[18];
            fn_det_t  det_stm  = (fn_det_t)vt[21];
            fn_rel_t  rel_ml   = (fn_rel_t)vt[2];

            PartialStream sin, sout;
            ps_init(&sin, 3, 64);
            ps_init(&sout, 64, 5);
            const char src[] = "Hello Partial MLang Stream!";
            ps_Write((IStream *)&sin, src, (ULONG)(sizeof(src) - 1), NULL);
            sin.pos = 0; sin.read_calls = 0; sout.write_calls = 0;

            DWORD mode = 0;
            CHECK(conv_stm(ml2, &mode, 0, NULL, 65001, 1200, (IStream *)&sin, (IStream *)&sout) == S_OK);
            CHECK(sin.read_calls > 1 && sout.write_calls > 1);
            CHECK(!sin.saw_bad_ptr && !sout.saw_bad_ptr);
            CHECK(sout.size == (sizeof(src) - 1) * 2);
            if (sout.size == (sizeof(src) - 1) * 2) {
                const WCHAR *w = (const WCHAR *)sout.data;
                CHECK(w[0] == L'H' && w[6] == L'P' && w[sizeof(src) - 2] == L'!');
            }

            /* Short write on pstmOut must fail instead of returning S_OK */
            sin.pos = 0;
            sout.fail_short_write = 1;
            mode = 0;
            CHECK(FAILED(conv_stm(ml2, &mode, 0, NULL, 65001, 1200, (IStream *)&sin, (IStream *)&sout)));

            /* DetectCodepageInIStream with UTF-8 BOM & 3-byte partial reads */
            ps_free(&sin);
            ps_init(&sin, 3, 64);
            const unsigned char bom_txt[] = { 0xEF, 0xBB, 0xBF, 'U', 'T', 'F', '8', '-', 't', 'e', 's', 't' };
            ps_Write((IStream *)&sin, bom_txt, (ULONG)sizeof(bom_txt), NULL);
            sin.pos = 0; sin.read_calls = 0;
            DetectInfo_ di = { 0 };
            int scores = 1;
            CHECK(det_stm(ml2, 0, 1252, (IStream *)&sin, &di, &scores) == S_OK);
            CHECK(sin.read_calls > 1 && !sin.saw_bad_ptr && di.nCodePage == 65001);

            /* DetectOutboundCodePageInIStream (IMultiLanguage3 slot 31) with guest-staged Seek + partial reads */
            {
                static const GUID IID_IMultiLanguage3_ = { 0x4E5868AB, 0xB157, 0x4623, { 0x9A, 0xCC, 0x6A, 0x1D, 0x9C, 0xAE, 0xBE, 0x04 } };
                typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
                typedef HRESULT (WINAPI *fn_det_out_t)(void *, DWORD, IStream *, UINT *, UINT, UINT *, UINT *, WCHAR *);
                void *ml3 = NULL;
                CHECK(((qi_t)vt[0])(ml2, &IID_IMultiLanguage3_, &ml3) == S_OK && ml3 != NULL);
                if (ml3) {
                    void **vt3 = *(void ***)ml3;
                    fn_det_out_t det_out = (fn_det_out_t)vt3[31];
                    ps_free(&sin);
                    ps_init(&sin, 3, 64);
                    const WCHAR wsrc[] = L"XXHello Outbound Stream";
                    ps_Write((IStream *)&sin, wsrc, (ULONG)(sizeof(wsrc) - sizeof(WCHAR)), NULL);
                    sin.pos = 4; sin.read_calls = 0; sin.seek_calls = 0;
                    UINT detected[8] = { 0 };
                    UINT ndet = 8;
                    CHECK(det_out(ml3, 0, (IStream *)&sin, NULL, 0, detected, &ndet, NULL) == S_OK);
                    CHECK(sin.read_calls > 1 && sin.seek_calls >= 2 && sin.pos == 4 && !sin.saw_bad_ptr && ndet >= 1);
                    ((fn_rel_t)vt3[2])(ml3);
                }
            }

            ps_free(&sin);
            ps_free(&sout);
            rel_ml(ml2);
        }
        fn_couninit();
    }
}

/* ---- 2. H47-UNI-05 + H47-AV-06 tests: ntdll_csr, ntdll_rtl_range, usp10, dbgeng ---- */

static void test_h47_uni05_av06(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);

    /* 2a. ntdll_csr: >1M args and >64 MiB capture buffers allowed; genuine overflow still rejected */
    typedef struct { ULONG Size; void *Prev; ULONG PtrCount; void *BufEnd; ULONG_PTR Offs[1]; } CSR_BUF_;
    typedef CSR_BUF_ *(WINAPI *pCsrAlloc_t)(ULONG, ULONG);
    typedef void      (WINAPI *pCsrFree_t)(CSR_BUF_ *);
    pCsrAlloc_t csr_alloc = (pCsrAlloc_t)GetProcAddress(ntdll, "CsrAllocateCaptureBuffer");
    pCsrFree_t  csr_free  = (pCsrFree_t)GetProcAddress(ntdll, "CsrFreeCaptureBuffer");
    CHECK(csr_alloc && csr_free);
    if (csr_alloc && csr_free) {
        CSR_BUF_ *b1 = csr_alloc(0x100001u, 64);
        CHECK(b1 != NULL);
        if (b1) csr_free(b1);

        CSR_BUF_ *b2 = csr_alloc(1, 65u * 1024u * 1024u);
        CHECK(b2 != NULL && b2->Size >= 65u * 1024u * 1024u);
        if (b2) csr_free(b2);

        CHECK(csr_alloc(0x40000000u, 64) == NULL);
        CHECK(csr_alloc(1, 0x80000000u) == NULL);
    }

    /* 2b. ntdll_rtl_range: >1M buckets in RtlCreateHashTableEx and RtlExpandHashTable */
    typedef struct { LIST_ENTRY Linkage; ULONG_PTR Signature; } HT_ENTRY_;
    typedef struct {
        ULONG Flags, Shift, TableSize, Pivot, DivisorMask, NumEntries, NonEmptyBuckets, NumEnumerators;
        void *Directory;
    } HT_TABLE_;
    typedef BOOLEAN    (WINAPI *pCreateHTEx_t)(HT_TABLE_ **, ULONG, ULONG, ULONG);
    typedef void       (WINAPI *pDeleteHT_t)(HT_TABLE_ *);
    typedef BOOLEAN    (WINAPI *pExpandHT_t)(HT_TABLE_ *);
    typedef BOOLEAN    (WINAPI *pInsertHT_t)(HT_TABLE_ *, HT_ENTRY_ *, ULONG_PTR, void *);
    typedef HT_ENTRY_ *(WINAPI *pLookupHT_t)(HT_TABLE_ *, ULONG_PTR, void *);
    typedef BOOLEAN    (WINAPI *pRemoveHT_t)(HT_TABLE_ *, HT_ENTRY_ *, void *);

    pCreateHTEx_t ht_create = (pCreateHTEx_t)GetProcAddress(ntdll, "RtlCreateHashTableEx");
    pDeleteHT_t   ht_delete = (pDeleteHT_t)GetProcAddress(ntdll, "RtlDeleteHashTable");
    pExpandHT_t   ht_expand = (pExpandHT_t)GetProcAddress(ntdll, "RtlExpandHashTable");
    pInsertHT_t   ht_insert = (pInsertHT_t)GetProcAddress(ntdll, "RtlInsertEntryHashTable");
    pLookupHT_t   ht_lookup = (pLookupHT_t)GetProcAddress(ntdll, "RtlLookupEntryHashTable");
    pRemoveHT_t   ht_remove = (pRemoveHT_t)GetProcAddress(ntdll, "RtlRemoveEntryHashTable");
    CHECK(ht_create && ht_delete && ht_expand && ht_insert && ht_lookup && ht_remove);
    if (ht_create && ht_delete && ht_expand && ht_insert && ht_lookup && ht_remove) {
        HT_TABLE_ *ht = NULL;
        CHECK(ht_create(&ht, (1u << 20) + 1u, 0, 0) == TRUE && ht != NULL);
        if (ht) {
            CHECK(ht->TableSize == (1u << 21));
            HT_ENTRY_ e = { { NULL, NULL }, 0 };
            CHECK(ht_insert(ht, &e, 0x12345u, NULL) == TRUE);
            CHECK(ht_lookup(ht, 0x12345u, NULL) == &e);
            CHECK(ht_remove(ht, &e, NULL) == TRUE);
            ht_delete(ht);
        }

        HT_TABLE_ *ht2 = NULL;
        CHECK(ht_create(&ht2, 1u << 20, 0, 0) == TRUE && ht2 != NULL);
        if (ht2) {
            CHECK(ht2->TableSize == (1u << 20));
            HT_ENTRY_ e2 = { { NULL, NULL }, 0 };
            CHECK(ht_insert(ht2, &e2, 0xBEEFu, NULL) == TRUE);
            CHECK(ht_expand(ht2) == TRUE && ht2->TableSize == (1u << 21));
            CHECK(ht_lookup(ht2, 0xBEEFu, NULL) == &e2);
            CHECK(ht_remove(ht2, &e2, NULL) == TRUE);
            ht_delete(ht2);
        }

        HT_TABLE_ *ht_ovf = NULL;
        CHECK(ht_create(&ht_ovf, 0x80000001u, 0, 0) == FALSE && ht_ovf == NULL);
    }

    /* 2c. usp10 (H47-AV-06): UspAllocTemp/UspFreeMem, ScriptStringAnalyse RO out-ptr, idle ring eviction */
    HMODULE usp = LoadLibraryA("usp10.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(usp != NULL && gdi != NULL);
    if (usp && gdi) {
        typedef HRESULT (WINAPI *pUspAlloc_t)(int, void **);
        typedef HRESULT (WINAPI *pUspFree_t)(void *);
        typedef HRESULT (WINAPI *pSSA_t)(HDC, const void *, int, int, int, DWORD, int, void *, void *, const int *, void *, const BYTE *, void **);
        typedef HRESULT (WINAPI *pSSFree_t)(void **);
        typedef HRESULT (WINAPI *pSFC_t)(void **);
        typedef HRESULT (WINAPI *pSCGH_t)(HDC, void **, LONG *);
        typedef HDC     (WINAPI *pCreateDC_t)(HDC);
        typedef BOOL    (WINAPI *pDelDC_t)(HDC);
        typedef HFONT   (WINAPI *pCreateFontA_t)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCSTR);
        typedef HGDIOBJ (WINAPI *pSelObj_t)(HDC, HGDIOBJ);
        typedef BOOL    (WINAPI *pDelObj_t)(HGDIOBJ);

        pUspAlloc_t fn_ua = (pUspAlloc_t)GetProcAddress(usp, "UspAllocTemp");
        pUspFree_t  fn_uf = (pUspFree_t)GetProcAddress(usp, "UspFreeMem");
        pSSA_t      fn_ssa = (pSSA_t)GetProcAddress(usp, "ScriptStringAnalyse");
        pSSFree_t   fn_ssf = (pSSFree_t)GetProcAddress(usp, "ScriptStringFree");
        pSFC_t      fn_sfc = (pSFC_t)GetProcAddress(usp, "ScriptFreeCache");
        pSCGH_t     fn_scgh = (pSCGH_t)GetProcAddress(usp, "ScriptCacheGetHeight");
        pCreateDC_t fn_cdc = (pCreateDC_t)GetProcAddress(gdi, "CreateCompatibleDC");
        pDelDC_t    fn_ddc = (pDelDC_t)GetProcAddress(gdi, "DeleteDC");
        pCreateFontA_t fn_cf = (pCreateFontA_t)GetProcAddress(gdi, "CreateFontA");
        pSelObj_t   fn_sel = (pSelObj_t)GetProcAddress(gdi, "SelectObject");
        pDelObj_t   fn_del = (pDelObj_t)GetProcAddress(gdi, "DeleteObject");
        CHECK(fn_ua && fn_uf && fn_ssa && fn_ssf && fn_sfc && fn_scgh);

        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        if (fn_ua && fn_uf && ro) {
            void *p = NULL;
            CHECK(fn_ua(64, &p) == S_OK && p != NULL);
            CHECK(fn_uf(p) == S_OK);
            CHECK(fn_ua(64, (void **)ro) == E_INVALIDARG);
        }
        if (fn_ssa && fn_ssf && fn_cdc && fn_ddc && fn_cf && fn_sel && fn_del && ro) {
            HDC dc = fn_cdc(NULL);
            const WCHAR txt[] = L"Hello";
            void *ssa = NULL;
            CHECK(fn_ssa(dc, txt, 5, 16, -1, 1 /* SSA_GLYPHS */, 0, NULL, NULL, NULL, NULL, NULL, &ssa) == S_OK && ssa != NULL);
            if (ssa) CHECK(fn_ssf(&ssa) == S_OK && ssa == NULL);
            CHECK(fn_ssa(dc, txt, 5, 16, -1, 1, 0, NULL, NULL, NULL, NULL, NULL, (void **)ro) == E_INVALIDARG);

            /* Cycle > IDLE_MAX (16) distinct font heights through caches & fixed idle ring */
            for (int h = 10; h < 34; h++) {
                HFONT f = fn_cf(-h, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Arial");
                HGDIOBJ old = fn_sel(dc, f);
                void *sc = NULL;
                LONG gh = 0;
                CHECK(fn_scgh(dc, &sc, &gh) == S_OK && sc != NULL);
                CHECK(fn_sfc(&sc) == S_OK && sc == NULL);
                fn_sel(dc, old);
                fn_del(f);
            }
            fn_ddc(dc);
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 2d. dbgeng: dynamic module & path enumeration */
    HMODULE dbg = LoadLibraryA("dbgeng.dll");
    CHECK(dbg != NULL);
    if (dbg) {
        typedef HRESULT (WINAPI *pDebugCreate_t)(REFIID, void **);
        pDebugCreate_t fn_dc = (pDebugCreate_t)GetProcAddress(dbg, "DebugCreate");
        CHECK(fn_dc != NULL);
        if (fn_dc) {
            static const GUID IID_IDebugClient_  = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
            static const GUID IID_IDebugSymbols_ = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };
            void *client = NULL;
            CHECK(fn_dc(&IID_IDebugClient_, &client) == S_OK && client != NULL);
            if (client) {
                void **cvt = *(void ***)client;
                typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
                typedef ULONG   (WINAPI *rel_t)(void *);
                typedef HRESULT (WINAPI *attach_t)(void *, uint64_t, ULONG, ULONG);
                typedef HRESULT (WINAPI *endsess_t)(void *, ULONG);
                CHECK(((attach_t)cvt[12])(client, 0, GetCurrentProcessId(), 1 | 4 /* NONINVASIVE | NO_SUSPEND */) == S_OK);
                void *syms = NULL;
                CHECK(((qi_t)cvt[0])(client, &IID_IDebugSymbols_, &syms) == S_OK && syms != NULL);
                if (syms) {
                    void **svt = *(void ***)syms;
                    typedef HRESULT (WINAPI *num_t)(void *, ULONG *, ULONG *);
                    typedef HRESULT (WINAPI *names_t)(void *, ULONG, uint64_t, char *, ULONG, ULONG *, char *, ULONG, ULONG *, char *, ULONG, ULONG *);
                    ULONG loaded = 0, unloaded = 0;
                    CHECK(((num_t)svt[12])(syms, &loaded, &unloaded) == S_OK && loaded >= 1);
                    char img[512] = { 0 }, mod[128] = { 0 };
                    ULONG img_n = 0, mod_n = 0;
                    if (loaded >= 1) {
                        CHECK(((names_t)svt[16])(syms, 0, 0, img, sizeof(img), &img_n, mod, sizeof(mod), &mod_n, NULL, 0, NULL) == S_OK);
                        CHECK(img_n > 1 && img[0] != 0);
                    }
                    ((rel_t)svt[2])(syms);
                }
                ((endsess_t)cvt[26])(client, 2 /* DEBUG_END_ACTIVE_DETACH */);
                ((rel_t)cvt[2])(client);
            }
        }
    }
}

/* ---- 3. H47-AV-08 tests: console_output & ntdll concurrent VirtualProtect TOCTOU ---- */

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h47_av08_toctou(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL);
    if (!page) return;

    /* 3a. console_output: normal + faulting + concurrent VirtualProtect race */
    HANDLE csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(csb != INVALID_HANDLE_VALUE);
    if (csb != INVALID_HANDLE_VALUE) {
        COORD pos = { 0, 0 };
        DWORD done = 0;
        const WCHAR wsrc[] = L"ConsoleTOCTOU!";
        WCHAR wdst[32] = { 0 };
        char adst[32] = { 0 };
        WORD attr_src[14], attr_dst[14] = { 0 };
        for (int i = 0; i < 14; i++) attr_src[i] = (WORD)(0x07 + (i & 3));

        CHECK(WriteConsoleOutputCharacterW(csb, wsrc, 14, pos, &done) && done == 14);
        CHECK(ReadConsoleOutputCharacterW(csb, wdst, 14, pos, &done) && done == 14 && memcmp(wdst, wsrc, 14 * 2) == 0);
        CHECK(ReadConsoleOutputCharacterA(csb, adst, 14, pos, &done) && done == 14 && memcmp(adst, "ConsoleTOCTOU!", 14) == 0);
        CHECK(WriteConsoleOutputAttribute(csb, attr_src, 14, pos, &done) && done == 14);
        CHECK(ReadConsoleOutputAttribute(csb, attr_dst, 14, pos, &done) && done == 14 && memcmp(attr_dst, attr_src, sizeof(attr_src)) == 0);

        DWORD old = 0;
        VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
        CHECK(!WriteConsoleOutputCharacterW(csb, (const WCHAR *)page, 16, pos, &done) && GetLastError() == ERROR_NOACCESS);
        CHECK(!WriteConsoleOutputCharacterA(csb, (const char *)page, 16, pos, &done) && GetLastError() == ERROR_NOACCESS);
        CHECK(!ReadConsoleOutputCharacterW(csb, (WCHAR *)page, 16, pos, &done) && GetLastError() == ERROR_NOACCESS);
        CHECK(!ReadConsoleOutputCharacterA(csb, (char *)page, 16, pos, &done) && GetLastError() == ERROR_NOACCESS);
        CHECK(!ReadConsoleOutputAttribute(csb, (WORD *)page, 16, pos, &done) && GetLastError() == ERROR_NOACCESS);
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);

        FlipCtx fc = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fc, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            for (int i = 0; i < 600; i++) {
                BOOL ok = WriteConsoleOutputCharacterW(csb, (const WCHAR *)page, 32, pos, &done);
                if (!ok) CHECK(GetLastError() == ERROR_NOACCESS);
                ok = WriteConsoleOutputCharacterA(csb, (const char *)page, 32, pos, &done);
                if (!ok) CHECK(GetLastError() == ERROR_NOACCESS);
                ok = ReadConsoleOutputCharacterW(csb, (WCHAR *)page, 32, pos, &done);
                if (!ok) CHECK(GetLastError() == ERROR_NOACCESS);
                ok = ReadConsoleOutputCharacterA(csb, (char *)page, 32, pos, &done);
                if (!ok) CHECK(GetLastError() == ERROR_NOACCESS);
                ok = ReadConsoleOutputAttribute(csb, (WORD *)page, 32, pos, &done);
                if (!ok) CHECK(GetLastError() == ERROR_NOACCESS);
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        CloseHandle(csb);
    }

    /* 3b. ntdll: NtQueryInformationFile & NtQueryVirtualMemory under concurrent VirtualProtect race */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
    typedef LONG (WINAPI *pNtQIF_t)(HANDLE, IOSB_ *, void *, ULONG, int);
    typedef LONG (WINAPI *pNtQVM_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    pNtQIF_t fn_qif = (pNtQIF_t)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtQVM_t fn_qvm = (pNtQVM_t)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    CHECK(fn_qif && fn_qvm);

    char tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathA(sizeof(tdir), tdir);
    GetTempFileNameA(tdir, "h47", 0, tfile);
    HANDLE fh = CreateFileA(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);

    if (fn_qif && fn_qvm && fh != INVALID_HANDLE_VALUE) {
        FlipCtx fc = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fc, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            IOSB_ iosb = { { 0 }, 0 };
            SIZE_T rlen = 0;
            for (int i = 0; i < 800; i++) {
                LONG st;
                st = fn_qif(fh, &iosb, page, 512, 4 /* FileBasicInformation */);
                CHECK(st == 0 || st == (LONG)0xC0000005u);
                st = fn_qif(fh, &iosb, page, 512, 5 /* FileStandardInformation */);
                CHECK(st == 0 || st == (LONG)0xC0000005u);
                st = fn_qif(fh, &iosb, page, 512, 18 /* FileAllInformation */);
                CHECK(st == 0 || st == (LONG)0x80000005u || st == (LONG)0xC0000005u);
                st = fn_qif(fh, (IOSB_ *)page, (char *)page + 64, 512, 9 /* FileNameInformation */);
                CHECK(st == 0 || st == (LONG)0x80000005u || st == (LONG)0xC0000005u);

                st = fn_qvm((HANDLE)(LONG_PTR)-1, (const void *)ntdll, 0 /* MemoryBasicInformation */, page, 64, &rlen);
                CHECK(st == 0 || st == (LONG)0xC0000005u);
                st = fn_qvm((HANDLE)(LONG_PTR)-1, (const void *)ntdll, 0, (char *)page + 64, 64, (SIZE_T *)page);
                CHECK(st == 0 || st == (LONG)0xC0000005u);
                st = fn_qvm((HANDLE)(LONG_PTR)-1, (const void *)ntdll, 3 /* MemoryRegionInformation */, page, 64, &rlen);
                CHECK(st == 0 || st == (LONG)0xC0000005u);
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
    }
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    DeleteFileA(tfile);
    VirtualFree(page, 0, MEM_RELEASE);
}

int main(void)
{
    test_h47_uni02_streams();
    test_h47_uni05_av06();
    test_h47_av08_toctou();
    if (fails) {
        printf("TEST_H47_P1_UNI02_05_AV8_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H47_P1_UNI02_05_AV8_1440 OK\n");
    return 0;
}

/*
 * Regression tests for Hunt-11 Wave 3D (shlwapi / winrt / combase / security_objects):
 * - H11W-15: Non-throwing fallible buffers & caps in SHReadDataBlockList, SHCreateStreamWrapper,
 *            WinRT DataWriter (WriteBytes/WriteBuffer/WriteString/DetachBuffer), PropertyValue POD arrays
 * - H11W-16: InternalIrotRegister off-lock tt_poke & no *cookie re-read; NdrpFindInterface AppCall
 * - H11W-17: Linear O(N) XmlDocumentImpl::unescape_xml (no O(N^2) scan on '&'-heavy XML)
 * - H11S-13: Large SD @sd: spill export/import EINTR-safe open() across CreateProcess handle inheritance
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <psapi.h>
#include <setjmp.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d] " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== WinRT helpers */
typedef struct HSTRING__ *HSTRING_;
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING_, IUnknown **);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING_, UINT32 *);

static pfn_RoInitialize             g_RoInitialize;
static pfn_RoUninitialize           g_RoUninitialize;
static pfn_RoActivateInstance       g_RoActivateInstance;
static pfn_RoGetActivationFactory   g_RoGetActivationFactory;
static pfn_WindowsCreateString      g_WindowsCreateString;
static pfn_WindowsDeleteString      g_WindowsDeleteString;
static pfn_WindowsGetStringRawBuffer g_WindowsGetStringRawBuffer;

static HSTRING_ mk_hstr_len(const WCHAR *s, UINT32 len)
{
    HSTRING_ h = NULL;
    if (g_WindowsCreateString(s, len, &h) != S_OK) return NULL;
    return h;
}
static HSTRING_ mk_hstr(const WCHAR *s)
{
    return mk_hstr_len(s, (UINT32)wcslen(s));
}

/* ================================================================== H11W-17: XmlDocument unescape_xml O(N) */
static const GUID kIID_IXmlDocument        = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94 } };
static const GUID kIID_IXmlDocumentIO      = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
static const GUID kIID_IXmlNodeSerializer  = { 0x5cc5b382, 0xe6dd, 0x4991, { 0xab,0xef,0x06,0xd8,0xd2,0xe7,0xbd,0x0c } };
static const GUID kIID_IXmlElement         = { 0x2dfb8a1f, 0x6b10, 0x4ef8, { 0x9f,0x83,0xef,0xcc,0xe8,0xfa,0xec,0x37 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *LoadXml)(void *, HSTRING_);
} IXmlDocumentIO_Vtbl;
typedef struct { IXmlDocumentIO_Vtbl *v; } IXmlDocumentIO_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void   *get_Doctype, *get_Implementation;
    HRESULT (WINAPI *get_DocumentElement)(void *, void **);
} IXmlDocument_Vtbl;
typedef struct { IXmlDocument_Vtbl *v; } IXmlDocument_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_TagName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetAttribute)(void *, HSTRING_, HSTRING_ *);
} IXmlElement_Vtbl;
typedef struct { IXmlElement_Vtbl *v; } IXmlElement_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *GetXml)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_InnerText)(void *, HSTRING_ *);
} IXmlNodeSerializer_Vtbl;
typedef struct { IXmlNodeSerializer_Vtbl *v; } IXmlNodeSerializer_t;

static void test_h11w17_xml_unescape(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
    IUnknown *unk = NULL;
    HRESULT hr = g_RoActivateInstance(cls, &unk);
    g_WindowsDeleteString(cls);
    CHECK(hr == S_OK && unk != NULL, "activate XmlDocument hr=0x%lx", (unsigned long)hr);
    if (!unk) return;

    IXmlDocumentIO_t *xio = NULL;
    IXmlDocument_t *xdoc = NULL;
    CHECK(IUnknown_QueryInterface(unk, &kIID_IXmlDocumentIO, (void **)&xio) == S_OK && xio, "QI IXmlDocumentIO");
    CHECK(IUnknown_QueryInterface(unk, &kIID_IXmlDocument, (void **)&xdoc) == S_OK && xdoc, "QI IXmlDocument");
    if (!xio || !xdoc) {
        if (xio) xio->v->Release(xio);
        if (xdoc) xdoc->v->Release(xdoc);
        IUnknown_Release(unk);
        return;
    }

    /* 1. Functional correctness: all 5 entities + unknown + len-10 boundary in attr & text */
    const WCHAR *xml_ent =
        L"<r a=\"&amp;&lt;&gt;&quot;&apos;&unknown;&123456789;\">"
        L"&amp;&lt;&gt;&quot;&apos;&amp;x&123456789;&amp;</r>";
    HSTRING_ h_ent = mk_hstr(xml_ent);
    CHECK(xio->v->LoadXml(xio, h_ent) == S_OK, "LoadXml entities");
    g_WindowsDeleteString(h_ent);

    void *root = NULL;
    CHECK(xdoc->v->get_DocumentElement(xdoc, &root) == S_OK && root, "get_DocumentElement");
    if (root) {
        IXmlElement_t *el = NULL;
        IXmlNodeSerializer_t *ser = NULL;
        CHECK(((IUnknown *)root)->lpVtbl->QueryInterface(root, &kIID_IXmlElement, (void **)&el) == S_OK && el, "QI IXmlElement");
        CHECK(((IUnknown *)root)->lpVtbl->QueryInterface(root, &kIID_IXmlNodeSerializer, (void **)&ser) == S_OK && ser, "QI IXmlNodeSerializer");
        if (el) {
            HSTRING_ ak = mk_hstr(L"a"), av = NULL;
            CHECK(el->v->GetAttribute(el, ak, &av) == S_OK && av, "GetAttribute(a)");
            if (av) {
                UINT32 alen = 0;
                const WCHAR *as = g_WindowsGetStringRawBuffer(av, &alen);
                const WCHAR *want_a = L"&<>\"'&unknown;&123456789;";
                CHECK(alen == wcslen(want_a) && wcscmp(as, want_a) == 0, "attr unescape mismatch");
                g_WindowsDeleteString(av);
            }
            g_WindowsDeleteString(ak);
            el->v->Release(el);
        }
        if (ser) {
            HSTRING_ tv = NULL;
            CHECK(ser->v->get_InnerText(ser, &tv) == S_OK && tv, "get_InnerText");
            if (tv) {
                UINT32 tlen = 0;
                const WCHAR *ts = g_WindowsGetStringRawBuffer(tv, &tlen);
                const WCHAR *want_t = L"&<>\"'&x&123456789;&";
                CHECK(tlen == wcslen(want_t) && wcscmp(ts, want_t) == 0, "text unescape mismatch");
                g_WindowsDeleteString(tv);
            }
            ser->v->Release(ser);
        }
        ((IUnknown *)root)->lpVtbl->Release(root);
    }

    /* 2. O(N) guard: 120,000 '&' characters in text + 40,000 '&' in attribute must finish quickly (<250ms) */
    const UINT32 N_TXT = 120000;
    const UINT32 N_ATR = 40000;
    UINT32 total = 7 + N_ATR + 2 + N_TXT + 4; /* <r a="...">...</r> */
    WCHAR *big = (WCHAR *)malloc((total + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "alloc big xml");
    if (big) {
        UINT32 p = 0;
        memcpy(big + p, L"<r a=\"", 6 * sizeof(WCHAR)); p += 6;
        for (UINT32 i = 0; i < N_ATR; i++) big[p++] = L'&';
        big[p++] = L'"'; big[p++] = L'>';
        for (UINT32 i = 0; i < N_TXT; i++) big[p++] = L'&';
        memcpy(big + p, L"</r>", 4 * sizeof(WCHAR)); p += 4;
        big[p] = 0;

        HSTRING_ h_big = mk_hstr_len(big, p);
        ULONGLONG t0 = GetTickCount64();
        hr = xio->v->LoadXml(xio, h_big);
        ULONGLONG dt = GetTickCount64() - t0;
        g_WindowsDeleteString(h_big);
        free(big);

        CHECK(hr == S_OK, "LoadXml big '&' hr=0x%lx", (unsigned long)hr);
        CHECK(dt < 250, "unescape_xml O(N^2) regression: %llu ms for %u+%u '&'", (unsigned long long)dt, N_TXT, N_ATR);

        root = NULL;
        if (xdoc->v->get_DocumentElement(xdoc, &root) == S_OK && root) {
            IXmlElement_t *el = NULL;
            IXmlNodeSerializer_t *ser = NULL;
            if (((IUnknown *)root)->lpVtbl->QueryInterface(root, &kIID_IXmlElement, (void **)&el) == S_OK && el) {
                HSTRING_ ak = mk_hstr(L"a"), av = NULL;
                if (el->v->GetAttribute(el, ak, &av) == S_OK && av) {
                    UINT32 alen = 0;
                    const WCHAR *as = g_WindowsGetStringRawBuffer(av, &alen);
                    CHECK(alen == N_ATR && as[0] == L'&' && as[N_ATR - 1] == L'&', "big attr len=%u", alen);
                    g_WindowsDeleteString(av);
                } else {
                    CHECK(0, "big GetAttribute failed");
                }
                g_WindowsDeleteString(ak);
                el->v->Release(el);
            }
            if (((IUnknown *)root)->lpVtbl->QueryInterface(root, &kIID_IXmlNodeSerializer, (void **)&ser) == S_OK && ser) {
                HSTRING_ tv = NULL;
                if (ser->v->get_InnerText(ser, &tv) == S_OK && tv) {
                    UINT32 tlen = 0;
                    const WCHAR *ts = g_WindowsGetStringRawBuffer(tv, &tlen);
                    CHECK(tlen == N_TXT && ts[0] == L'&' && ts[N_TXT - 1] == L'&', "big text len=%u", tlen);
                    g_WindowsDeleteString(tv);
                } else {
                    CHECK(0, "big get_InnerText failed");
                }
                ser->v->Release(ser);
            }
            ((IUnknown *)root)->lpVtbl->Release(root);
        }
    }

    xio->v->Release(xio);
    xdoc->v->Release(xdoc);
    IUnknown_Release(unk);
}

/* ================================================================== H11W-15: SHReadDataBlockList + WinRT buffers */
typedef struct { DWORD cbSize; DWORD dwSignature; } DBH_t;

/* Synthetic IStream streaming N identical 65,532-byte (0xfffc) blocks followed by 0 terminator
 * (or raising an SEH exception after throw_after_blocks blocks to test CallRefs unwind cleanup) */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    uint64_t pos;
    uint32_t num_blocks;
    uint32_t block_size; /* must be multiple of 4, <= 0xfffc */
    uint32_t throw_after_blocks;
} HugeBlockStream;

#define TEST_EXC_DB_UNWIND 0xE0003D01u
static jmp_buf g_db_jmp;
static volatile LONG g_db_jmp_armed;

static LONG CALLBACK db_unwind_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == TEST_EXC_DB_UNWIND &&
        InterlockedCompareExchange(&g_db_jmp_armed, 0, 1) == 1) {
        longjmp(g_db_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static HRESULT WINAPI hbs_QI(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        iface->lpVtbl->AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hbs_AddRef(IStream *iface) { return (ULONG)InterlockedIncrement(&((HugeBlockStream *)iface)->refs); }
static ULONG WINAPI hbs_Release(IStream *iface) { return (ULONG)InterlockedDecrement(&((HugeBlockStream *)iface)->refs); }
static HRESULT WINAPI hbs_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    HugeBlockStream *s = (HugeBlockStream *)iface;
    uint64_t total_blocks_bytes = (uint64_t)s->num_blocks * s->block_size;
    uint64_t total_len = total_blocks_bytes + 4;
    ULONG done = 0;
    BYTE *dst = (BYTE *)pv;
    while (done < cb && s->pos < total_len) {
        if (s->pos >= total_blocks_bytes) {
            dst[done++] = 0;
            s->pos++;
            continue;
        }
        uint64_t blk_idx = s->pos / s->block_size;
        if (s->throw_after_blocks && blk_idx >= s->throw_after_blocks) {
            RaiseException(TEST_EXC_DB_UNWIND, 0, 0, NULL);
        }
        uint32_t off = (uint32_t)(s->pos % s->block_size);
        uint32_t rem_in_blk = s->block_size - off;
        ULONG take = cb - done;
        if (take > rem_in_blk) take = rem_in_blk;
        if (off < 8) {
            BYTE hdr[8];
            DWORD sz = s->block_size;
            DWORD sig = 0x10000000u + (DWORD)blk_idx;
            memcpy(hdr, &sz, 4);
            memcpy(hdr + 4, &sig, 4);
            ULONG htake = 8 - off;
            if (htake > take) htake = take;
            memcpy(dst + done, hdr + off, htake);
            done += htake;
            s->pos += htake;
        } else {
            memset(dst + done, 0x5A, take);
            done += take;
            s->pos += take;
        }
    }
    if (pcbRead) *pcbRead = done;
    return done < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI hbs_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pw) { (void)iface; (void)pv; (void)cb; (void)pw; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    HugeBlockStream *s = (HugeBlockStream *)iface;
    if (origin == STREAM_SEEK_SET) s->pos = (uint64_t)move.QuadPart;
    else if (origin == STREAM_SEEK_CUR) s->pos = (uint64_t)((int64_t)s->pos + move.QuadPart);
    else return STG_E_INVALIDFUNCTION;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI hbs_SetSize(IStream *i, ULARGE_INTEGER n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI hbs_CopyTo(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI hbs_Revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Stat(IStream *i, STATSTG *st, DWORD f) { (void)i; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI hbs_Clone(IStream *i, IStream **p) { (void)i; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_hbs_vtbl = {
    hbs_QI, hbs_AddRef, hbs_Release,
    hbs_Read, hbs_Write, hbs_Seek, hbs_SetSize, hbs_CopyTo,
    hbs_Commit, hbs_Revert, hbs_Lock, hbs_Unlock, hbs_Stat, hbs_Clone
};

static const GUID kIID_IDataWriter          = { 0x64b89265, 0xd341, 0x4922, { 0xb3,0x8a,0xdd,0x4a,0xf8,0x80,0x8c,0x4e } };
static const GUID kIID_IClosable            = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID kIID_IBuffer              = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IBufferByteAccess    = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IPropertyValueStatics = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };
static const GUID kIID_IPropertyValue       = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a,0x9b,0x82,0x65,0x4e,0xde,0x7e,0x62 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_UnstoredBufferLength)(void *, uint32_t *);
    HRESULT (WINAPI *get_UnicodeEncoding)(void *, int32_t *);
    HRESULT (WINAPI *put_UnicodeEncoding)(void *, int32_t);
    HRESULT (WINAPI *get_ByteOrder)(void *, int32_t *);
    HRESULT (WINAPI *put_ByteOrder)(void *, int32_t);
    HRESULT (WINAPI *WriteByte)(void *, uint8_t);
    HRESULT (WINAPI *WriteBytes)(void *, uint32_t, const uint8_t *);
    HRESULT (WINAPI *WriteBuffer)(void *, void *);
    HRESULT (WINAPI *WriteBufferRange)(void *, void *, uint32_t, uint32_t);
    HRESULT (WINAPI *WriteBoolean)(void *, uint8_t);
    HRESULT (WINAPI *WriteGuid)(void *, GUID);
    HRESULT (WINAPI *WriteInt16)(void *, int16_t);
    HRESULT (WINAPI *WriteInt32)(void *, int32_t);
    HRESULT (WINAPI *WriteInt64)(void *, int64_t);
    HRESULT (WINAPI *WriteUInt16)(void *, uint16_t);
    HRESULT (WINAPI *WriteUInt32)(void *, uint32_t);
    HRESULT (WINAPI *WriteUInt64)(void *, uint64_t);
    HRESULT (WINAPI *WriteSingle)(void *, float);
    HRESULT (WINAPI *WriteDouble)(void *, double);
    void   *WriteDateTime, *WriteTimeSpan;
    HRESULT (WINAPI *WriteString)(void *, HSTRING_, uint32_t *);
    HRESULT (WINAPI *MeasureString)(void *, HSTRING_, uint32_t *);
    void   *StoreAsync, *FlushAsync;
    HRESULT (WINAPI *DetachBuffer)(void *, void **);
} IDataWriter_Vtbl;
typedef struct { IDataWriter_Vtbl *v; } IDataWriter_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *Close)(void *);
} IClosable_Vtbl;
typedef struct { IClosable_Vtbl *v; } IClosable_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    HRESULT (WINAPI *get_Capacity)(void *, uint32_t *);
    HRESULT (WINAPI *get_Length)(void *, uint32_t *);
    HRESULT (WINAPI *put_Length)(void *, uint32_t);
} IBuffer_Vtbl;
typedef struct { IBuffer_Vtbl *v; } IBuffer_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Buffer)(void *, uint8_t **);
} IBufferByteAccess_Vtbl;
typedef struct { IBufferByteAccess_Vtbl *v; } IBufferByteAccess_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void   *pad[20]; /* CreateEmpty..CreateRect (slots 6..25) */
    HRESULT (WINAPI *CreateUInt8Array)(void *, uint32_t, const uint8_t *, IUnknown **);
    void   *CreateInt16Array, *CreateUInt16Array, *CreateInt32Array;
    HRESULT (WINAPI *CreateUInt32Array)(void *, uint32_t, const uint32_t *, IUnknown **);
} IPropertyValueStatics_Vtbl;
typedef struct { IPropertyValueStatics_Vtbl *v; } IPropertyValueStatics_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetIids, *GetRuntimeClassName, *GetTrustLevel;
    void   *pad[20]; /* get_Type..GetRect (slots 6..25) */
    HRESULT (WINAPI *GetUInt8Array)(void *, uint32_t *, uint8_t **);
    void   *GetInt16Array, *GetUInt16Array, *GetInt32Array;
    HRESULT (WINAPI *GetUInt32Array)(void *, uint32_t *, uint32_t **);
} IPropertyValue_Vtbl;
typedef struct { IPropertyValue_Vtbl *v; } IPropertyValue_t;

static void test_h11w15_buffers(HMODULE shl)
{
    /* 1. SHReadDataBlockList: normal round-trip + 256 MiB cap / TryBuf */
    typedef HRESULT (WINAPI *pfn_read_list)(IStream *, DBH_t **);
    typedef void    (WINAPI *pfn_free_list)(DBH_t *);
    typedef DBH_t  *(WINAPI *pfn_find_blk)(DBH_t *, DWORD);
    typedef HRESULT (WINAPI *pfn_wrap)(BYTE *, DWORD, DWORD, IStream **);

    pfn_read_list fnReadList = (pfn_read_list)GetProcAddress(shl, (const char *)18);
    pfn_free_list fnFreeList = (pfn_free_list)GetProcAddress(shl, (const char *)19);
    pfn_find_blk  fnFindBlk  = (pfn_find_blk)GetProcAddress(shl, (const char *)22);
    pfn_wrap      fnWrap     = (pfn_wrap)GetProcAddress(shl, "SHCreateStreamWrapper");
    CHECK(fnReadList && fnFreeList && fnFindBlk && fnWrap, "shlwapi exports");

    if (fnReadList && fnFreeList && fnFindBlk) {
        /* Normal round-trip with aligned + odd-sized + skipped DB_CONTAINER (~0u) + skipped <8 */
        IStream *ms = SHCreateMemStream(NULL, 0);
        CHECK(ms != NULL, "SHCreateMemStream");
        if (ms) {
            BYTE item1[16]; memset(item1, 0x11, sizeof(item1));
            ((DBH_t *)item1)->cbSize = 16; ((DBH_t *)item1)->dwSignature = 0x101;
            BYTE item2[13]; memset(item2, 0x22, sizeof(item2));
            ((DBH_t *)item2)->cbSize = 13; ((DBH_t *)item2)->dwSignature = 0x202;
            BYTE item_skip[12]; memset(item_skip, 0x33, sizeof(item_skip));
            ((DBH_t *)item_skip)->cbSize = 12; ((DBH_t *)item_skip)->dwSignature = ~0u;
            DWORD tiny = 4, zero = 0;
            ULONG w = 0;
            IStream_Write(ms, item1, sizeof(item1), &w);
            IStream_Write(ms, item2, sizeof(item2), &w);
            IStream_Write(ms, item_skip, sizeof(item_skip), &w);
            IStream_Write(ms, &tiny, 4, &w);
            IStream_Write(ms, &zero, 4, &w);
            LARGE_INTEGER li0 = { 0 };
            IStream_Seek(ms, li0, STREAM_SEEK_SET, NULL);
            DBH_t *list = NULL;
            HRESULT hr = fnReadList(ms, &list);
            CHECK(hr == S_OK && list != NULL, "SHReadDataBlockList normal hr=0x%lx", (unsigned long)hr);
            if (list) {
                DBH_t *f1 = fnFindBlk(list, 0x101);
                DBH_t *f2 = fnFindBlk(list, 0x202);
                CHECK(f1 && f1->cbSize == 16 && ((BYTE *)f1)[15] == 0x11, "find aligned item");
                CHECK(f2 && f2->cbSize == 13 && ((BYTE *)f2)[12] == 0x22 && f2[-1].dwSignature == ~0u && f2[-1].cbSize == 24,
                      "find odd container item");
                CHECK(fnFindBlk(list, ~0u) == NULL, "DB_CONTAINER dropped");
                fnFreeList(list);
            }
            IStream_Release(ms);
        }

        /* Over-256 MiB stream: must succeed dynamically via TryBuf without artificial 256 MiB cap (SIB-ALIM-13) */
        HugeBlockStream hbs;
        memset(&hbs, 0, sizeof(hbs));
        hbs.lpVtbl = &g_hbs_vtbl;
        hbs.refs = 1;
        hbs.block_size = 0xfffc; /* 65532 bytes */
        hbs.num_blocks = 4097;   /* ~256.05 MiB */
        DBH_t *huge_list = NULL;
        HRESULT hr = fnReadList((IStream *)&hbs, &huge_list);
        CHECK(hr == S_OK && huge_list != NULL,
              "SHReadDataBlockList >256 MiB uncapped: hr=0x%lx list=%p", (unsigned long)hr, (void *)huge_list);
        if (huge_list) fnFreeList(huge_list);

        /* Review R1 #2: SEH unwind out of s->Read must free TryBuf out & scratch via CallRefs (no leak) */
        {
            PVOID veh = AddVectoredExceptionHandler(1, db_unwind_veh);
            PROCESS_MEMORY_COUNTERS_EX pmc0, pmc1;
            memset(&pmc0, 0, sizeof(pmc0)); pmc0.cb = sizeof(pmc0);
            memset(&pmc1, 0, sizeof(pmc1)); pmc1.cb = sizeof(pmc1);
            GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc0, sizeof(pmc0));
            int unwound = 0;
            for (int iter = 0; iter < 32; iter++) {
                HugeBlockStream ths;
                memset(&ths, 0, sizeof(ths));
                ths.lpVtbl = &g_hbs_vtbl;
                ths.refs = 1;
                ths.block_size = 0xfffc;
                ths.num_blocks = 128;
                ths.throw_after_blocks = 64; /* ~4 MiB accumulated before SEH unwind (32 * 4 = 128 MiB if leaked) */
                DBH_t *ulist = NULL;
                if (setjmp(g_db_jmp) == 0) {
                    InterlockedExchange(&g_db_jmp_armed, 1);
                    fnReadList((IStream *)&ths, &ulist);
                    InterlockedExchange(&g_db_jmp_armed, 0);
                } else {
                    unwound++;
                }
                if (ulist) fnFreeList(ulist);
            }
            GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc1, sizeof(pmc1));
            if (veh) RemoveVectoredExceptionHandler(veh);
            CHECK(unwound == 32, "SHReadDataBlockList SEH unwind count=%d", unwound);
            SIZE_T delta = pmc1.PrivateUsage > pmc0.PrivateUsage ? (pmc1.PrivateUsage - pmc0.PrivateUsage) : 0;
            CHECK(delta < 48u * 1024u * 1024u, "SHReadDataBlockList SEH unwind leaked %lu bytes", (unsigned long)delta);
        }
    }

    if (fnWrap) {
        IStream *stm = (IStream *)(uintptr_t)0x1;
        BYTE b[4] = { 1, 2, 3, 4 };
        CHECK(fnWrap(b, 0x10000001u, 0, &stm) == E_INVALIDARG && stm == NULL, "SHCreateStreamWrapper unreadable >256 MiB");
        /* Real >256 MiB buffer succeeds uncapped (Push 133 b50c67e5d) and cleans up cleanly */
        const DWORD big_sz = 0x10000001u;
        BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc >256 MiB for SHCreateStreamWrapper");
        if (big) {
            big[0] = 0x5Au;
            big[big_sz - 1] = 0xA5u;
            stm = NULL;
            HRESULT hrw = fnWrap(big, big_sz, 0, &stm);
            CHECK(hrw == S_OK && stm != NULL, "SHCreateStreamWrapper >256 MiB uncapped: hr=0x%lx", (unsigned long)hrw);
            if (stm) {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == (ULONGLONG)big_sz,
                      "SHCreateStreamWrapper >256 MiB Stat cbSize=%llu", (unsigned long long)st.cbSize.QuadPart);
                BYTE first = 0, last = 0;
                ULONG rd = 0;
                CHECK(IStream_Read(stm, &first, 1, &rd) == S_OK && rd == 1 && first == 0x5Au, "SHCreateStreamWrapper >256 MiB first byte");
                LARGE_INTEGER seek_end;
                seek_end.QuadPart = -1;
                CHECK(IStream_Seek(stm, seek_end, STREAM_SEEK_END, NULL) == S_OK, "SHCreateStreamWrapper >256 MiB seek end");
                CHECK(IStream_Read(stm, &last, 1, &rd) == S_OK && rd == 1 && last == 0xA5u, "SHCreateStreamWrapper >256 MiB last byte");
                IStream_Release(stm);
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }

    /* 2. WinRT DataWriter: TryBuf round-trip + WriteBytes/WriteBuffer/WriteString/DetachBuffer + 64 MiB cap */
    HSTRING_ cls_dw = mk_hstr(L"Windows.Storage.Streams.DataWriter");
    IUnknown *dw_unk = NULL;
    HRESULT hr = g_RoActivateInstance(cls_dw, &dw_unk);
    g_WindowsDeleteString(cls_dw);
    CHECK(hr == S_OK && dw_unk != NULL, "activate DataWriter hr=0x%lx", (unsigned long)hr);
    if (dw_unk) {
        IDataWriter_t *dw = NULL;
        IClosable_t *cl = NULL;
        CHECK(IUnknown_QueryInterface(dw_unk, &kIID_IDataWriter, (void **)&dw) == S_OK && dw, "QI IDataWriter");
        CHECK(IUnknown_QueryInterface(dw_unk, &kIID_IClosable, (void **)&cl) == S_OK && cl, "QI IClosable");
        if (dw) {
            /* Functional round-trip */
            uint8_t seq[256];
            for (int i = 0; i < 256; i++) seq[i] = (uint8_t)i;
            CHECK(dw->v->WriteBytes(dw, 1, NULL) == E_POINTER, "WriteBytes NULL");
            CHECK(dw->v->WriteBytes(dw, 0, NULL) == S_OK, "WriteBytes 0");
            CHECK(dw->v->WriteBytes(dw, 256, seq) == S_OK, "WriteBytes 256");
            CHECK(dw->v->WriteByte(dw, 0xEE) == S_OK, "WriteByte");
            CHECK(dw->v->WriteBoolean(dw, 7) == S_OK, "WriteBoolean");
            CHECK(dw->v->put_ByteOrder(dw, 1 /* BigEndian */) == S_OK, "put_ByteOrder BE");
            CHECK(dw->v->WriteUInt16(dw, 0x1234) == S_OK, "WriteUInt16 BE");
            CHECK(dw->v->WriteUInt32(dw, 0x89ABCDEFu) == S_OK, "WriteUInt32 BE");
            CHECK(dw->v->put_UnicodeEncoding(dw, 1 /* Utf16LE */) == S_OK, "put_UnicodeEncoding LE");
            HSTRING_ hs = mk_hstr(L"AB");
            uint32_t cu = 0;
            CHECK(dw->v->WriteString(dw, hs, &cu) == S_OK && cu == 2, "WriteString Utf16LE cu=%u", cu);
            CHECK(dw->v->put_UnicodeEncoding(dw, 2 /* Utf16BE */) == S_OK, "put_UnicodeEncoding BE");
            CHECK(dw->v->WriteString(dw, hs, &cu) == S_OK && cu == 2, "WriteString Utf16BE cu=%u", cu);
            g_WindowsDeleteString(hs);

            void *buf_raw = NULL;
            CHECK(dw->v->DetachBuffer(dw, &buf_raw) == S_OK && buf_raw, "DetachBuffer");
            if (buf_raw) {
                IBuffer_t *ib = (IBuffer_t *)buf_raw;
                uint32_t blen = 0;
                CHECK(ib->v->get_Length(ib, &blen) == S_OK && blen == 256 + 1 + 1 + 2 + 4 + 4 + 4,
                      "detached len=%u", blen);
                IBufferByteAccess_t *ba = NULL;
                if (ib->v->QI(ib, &kIID_IBufferByteAccess, (void **)&ba) == S_OK && ba) {
                    uint8_t *ptr = NULL;
                    CHECK(ba->v->Buffer(ba, &ptr) == S_OK && ptr, "IBufferByteAccess::Buffer");
                    if (ptr && blen == 272) {
                        CHECK(memcmp(ptr, seq, 256) == 0, "WriteBytes payload");
                        CHECK(ptr[256] == 0xEE && ptr[257] == 1, "WriteByte/Boolean payload");
                        CHECK(ptr[258] == 0x12 && ptr[259] == 0x34, "WriteUInt16 BE");
                        CHECK(ptr[260] == 0x89 && ptr[261] == 0xAB && ptr[262] == 0xCD && ptr[263] == 0xEF, "WriteUInt32 BE");
                        CHECK(ptr[264] == 'A' && ptr[265] == 0 && ptr[266] == 'B' && ptr[267] == 0, "Utf16LE");
                        CHECK(ptr[268] == 0 && ptr[269] == 'A' && ptr[270] == 0 && ptr[271] == 'B', "Utf16BE");
                    }
                    ba->v->Release(ba);
                }
                /* Feed detached buffer back via WriteBuffer + WriteBufferRange */
                CHECK(dw->v->WriteBuffer(dw, ib) == S_OK, "WriteBuffer");
                CHECK(dw->v->WriteBufferRange(dw, ib, 256, 8) == S_OK, "WriteBufferRange");
                uint32_t ulen = 0;
                CHECK(dw->v->get_UnstoredBufferLength(dw, &ulen) == S_OK && ulen == 272 + 8, "after WriteBuffer* len=%u", ulen);
                void *buf2 = NULL;
                if (dw->v->DetachBuffer(dw, &buf2) == S_OK && buf2) ((IBuffer_t *)buf2)->v->Release(buf2);
                ib->v->Release(ib);
            }

            /* >64 MiB dynamic growth without artificial cap (68750f9e5) via demand-paged 16 MiB VA block */
            const uint32_t CHUNK = 16u * 1024u * 1024u;
            uint8_t *ro16 = (uint8_t *)VirtualAlloc(NULL, CHUNK, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
            CHECK(ro16 != NULL, "VirtualAlloc 16 MiB");
            if (ro16) {
                int ok_writes = 0;
                for (int k = 0; k < 4; k++) {
                    HRESULT whr = dw->v->WriteBytes(dw, CHUNK, ro16);
                    if (whr == S_OK) ok_writes++;
                    else CHECK(whr == E_OUTOFMEMORY, "16 MiB WriteBytes[%d] unexpected hr=0x%lx", k, (unsigned long)whr);
                }
                if (ok_writes == 4) {
                    HRESULT bhr = dw->v->WriteByte(dw, 0x42);
                    CHECK(bhr == S_OK, "DataWriter >64 MiB WriteByte S_OK (got 0x%lx)", (unsigned long)bhr);
                    uint32_t ulen = 0;
                    CHECK(dw->v->get_UnstoredBufferLength(dw, &ulen) == S_OK && ulen == 4u * CHUNK + 1u,
                          "DataWriter >64 MiB len=%u", ulen);
                }
                VirtualFree(ro16, 0, MEM_RELEASE);
            }
            if (cl) {
                CHECK(cl->v->Close(cl) == S_OK, "DataWriter Close");
                CHECK(dw->v->WriteByte(dw, 1) == (HRESULT)0x80000013u /* RO_E_CLOSED */, "WriteByte after Close");
                cl->v->Release(cl);
            }
            dw->v->Release(dw);
        }
        IUnknown_Release(dw_unk);
    }

    /* 3. WinRT PropertyValue POD array (TryBuf) */
    HSTRING_ cls_pv = mk_hstr(L"Windows.Foundation.PropertyValue");
    IPropertyValueStatics_t *pvs = NULL;
    hr = g_RoGetActivationFactory(cls_pv, &kIID_IPropertyValueStatics, (void **)&pvs);
    g_WindowsDeleteString(cls_pv);
    CHECK(hr == S_OK && pvs != NULL, "get PropertyValueStatics hr=0x%lx", (unsigned long)hr);
    if (pvs) {
        uint8_t arr8[128];
        for (int i = 0; i < 128; i++) arr8[i] = (uint8_t)(i * 3 + 1);
        IUnknown *pv_u = NULL;
        CHECK(pvs->v->CreateUInt8Array(pvs, 128, arr8, &pv_u) == S_OK && pv_u, "CreateUInt8Array");
        if (pv_u) {
            IPropertyValue_t *pv = NULL;
            if (IUnknown_QueryInterface(pv_u, &kIID_IPropertyValue, (void **)&pv) == S_OK && pv) {
                uint32_t out_n = 0; uint8_t *out_p = NULL;
                CHECK(pv->v->GetUInt8Array(pv, &out_n, &out_p) == S_OK && out_n == 128 && out_p && memcmp(out_p, arr8, 128) == 0,
                      "GetUInt8Array round-trip");
                if (out_p) CoTaskMemFree(out_p);
                pv->v->Release(pv);
            }
            IUnknown_Release(pv_u);
        }
        uint32_t arr32[16];
        for (int i = 0; i < 16; i++) arr32[i] = 0xCAFE0000u + (uint32_t)i;
        pv_u = NULL;
        CHECK(pvs->v->CreateUInt32Array(pvs, 16, arr32, &pv_u) == S_OK && pv_u, "CreateUInt32Array");
        if (pv_u) {
            IPropertyValue_t *pv = NULL;
            if (IUnknown_QueryInterface(pv_u, &kIID_IPropertyValue, (void **)&pv) == S_OK && pv) {
                uint32_t out_n = 0; uint32_t *out_p = NULL;
                CHECK(pv->v->GetUInt32Array(pv, &out_n, &out_p) == S_OK && out_n == 16 && out_p && memcmp(out_p, arr32, sizeof(arr32)) == 0,
                      "GetUInt32Array round-trip");
                if (out_p) CoTaskMemFree(out_p);
                pv->v->Release(pv);
            }
            IUnknown_Release(pv_u);
        }
        /* Unreadable large span past stack buffer -> E_POINTER without crashing (68750f9e5) */
        pv_u = (IUnknown *)(uintptr_t)0x1;
        CHECK(pvs->v->CreateUInt8Array(pvs, 64u * 1024u * 1024u + 1u, arr8, &pv_u) == E_POINTER && pv_u == NULL,
              "CreateUInt8Array unreadable span -> E_POINTER");
        pv_u = (IUnknown *)(uintptr_t)0x1;
        CHECK(pvs->v->CreateUInt32Array(pvs, 16u * 1024u * 1024u + 1u, arr32, &pv_u) == E_POINTER && pv_u == NULL,
              "CreateUInt32Array unreadable span -> E_POINTER");
        pvs->v->Release(pvs);
    }
}

/* ================================================================== H11W-16: InternalIrotRegister + NdrpFindInterface */
typedef struct { ULONG ulCntData; BYTE abData[32]; } IrotBuf;
typedef HRESULT (WINAPI *pfn_irot_reg)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
typedef HRESULT (WINAPI *pfn_irot_rev)(DWORD, void **, void **, void **);

typedef struct {
    volatile LONG stop;
    volatile DWORD *cookie_slot;
} StompCtx;

static DWORD WINAPI cookie_stomp_thread(void *arg)
{
    StompCtx *c = (StompCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *(c->cookie_slot) = 0xDEADBEEFu;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    BYTE *page;
} ProtCtx;

static DWORD WINAPI prot_toggle_thread(void *arg)
{
    ProtCtx *c = (ProtCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 0x1000, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(c->page, 0x1000, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(c->page, 0x1000, PAGE_READWRITE, &oldp);
    return 0;
}

typedef int (WINAPI *iid_lookup_fn)(const GUID *, int *);
typedef struct {
    void *pProxyVtblList;
    void *pStubVtblList;
    void *pNamesArray;
    const GUID **pDelegatedIIDs;
    iid_lookup_fn pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2;
    LONG_PTR Filler3;
    LONG_PTR Filler4;
} TestProxyFileInfo;

typedef BOOL (WINAPI *pfn_ndr_find_iface)(const TestProxyFileInfo **, const GUID *, const TestProxyFileInfo **, LONG *);

static const GUID kIID_NdrMatch = { 0x14403d01, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb } };
static const GUID kIID_NdrMiss  = { 0x14403d02, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb } };

typedef struct {
    HANDLE ev_entered;
    HANDLE ev_resumed;
    volatile LONG calls;
} NdrCbState;
static NdrCbState g_ndr_cb;

static int WINAPI ndr_lookup_cb(const GUID *riid, int *pidx)
{
    InterlockedIncrement(&g_ndr_cb.calls);
    if (g_ndr_cb.ev_entered) {
        SetEvent(g_ndr_cb.ev_entered);
        WaitForSingleObject(g_ndr_cb.ev_resumed, 2000);
    }
    /* Nested Win32 calls inside callback */
    (void)GetCurrentThreadId();
    (void)GetTickCount();
    if (riid && memcmp(riid, &kIID_NdrMatch, sizeof(GUID)) == 0) {
        *pidx = 42;
        return 1;
    }
    return 0;
}

typedef struct {
    HANDLE target_thread;
    HANDLE ev_entered;
    HANDLE ev_resumed;
    DWORD susp_ok;
} SuspPeerCtx;

static DWORD WINAPI suspend_peer_thread(void *arg)
{
    SuspPeerCtx *c = (SuspPeerCtx *)arg;
    if (WaitForSingleObject(c->ev_entered, 2000) == WAIT_OBJECT_0) {
        DWORD prev = SuspendThread(c->target_thread);
        if (prev != (DWORD)-1) {
            SwitchToThread();
            ResumeThread(c->target_thread);
            c->susp_ok = 1;
        }
        SetEvent(c->ev_resumed);
    }
    return 0;
}

static void test_h11w16_irot_and_ndr(HMODULE cb)
{
    pfn_irot_reg pReg = (pfn_irot_reg)GetProcAddress(cb, "InternalIrotRegister");
    pfn_irot_rev pRev = (pfn_irot_rev)GetProcAddress(cb, "InternalIrotRevoke");
    CHECK(pReg && pRev, "InternalIrot* exports");
    if (pReg && pRev) {
        IrotBuf key = { 8, "h11w16k!" };
        IrotBuf obj = { 6, "obj16!" };
        IrotBuf mk  = { 5, "mk16!" };
        FILETIME ft = { 10, 20 };

        /* 1. Normal register + revoke */
        DWORD ck = 0; void *ctxt = NULL;
        CHECK(pReg(&key, &obj, &mk, &ft, 0, &ck, &ctxt) == S_OK && ck != 0 && (uintptr_t)ctxt == (uintptr_t)ck,
              "InternalIrotRegister normal");
        CHECK(pRev(ck, &ctxt, NULL, NULL) == S_OK, "InternalIrotRevoke normal");

        /* 2. Stomp race: overwriting *cookie from peer must NEVER corrupt *ctxt_handle */
        volatile DWORD shared_cookie = 0;
        StompCtx sc = { 0, &shared_cookie };
        HANDLE sth = CreateThread(NULL, 0, cookie_stomp_thread, &sc, 0, NULL);
        CHECK(sth != NULL, "spawn stomp thread");
        if (sth) {
            int corrupted = 0;
            for (int i = 0; i < 4000; i++) {
                void *cx = NULL;
                HRESULT hr = pReg(&key, &obj, &mk, &ft, 0, (DWORD *)&shared_cookie, &cx);
                if (hr == S_OK || hr == (HRESULT)0x000401E7) {
                    DWORD got_ck = (DWORD)(uintptr_t)cx;
                    if (got_ck == 0xDEADBEEFu || got_ck == 0) {
                        corrupted++;
                    } else {
                        pRev(got_ck, &cx, NULL, NULL);
                    }
                } else {
                    CHECK(0, "stomp race unexpected hr=0x%lx", (unsigned long)hr);
                    break;
                }
            }
            InterlockedExchange(&sc.stop, 1);
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
            CHECK(corrupted == 0, "InternalIrotRegister re-read stomped *cookie %d times", corrupted);
        }

        /* 3. Concurrent VirtualProtect race on cookie/ctxt page must NEVER trigger tt_host_fault_fatal */
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(page != NULL, "alloc toggle page");
        if (page) {
            ProtCtx pc = { 0, page };
            HANDLE pth = CreateThread(NULL, 0, prot_toggle_thread, &pc, 0, NULL);
            CHECK(pth != NULL, "spawn prot thread");
            if (pth) {
                for (int i = 0; i < 500; i++) {
                    void *cx = NULL;
                    HRESULT hr = pReg(&key, &obj, &mk, &ft, 0, (DWORD *)(page + 0x100), &cx);
                    CHECK(hr == S_OK || hr == (HRESULT)0x000401E7 || hr == E_INVALIDARG,
                          "prot race hr=0x%lx", (unsigned long)hr);
                    if (hr == S_OK || hr == (HRESULT)0x000401E7) {
                        DWORD got_ck = (DWORD)(uintptr_t)cx;
                        if (got_ck) pRev(got_ck, &cx, NULL, NULL);
                    }
                }
                InterlockedExchange(&pc.stop, 1);
                WaitForSingleObject(pth, 5000);
                CloseHandle(pth);
            }
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 4. NdrpFindInterface: AppCall across pIIDLookupRtn with SuspendThread/ResumeThread + nested Win32 */
    pfn_ndr_find_iface pFind = (pfn_ndr_find_iface)GetProcAddress(cb, "NdrpFindInterface");
    CHECK(pFind != NULL, "NdrpFindInterface export");
    if (pFind) {
        TestProxyFileInfo f_cb;
        memset(&f_cb, 0, sizeof(f_cb));
        f_cb.pIIDLookupRtn = ndr_lookup_cb;
        f_cb.TableSize = 1;
        const TestProxyFileInfo *list[] = { &f_cb, NULL };

        HANDLE cur_th = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th,
                              THREAD_SUSPEND_RESUME, FALSE, 0), "DuplicateHandle current thread");
        g_ndr_cb.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_ndr_cb.ev_resumed = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_ndr_cb.calls = 0;

        SuspPeerCtx sp = { cur_th, g_ndr_cb.ev_entered, g_ndr_cb.ev_resumed, 0 };
        HANDLE peer = CreateThread(NULL, 0, suspend_peer_thread, &sp, 0, NULL);
        const TestProxyFileInfo *found = NULL;
        LONG idx = -1;
        BOOL ok = pFind(list, &kIID_NdrMatch, &found, &idx);
        if (peer) { WaitForSingleObject(peer, 5000); CloseHandle(peer); }
        CHECK(ok && found == &f_cb && idx == 42, "NdrpFindInterface match ok=%d idx=%ld", ok, (long)idx);
        CHECK(sp.susp_ok == 1, "SuspendThread during pIIDLookupRtn");

        CloseHandle(g_ndr_cb.ev_entered);
        CloseHandle(g_ndr_cb.ev_resumed);
        g_ndr_cb.ev_entered = NULL;
        g_ndr_cb.ev_resumed = NULL;
        if (cur_th) CloseHandle(cur_th);

        /* Miss path */
        found = (const TestProxyFileInfo *)(uintptr_t)0x1; idx = 99;
        CHECK(!pFind(list, &kIID_NdrMiss, &found, &idx) && found == NULL && idx == 0, "NdrpFindInterface miss");

        /* Unmapped pIIDLookupRtn must return FALSE without faulting */
        TestProxyFileInfo f_bad;
        memset(&f_bad, 0, sizeof(f_bad));
        f_bad.pIIDLookupRtn = (iid_lookup_fn)(uintptr_t)0x12345;
        const TestProxyFileInfo *bad_list[] = { &f_bad, NULL };
        CHECK(!pFind(bad_list, &kIID_NdrMatch, &found, &idx), "NdrpFindInterface bad pIIDLookupRtn");
    }
}

/* ================================================================== H11S-13: Large SD @sd: spill + EINTR */
static int run_sd_child(const char *arg)
{
    uintptr_t hv = (uintptr_t)_strtoui64(arg, NULL, 16);
    HANDLE h = (HANDLE)hv;
    DWORD needed = 0;
    BYTE buf[8192];
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &needed)) {
        printf("CHILD FAIL GetKernelObjectSecurity err=%lu needed=%lu\n",
               (unsigned long)GetLastError(), (unsigned long)needed);
        return 2;
    }
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)buf, &present, &dacl, &defaulted) || !present || !dacl) {
        printf("CHILD FAIL GetSecurityDescriptorDacl present=%d dacl=%p\n", present, (void *)dacl);
        return 3;
    }
    if (dacl->AceCount != 60) {
        printf("CHILD FAIL AceCount=%u expected 60\n", (unsigned)dacl->AceCount);
        return 4;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    HANDLE target_thread;
} EintrCtx;

static DWORD WINAPI eintr_poke_thread(void *arg)
{
    EintrCtx *c = (EintrCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (SuspendThread(c->target_thread) != (DWORD)-1) {
            ResumeThread(c->target_thread);
        }
        Sleep(1);
    }
    return 0;
}

static void test_h11s13_sd_spill_eintr(void)
{
    /* Build a large >1500-byte self-relative SD (60 ACEs) to force @sd: spill file export/import */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS,
                                   0, 0, 0, 0, 0, 0, &sid) && sid, "AllocateAndInitializeSid");
    if (!sid) return;

    DWORD sid_len = GetLengthSid(sid);
    DWORD ace_sz = sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + sid_len;
    DWORD acl_sz = sizeof(ACL) + 60u * ace_sz;
    PACL acl = (PACL)malloc(acl_sz);
    CHECK(acl != NULL && InitializeAcl(acl, acl_sz, ACL_REVISION), "InitializeAcl");
    if (!acl) { FreeSid(sid); return; }
    for (int i = 0; i < 60; i++) {
        if (!AddAccessAllowedAce(acl, ACL_REVISION, EVENT_ALL_ACCESS, sid)) {
            CHECK(0, "AddAccessAllowedAce[%d]", i);
            break;
        }
    }

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSD");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE), "SetSecurityDescriptorDacl");
    DWORD sr_len = 0;
    MakeSelfRelativeSD(&abs_sd, NULL, &sr_len);
    CHECK(sr_len > 1000, "large SD size=%lu must exceed 1000B spill threshold", (unsigned long)sr_len);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), &abs_sd, TRUE };
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW with large SD");

    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);

    HANDLE cur_th = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    EintrCtx ec = { 0, cur_th };
    HANDLE pth = cur_th ? CreateThread(NULL, 0, eintr_poke_thread, &ec, 0, NULL) : NULL;

    for (int iter = 0; iter < 4 && ev; iter++) {
        WCHAR cmd[MAX_PATH + 64];
        wsprintfW(cmd, L"\"%s\" --sd-child %I64x", exe, (unsigned long long)(uintptr_t)ev);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW sd-child[%d] err=%lu", iter, (unsigned long)GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait sd-child[%d]", iter);
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "sd-child[%d] exit=%lu (SD spill import failed?)", iter, (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    if (pth) {
        InterlockedExchange(&ec.stop, 1);
        WaitForSingleObject(pth, 5000);
        CloseHandle(pth);
    }
    if (cur_th) CloseHandle(cur_th);
    if (ev) CloseHandle(ev);
    free(acl);
    FreeSid(sid);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--sd-child") == 0) {
        return run_sd_child(argv[2]);
    }

    HMODULE cb = LoadLibraryA("combase.dll");
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(cb != NULL && shl != NULL, "load combase & shlwapi");
    if (!cb || !shl) return 1;

    g_RoInitialize             = (pfn_RoInitialize)GetProcAddress(cb, "RoInitialize");
    g_RoUninitialize           = (pfn_RoUninitialize)GetProcAddress(cb, "RoUninitialize");
    g_RoActivateInstance       = (pfn_RoActivateInstance)GetProcAddress(cb, "RoActivateInstance");
    g_RoGetActivationFactory   = (pfn_RoGetActivationFactory)GetProcAddress(cb, "RoGetActivationFactory");
    g_WindowsCreateString      = (pfn_WindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    g_WindowsDeleteString      = (pfn_WindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    g_WindowsGetStringRawBuffer = (pfn_WindowsGetStringRawBuffer)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(g_RoInitialize && g_RoActivateInstance && g_RoGetActivationFactory &&
          g_WindowsCreateString && g_WindowsDeleteString && g_WindowsGetStringRawBuffer,
          "combase WinRT exports");
    if (!g_RoInitialize || !g_RoActivateInstance || !g_RoGetActivationFactory ||
        !g_WindowsCreateString || !g_WindowsDeleteString || !g_WindowsGetStringRawBuffer)
        return 1;

    HRESULT hr = g_RoInitialize(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr), "RoInitialize hr=0x%lx", (unsigned long)hr);

    test_h11w17_xml_unescape();
    test_h11w15_buffers(shl);
    test_h11w16_irot_and_ndr(cb);
    test_h11s13_sd_spill_eintr();

    g_RoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H11_W3D_SHL_COM_1440 OK\n");
        return 0;
    }
    printf("TEST_H11_W3D_SHL_COM_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

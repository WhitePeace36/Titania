/*
 * Regression test for sib-h68-cxa-guard Lane C:
 *   - src/mf_ext.h + src/mf_ext.cpp (cached tt_mfx_fn, lock-free io_port/ws2 cold init, 0-spill WINAPI paths)
 *   - src/ole32_moniker.cpp (lock-free MonikerLiveMap cold init, cached api_raw)
 *   - src/xmllite.cpp (lock-free XmlReaderInputObj::live_set & XmlWriterOutputObj::live_map, destroy_cold, constexpr kXmlnsUri/kXmlUri, cached api_xl_raw)
 *   - src/mftransform.cpp (cached PSCreateMemoryPropertyStore / MFCalculateImageSize / reg lookups)
 *   - src/mfsession.cpp (cached MFCalculateImageSize / MFTEnumEx / mmdevapi / reg lookups, lock-free mf_rearm_gap_ms)
 *   - src/ole32_storage.cpp (cached K32 macro, copy_foreign nullable skip_names, lock-free stg_hooks_on)
 * Exercises concurrent cold-init races, functional parity, and x86_64 XMM6-15 callee-saved preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&g_fails); printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

static void make_tmp_path(WCHAR *out, size_t cap, const WCHAR *tag)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) wcscpy(dir, L"C:\\");
    _snwprintf(out, cap, L"%ls%ls_%lu_%lu.tmp", dir, tag, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
}

/* ==================== Minimal COM vtables ==================== */
typedef struct IMFAttributes_c IMFAttributes_c;
typedef struct IMFAttributesVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_c *);
    ULONG   (WINAPI *Release)(IMFAttributes_c *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_c *, const GUID *, void *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_c *, const GUID *, DWORD *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_c *, const GUID *, const void *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_c *, IMFAttributes_c *, DWORD, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_c *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_c *, const GUID *, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_c *, const GUID *, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_c *, const GUID *, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_c *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_c *, const GUID *, WCHAR *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_c *, const GUID *, WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_c *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_c *, const GUID *, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_c *, const GUID *, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_c *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_c *, const GUID *, const void *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_c *, const GUID *);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_c *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_c *, const GUID *, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_c *, const GUID *, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_c *, const GUID *, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_c *, const GUID *, const GUID *);
} IMFAttributesVtbl_c;
struct IMFAttributes_c { const IMFAttributesVtbl_c *lpVtbl; };

typedef struct IMFByteStream_c IMFByteStream_c;
typedef struct IMFByteStreamVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStream_c *);
    ULONG   (WINAPI *Release)(IMFByteStream_c *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_c *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_c *, UINT64 *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_c *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_c *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_c *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_c *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_c *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(IMFByteStream_c *, BYTE *, ULONG, void *, void *);
    HRESULT (WINAPI *EndRead)(IMFByteStream_c *, void *, ULONG *);
    HRESULT (WINAPI *Write)(IMFByteStream_c *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(IMFByteStream_c *, const BYTE *, ULONG, void *, void *);
    HRESULT (WINAPI *EndWrite)(IMFByteStream_c *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(IMFByteStream_c *, int, INT64, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(IMFByteStream_c *);
    HRESULT (WINAPI *Close)(IMFByteStream_c *);
} IMFByteStreamVtbl_c;
struct IMFByteStream_c { const IMFByteStreamVtbl_c *lpVtbl; };

typedef struct IMFTransform_c IMFTransform_c;
typedef struct IMFTransformVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IMFTransform_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFTransform_c *);
    ULONG   (WINAPI *Release)(IMFTransform_c *);
    void *pad[12];
    HRESULT (WINAPI *SetInputType)(IMFTransform_c *, DWORD, void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMFTransform_c *, DWORD, void *, DWORD);
} IMFTransformVtbl_c;
struct IMFTransform_c { const IMFTransformVtbl_c *lpVtbl; };

typedef struct IPropStore_c IPropStore_c;
typedef struct IPropStoreVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IPropStore_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IPropStore_c *);
    ULONG   (WINAPI *Release)(IPropStore_c *);
    HRESULT (WINAPI *GetCount)(IPropStore_c *, DWORD *);
    HRESULT (WINAPI *GetAt)(IPropStore_c *, DWORD, void *);
    HRESULT (WINAPI *GetValue)(IPropStore_c *, const void *, void *);
    HRESULT (WINAPI *SetValue)(IPropStore_c *, const void *, const void *);
    HRESULT (WINAPI *Commit)(IPropStore_c *);
} IPropStoreVtbl_c;
struct IPropStore_c { const IPropStoreVtbl_c *lpVtbl; };

typedef struct IXmlReader_c IXmlReader_c;
typedef struct IXmlReaderVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_c *);
    ULONG   (WINAPI *Release)(IXmlReader_c *);
    HRESULT (WINAPI *SetInput)(IXmlReader_c *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_c *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_c *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_c *, UINT *);
} IXmlReaderVtbl_c;
struct IXmlReader_c { const IXmlReaderVtbl_c *lpVtbl; };

typedef struct IXmlWriter_c IXmlWriter_c;
typedef struct IXmlWriterVtbl_c {
    HRESULT (WINAPI *QueryInterface)(IXmlWriter_c *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXmlWriter_c *);
    ULONG   (WINAPI *Release)(IXmlWriter_c *);
    HRESULT (WINAPI *SetOutput)(IXmlWriter_c *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlWriter_c *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlWriter_c *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(IXmlWriter_c *, IXmlReader_c *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(IXmlWriter_c *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    void *pad_mid[6];
    HRESULT (WINAPI *WriteEndDocument)(IXmlWriter_c *);
    HRESULT (WINAPI *WriteEndElement)(IXmlWriter_c *);
    void *pad_mid2[10];
    HRESULT (WINAPI *WriteStartDocument)(IXmlWriter_c *, UINT);
    HRESULT (WINAPI *WriteStartElement)(IXmlWriter_c *, const WCHAR *, const WCHAR *, const WCHAR *);
    void *pad_end[3];
    HRESULT (WINAPI *Flush)(IXmlWriter_c *);
} IXmlWriterVtbl_c;
struct IXmlWriter_c { const IXmlWriterVtbl_c *lpVtbl; };

/* ==================== 1. mf_ext.h / mf_ext.cpp ==================== */
static HMODULE g_mfplat, g_mf, g_ole32, g_xmllite;

typedef HANDLE  (WINAPI *pfn_MFGetIoPortHandle)(void);
typedef HRESULT (WINAPI *pfn_MFJoinIoPort)(HANDLE);
typedef HRESULT (WINAPI *pfn_MFCreateSystemUnderlyingClock)(IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateURLFromPath)(const WCHAR *, WCHAR **);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFAttributes_c **);
typedef HRESULT (WINAPI *pfn_MFSerializeMediaTypeToStream)(IMFAttributes_c *, IStream *);
typedef HRESULT (WINAPI *pfn_MFDeserializeMediaTypeFromStream)(IStream *, IMFAttributes_c **);
typedef HRESULT (WINAPI *pfn_MFCreatePropertiesFromMediaType)(IMFAttributes_c *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateEvent)(DWORD, const GUID *, HRESULT, const PROPVARIANT *, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFSerializeEvent)(IUnknown *, DWORD *, BYTE **);
typedef HRESULT (WINAPI *pfn_MFDeserializeEvent)(DWORD, const BYTE *, IUnknown **);
typedef HRESULT (WINAPI *pfn_ConvertPropVariant)(PROPVARIANT *, USHORT);
typedef HRESULT (WINAPI *pfn_MFGetAdaptersAddresses)(ULONG, void **);
typedef HRESULT (WINAPI *pfn_MFFreeAdaptersAddresses)(void *);
typedef HRESULT (WINAPI *pfn_MFCreateSocket)(int, int, int, UINT64 *);
typedef HRESULT (WINAPI *pfn_MFCreateSocketListener)(int, USHORT, UINT64 *);
typedef HRESULT (WINAPI *pfn_MFWrapSocket)(void *, void *, void *, void *, void *, void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateFileFromHandle)(DWORD, DWORD, DWORD, HANDLE, void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateReusableByteStream)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreatePMPMediaSession)(DWORD, void *, IUnknown **, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef int     (WINAPI *pfn_closesocket)(UINT_PTR);

static HANDLE g_ioports[4];
static volatile LONG g_mf_thr_go = 0;

static DWORD WINAPI mf_init_race_worker(LPVOID arg)
{
    int idx = (int)(INT_PTR)arg;
    pfn_MFGetIoPortHandle pGetPort = (pfn_MFGetIoPortHandle)GetProcAddress(g_mfplat, "MFGetIoPortHandle");
    pfn_MFCreateSocket pCreateSock = (pfn_MFCreateSocket)GetProcAddress(g_mfplat, "MFCreateSocket");
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    pfn_closesocket pClose = ws2 ? (pfn_closesocket)GetProcAddress(ws2, "closesocket") : NULL;
    while (!InterlockedCompareExchange(&g_mf_thr_go, 0, 0)) SwitchToThread();
    g_ioports[idx] = pGetPort ? pGetPort() : NULL;
    if (pCreateSock) {
        UINT64 s = 0;
        HRESULT hr = pCreateSock(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */, &s);
        CHECK(SUCCEEDED(hr) && s != 0 && s != ~(UINT64)0, "MFCreateSocket thr %d hr=%#lx", idx, (unsigned long)hr);
        if (SUCCEEDED(hr) && pClose) pClose((UINT_PTR)s);
    }
    return 0;
}

typedef struct MfExtCtx {
    HANDLE port;
    HRESULT hr_join_null, hr_join_inv, hr_clock, hr_url, hr_ser, hr_deser, hr_props;
    HRESULT hr_ev_ser, hr_ev_deser, hr_conv, hr_gaa, hr_pmp, hr_file_bs, hr_reuse_bs;
    UINT64 file_len, reuse_pos;
} MfExtCtx;

static void mf_ext_xmm_call(void *p)
{
    MfExtCtx *c = (MfExtCtx *)p;
    pfn_MFGetIoPortHandle pGetPort = (pfn_MFGetIoPortHandle)GetProcAddress(g_mfplat, "MFGetIoPortHandle");
    pfn_MFJoinIoPort pJoin = (pfn_MFJoinIoPort)GetProcAddress(g_mfplat, "MFJoinIoPort");
    pfn_MFCreateSystemUnderlyingClock pClock = (pfn_MFCreateSystemUnderlyingClock)GetProcAddress(g_mfplat, "MFCreateSystemUnderlyingClock");
    pfn_MFCreateURLFromPath pUrl = (pfn_MFCreateURLFromPath)GetProcAddress(g_mfplat, "MFCreateURLFromPath");
    pfn_MFCreateMediaType pMt = (pfn_MFCreateMediaType)GetProcAddress(g_mfplat, "MFCreateMediaType");
    pfn_MFSerializeMediaTypeToStream pSerMt = (pfn_MFSerializeMediaTypeToStream)GetProcAddress(g_mfplat, "MFSerializeMediaTypeToStream");
    pfn_MFDeserializeMediaTypeFromStream pDeserMt = (pfn_MFDeserializeMediaTypeFromStream)GetProcAddress(g_mfplat, "MFDeserializeMediaTypeFromStream");
    pfn_MFCreatePropertiesFromMediaType pProps = (pfn_MFCreatePropertiesFromMediaType)GetProcAddress(g_mfplat, "MFCreatePropertiesFromMediaType");
    pfn_MFCreateEvent pEv = (pfn_MFCreateEvent)GetProcAddress(g_mfplat, "MFCreateEvent");
    pfn_MFSerializeEvent pSerEv = (pfn_MFSerializeEvent)GetProcAddress(g_mfplat, "MFSerializeEvent");
    pfn_MFDeserializeEvent pDeserEv = (pfn_MFDeserializeEvent)GetProcAddress(g_mfplat, "MFDeserializeEvent");
    pfn_ConvertPropVariant pConv = (pfn_ConvertPropVariant)GetProcAddress(g_mf, "ConvertPropVariant");
    pfn_MFGetAdaptersAddresses pGaa = (pfn_MFGetAdaptersAddresses)GetProcAddress(g_mfplat, "MFGetAdaptersAddresses");
    pfn_MFFreeAdaptersAddresses pFreeGaa = (pfn_MFFreeAdaptersAddresses)GetProcAddress(g_mfplat, "MFFreeAdaptersAddresses");
    pfn_MFCreatePMPMediaSession pPmp = (pfn_MFCreatePMPMediaSession)GetProcAddress(g_mf, "MFCreatePMPMediaSession");
    pfn_MFCreateFileFromHandle pFileBs = (pfn_MFCreateFileFromHandle)GetProcAddress(g_mfplat, "MFCreateFileFromHandle");
    pfn_MFCreateReusableByteStream pReuseBs = (pfn_MFCreateReusableByteStream)GetProcAddress(g_mfplat, "MFCreateReusableByteStream");

    typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
    typedef void    (WINAPI *pfn_CoTaskMemFree)(void *);
    pfn_CreateStreamOnHGlobal pCSOH = (pfn_CreateStreamOnHGlobal)GetProcAddress(g_ole32, "CreateStreamOnHGlobal");
    pfn_CoTaskMemFree pCoFree = (pfn_CoTaskMemFree)GetProcAddress(g_ole32, "CoTaskMemFree");

    c->port = pGetPort();
    c->hr_join_null = pJoin(NULL);
    c->hr_join_inv = pJoin(INVALID_HANDLE_VALUE);

    IUnknown *clk = NULL;
    c->hr_clock = pClock(&clk);
    if (clk) clk->lpVtbl->Release(clk);

    WCHAR *url = NULL;
    c->hr_url = pUrl(L"C:\\Windows\\notepad.exe", &url);
    if (url && pCoFree) pCoFree(url);

    IMFAttributes_c *mt = NULL;
    if (pMt && SUCCEEDED(pMt(&mt)) && mt) {
        static const GUID MF_MT_MAJOR = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
        static const GUID MFMediaType_Audio_c = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static const GUID IID_IPropStore_c = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
        mt->lpVtbl->SetGUID(mt, &MF_MT_MAJOR, &MFMediaType_Audio_c);
        IStream *stm = NULL;
        if (pCSOH && SUCCEEDED(pCSOH(NULL, TRUE, &stm)) && stm) {
            c->hr_ser = pSerMt(mt, stm);
            LARGE_INTEGER z = { { 0, 0 } };
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            IMFAttributes_c *mt2 = NULL;
            c->hr_deser = pDeserMt(stm, &mt2);
            if (mt2) mt2->lpVtbl->Release(mt2);
            stm->lpVtbl->Release(stm);
        }
        IPropStore_c *ps = NULL;
        c->hr_props = pProps(mt, &IID_IPropStore_c, (void **)&ps);
        if (ps) ps->lpVtbl->Release(ps);
        mt->lpVtbl->Release(mt);
    }

    IUnknown *ev = NULL;
    if (pEv && SUCCEEDED(pEv(1, &GUID_NULL, S_OK, NULL, &ev)) && ev) {
        DWORD cb = 0; BYTE *buf = NULL;
        c->hr_ev_ser = pSerEv(ev, &cb, &buf);
        if (SUCCEEDED(c->hr_ev_ser) && buf) {
            IUnknown *ev2 = NULL;
            c->hr_ev_deser = pDeserEv(cb, buf, &ev2);
            if (ev2) ev2->lpVtbl->Release(ev2);
            if (pCoFree) pCoFree(buf);
        }
        ev->lpVtbl->Release(ev);
    }

    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_UI4;
    pv.ulVal = 12345;
    c->hr_conv = pConv ? pConv(&pv, VT_UI8) : E_FAIL;

    void *addrs = NULL;
    c->hr_gaa = pGaa ? pGaa(0, &addrs) : E_FAIL;
    if (addrs && pFreeGaa) pFreeGaa(addrs);

    IUnknown *sess = NULL, *enabler = NULL;
    c->hr_pmp = pPmp ? pPmp(0, NULL, &sess, &enabler) : E_FAIL;
    if (sess) sess->lpVtbl->Release(sess);
    if (enabler) enabler->lpVtbl->Release(enabler);

    WCHAR fpath[MAX_PATH];
    make_tmp_path(fpath, MAX_PATH, L"mfbs");
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (hf != INVALID_HANDLE_VALUE && pFileBs && pReuseBs) {
        IMFByteStream_c *hbs = NULL;
        c->hr_file_bs = pFileBs(3 /* READWRITE */, 0, 0, hf, NULL, (void **)&hbs);
        if (SUCCEEDED(c->hr_file_bs) && hbs) {
            const BYTE data[8] = { 'T', 'I', 'T', 'A', 'N', 'I', 'A', '!' };
            ULONG wr = 0;
            hbs->lpVtbl->Write(hbs, data, 8, &wr);
            hbs->lpVtbl->GetLength(hbs, &c->file_len);
            IMFByteStream_c *rbs = NULL;
            c->hr_reuse_bs = pReuseBs(hbs, (void **)&rbs);
            if (SUCCEEDED(c->hr_reuse_bs) && rbs) {
                rbs->lpVtbl->GetCurrentPosition(rbs, &c->reuse_pos);
                rbs->lpVtbl->Close(rbs);
                rbs->lpVtbl->Release(rbs);
            }
            hbs->lpVtbl->Close(hbs);
            hbs->lpVtbl->Release(hbs);
        }
        CloseHandle(hf);
    }
}

static void test_mf_ext(void)
{
    HANDLE thrs[4];
    g_mf_thr_go = 0;
    for (int i = 0; i < 4; i++) thrs[i] = CreateThread(NULL, 0, mf_init_race_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    InterlockedExchange(&g_mf_thr_go, 1);
    WaitForMultipleObjects(4, thrs, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(thrs[i]);
    CHECK(g_ioports[0] != NULL, "MFGetIoPortHandle returned NULL");
    for (int i = 1; i < 4; i++)
        CHECK(g_ioports[i] == g_ioports[0], "MFGetIoPortHandle diverged: %p vs %p", g_ioports[i], g_ioports[0]);

    MfExtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    CHECK(run_check_xmm(mf_ext_xmm_call, &ctx, 0x1111222233334444ULL), "mf_ext clobbered XMM6-15");
    CHECK(ctx.port == g_ioports[0], "MFGetIoPortHandle mismatch");
    CHECK(ctx.hr_join_null == E_INVALIDARG && ctx.hr_join_inv == E_INVALIDARG, "MFJoinIoPort invalid args");
    CHECK(SUCCEEDED(ctx.hr_clock), "MFCreateSystemUnderlyingClock hr=%#lx", (unsigned long)ctx.hr_clock);
    CHECK(SUCCEEDED(ctx.hr_url), "MFCreateURLFromPath hr=%#lx", (unsigned long)ctx.hr_url);
    CHECK(SUCCEEDED(ctx.hr_ser) && SUCCEEDED(ctx.hr_deser), "MFSerialize/DeserializeMediaType hr=%#lx/%#lx",
          (unsigned long)ctx.hr_ser, (unsigned long)ctx.hr_deser);
    CHECK(SUCCEEDED(ctx.hr_props), "MFCreatePropertiesFromMediaType hr=%#lx", (unsigned long)ctx.hr_props);
    CHECK(SUCCEEDED(ctx.hr_ev_ser) && SUCCEEDED(ctx.hr_ev_deser), "MFSerialize/DeserializeEvent hr=%#lx/%#lx",
          (unsigned long)ctx.hr_ev_ser, (unsigned long)ctx.hr_ev_deser);
    CHECK(SUCCEEDED(ctx.hr_conv), "ConvertPropVariant hr=%#lx", (unsigned long)ctx.hr_conv);
    CHECK(SUCCEEDED(ctx.hr_gaa), "MFGetAdaptersAddresses hr=%#lx", (unsigned long)ctx.hr_gaa);
    CHECK(SUCCEEDED(ctx.hr_pmp), "MFCreatePMPMediaSession hr=%#lx", (unsigned long)ctx.hr_pmp);
    CHECK(SUCCEEDED(ctx.hr_file_bs) && ctx.file_len == 8, "HandleByteStream len=%llu", (unsigned long long)ctx.file_len);
    CHECK(SUCCEEDED(ctx.hr_reuse_bs) && ctx.reuse_pos == 8, "ReusableByteStream pos=%llu", (unsigned long long)ctx.reuse_pos);
}

/* ==================== 2. ole32_moniker.cpp ==================== */
typedef HRESULT (WINAPI *pfn_CreateFileMoniker)(LPCOLESTR, LPMONIKER *);
typedef HRESULT (WINAPI *pfn_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, LPMONIKER *);
typedef HRESULT (WINAPI *pfn_CreateAntiMoniker)(LPMONIKER *);
typedef HRESULT (WINAPI *pfn_CreatePointerMoniker)(LPUNKNOWN, LPMONIKER *);
typedef HRESULT (WINAPI *pfn_CreateGenericComposite)(LPMONIKER, LPMONIKER, LPMONIKER *);
typedef HRESULT (WINAPI *pfn_OleSaveToStream)(LPPERSISTSTREAM, LPSTREAM);
typedef HRESULT (WINAPI *pfn_OleLoadFromStream)(LPSTREAM, REFIID, LPVOID *);
typedef HRESULT (WINAPI *pfn_GetClassFile)(LPCOLESTR, CLSID *);
typedef HRESULT (WINAPI *pfn_MkParseDisplayName)(LPBC, LPCOLESTR, ULONG *, LPMONIKER *);
typedef HRESULT (WINAPI *pfn_CreateBindCtx)(DWORD, LPBC *);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);

static volatile LONG g_mk_go = 0;

static void moniker_exercise(void *arg)
{
    (void)arg;
    pfn_CreateFileMoniker pFile = (pfn_CreateFileMoniker)GetProcAddress(g_ole32, "CreateFileMoniker");
    pfn_CreateItemMoniker pItem = (pfn_CreateItemMoniker)GetProcAddress(g_ole32, "CreateItemMoniker");
    pfn_CreateAntiMoniker pAnti = (pfn_CreateAntiMoniker)GetProcAddress(g_ole32, "CreateAntiMoniker");
    pfn_CreateGenericComposite pComp = (pfn_CreateGenericComposite)GetProcAddress(g_ole32, "CreateGenericComposite");
    pfn_OleSaveToStream pSave = (pfn_OleSaveToStream)GetProcAddress(g_ole32, "OleSaveToStream");
    pfn_OleLoadFromStream pLoad = (pfn_OleLoadFromStream)GetProcAddress(g_ole32, "OleLoadFromStream");
    pfn_CreateStreamOnHGlobal pCSOH = (pfn_CreateStreamOnHGlobal)GetProcAddress(g_ole32, "CreateStreamOnHGlobal");

    IMoniker *m1 = NULL, *m2 = NULL, *it = NULL, *an = NULL, *cp = NULL, *pref = NULL, *rel = NULL;
    CHECK(SUCCEEDED(pFile(L"C:\\Dir\\Sub\\FileA.txt", &m1)) && m1, "CreateFileMoniker m1");
    CHECK(SUCCEEDED(pFile(L"C:\\dir\\sub\\FileB.txt", &m2)) && m2, "CreateFileMoniker m2");
    DWORD h1 = 0, h2 = 0;
    CHECK(SUCCEEDED(m1->lpVtbl->Hash(m1, &h1)) && SUCCEEDED(m2->lpVtbl->Hash(m2, &h2)), "FileMoniker::Hash");
    CHECK(m1->lpVtbl->IsEqual(m1, m2) == S_FALSE, "FileMoniker::IsEqual != S_FALSE");
    CHECK(SUCCEEDED(m1->lpVtbl->CommonPrefixWith(m1, m2, &pref)) && pref, "CommonPrefixWith");
    if (pref) pref->lpVtbl->Release(pref);
    CHECK(SUCCEEDED(m1->lpVtbl->RelativePathTo(m1, m2, &rel)) && rel, "RelativePathTo");
    if (rel) rel->lpVtbl->Release(rel);

    CHECK(SUCCEEDED(pItem(L"!", L"Sheet1", &it)) && it, "CreateItemMoniker");
    CHECK(SUCCEEDED(pAnti(&an)) && an, "CreateAntiMoniker");
    CHECK(SUCCEEDED(pComp(m1, it, &cp)) && cp, "CreateGenericComposite");
    if (cp) {
        IStream *stm = NULL;
        if (SUCCEEDED(pCSOH(NULL, TRUE, &stm)) && stm) {
            IPersistStream *ps = NULL;
            if (SUCCEEDED(cp->lpVtbl->QueryInterface(cp, &IID_IPersistStream, (void **)&ps)) && ps) {
                CHECK(SUCCEEDED(pSave(ps, stm)), "CompositeMoniker OleSaveToStream");
                LARGE_INTEGER z = { { 0, 0 } };
                stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                IMoniker *cp2 = NULL;
                CHECK(SUCCEEDED(pLoad(stm, &IID_IMoniker, (void **)&cp2)) && cp2, "CompositeMoniker OleLoadFromStream");
                if (cp2) {
                    CHECK(cp->lpVtbl->IsEqual(cp, cp2) == S_OK, "CompositeMoniker round-trip IsEqual");
                    cp2->lpVtbl->Release(cp2);
                }
                ps->lpVtbl->Release(ps);
            }
            stm->lpVtbl->Release(stm);
        }
        cp->lpVtbl->Release(cp);
    }
    if (an) an->lpVtbl->Release(an);
    if (it) it->lpVtbl->Release(it);
    if (m2) m2->lpVtbl->Release(m2);
    if (m1) m1->lpVtbl->Release(m1);
}

static DWORD WINAPI moniker_race_worker(LPVOID arg)
{
    while (!InterlockedCompareExchange(&g_mk_go, 0, 0)) SwitchToThread();
    moniker_exercise(arg);
    return 0;
}

static void test_monikers(void)
{
    HANDLE thrs[4];
    g_mk_go = 0;
    for (int i = 0; i < 4; i++) thrs[i] = CreateThread(NULL, 0, moniker_race_worker, NULL, 0, NULL);
    InterlockedExchange(&g_mk_go, 1);
    WaitForMultipleObjects(4, thrs, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(thrs[i]);
    CHECK(run_check_xmm(moniker_exercise, NULL, 0x2222333344445555ULL), "moniker clobbered XMM6-15");

    pfn_GetClassFile pGcf = (pfn_GetClassFile)GetProcAddress(g_ole32, "GetClassFile");
    CLSID cid = { 0 };
    HRESULT hr = pGcf(L"C:\\nonexistent_path_sib_cxa_1440.xyz", &cid);
    CHECK(hr == (HRESULT)0x800401EA, "GetClassFile missing hr=%#lx", (unsigned long)hr);
}

/* ==================== 3. xmllite.cpp ==================== */
typedef HRESULT (WINAPI *pfn_CreateXmlReader)(const GUID *, void **, void *);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputWithEncodingCodePage)(IUnknown *, void *, UINT, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputWithEncodingName)(IUnknown *, void *, const WCHAR *, BOOL, const WCHAR *, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(const GUID *, void **, void *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputWithEncodingCodePage)(IUnknown *, void *, UINT, IUnknown **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputWithEncodingName)(IUnknown *, void *, const WCHAR *, IUnknown **);

static const GUID IID_IXmlReader_c = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const GUID IID_IXmlWriter_c = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };

static volatile LONG g_xml_go = 0;

static void xmllite_exercise(void *arg)
{
    (void)arg;
    pfn_CreateXmlReader pRdr = (pfn_CreateXmlReader)GetProcAddress(g_xmllite, "CreateXmlReader");
    pfn_CreateXmlReaderInputWithEncodingCodePage pInCp = (pfn_CreateXmlReaderInputWithEncodingCodePage)GetProcAddress(g_xmllite, "CreateXmlReaderInputWithEncodingCodePage");
    pfn_CreateXmlWriter pWrt = (pfn_CreateXmlWriter)GetProcAddress(g_xmllite, "CreateXmlWriter");
    pfn_CreateXmlWriterOutputWithEncodingCodePage pOutCp = (pfn_CreateXmlWriterOutputWithEncodingCodePage)GetProcAddress(g_xmllite, "CreateXmlWriterOutputWithEncodingCodePage");
    pfn_CreateStreamOnHGlobal pCSOH = (pfn_CreateStreamOnHGlobal)GetProcAddress(g_ole32, "CreateStreamOnHGlobal");

    IStream *stm = NULL;
    CHECK(SUCCEEDED(pCSOH(NULL, TRUE, &stm)) && stm, "xmllite CreateStreamOnHGlobal");
    if (!stm) return;

    IXmlWriter_c *w = NULL;
    IUnknown *wout = NULL;
    CHECK(SUCCEEDED(pWrt(&IID_IXmlWriter_c, (void **)&w, NULL)) && w, "CreateXmlWriter");
    CHECK(SUCCEEDED(pOutCp((IUnknown *)stm, NULL, 1252, &wout)) && wout, "CreateXmlWriterOutputWithEncodingCodePage");
    if (w && wout) {
        CHECK(SUCCEEDED(w->lpVtbl->SetOutput(w, wout)), "IXmlWriter::SetOutput");
        CHECK(SUCCEEDED(w->lpVtbl->WriteStartDocument(w, 0)), "WriteStartDocument");
        CHECK(SUCCEEDED(w->lpVtbl->WriteStartElement(w, NULL, L"root", NULL)), "WriteStartElement");
        CHECK(SUCCEEDED(w->lpVtbl->WriteAttributeString(w, L"xmlns", L"p", L"http://www.w3.org/2000/xmlns/", L"urn:test")), "WriteAttributeString xmlns");
        CHECK(SUCCEEDED(w->lpVtbl->WriteAttributeString(w, L"xml", L"space", L"http://www.w3.org/XML/1998/namespace", L"preserve")), "WriteAttributeString xml:space");
        /* Invalid xmlns URI must still fail with WR_E_XMLNSPREFIXDECLARATION (0xC00CEF05) */
        HRESULT bad = w->lpVtbl->WriteAttributeString(w, L"xmlns", L"bad", L"http://wrong/", L"urn:x");
        CHECK(bad == (HRESULT)0xC00CEF05, "WriteAttributeString bad xmlns hr=%#lx", (unsigned long)bad);
        CHECK(SUCCEEDED(w->lpVtbl->WriteEndElement(w)), "WriteEndElement");
        CHECK(SUCCEEDED(w->lpVtbl->WriteEndDocument(w)), "WriteEndDocument");
        CHECK(SUCCEEDED(w->lpVtbl->Flush(w)), "Flush");
    }
    if (w) w->lpVtbl->Release(w);
    if (wout) wout->lpVtbl->Release(wout);

    LARGE_INTEGER z = { { 0, 0 } };
    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
    IXmlReader_c *r = NULL;
    IUnknown *rin = NULL;
    CHECK(SUCCEEDED(pRdr(&IID_IXmlReader_c, (void **)&r, NULL)) && r, "CreateXmlReader");
    CHECK(SUCCEEDED(pInCp((IUnknown *)stm, NULL, 1252, FALSE, NULL, &rin)) && rin, "CreateXmlReaderInputWithEncodingCodePage");
    if (r && rin) {
        CHECK(SUCCEEDED(r->lpVtbl->SetInput(r, rin)), "IXmlReader::SetInput");
        UINT nt = 0;
        int saw_elem = 0;
        while (r->lpVtbl->Read(r, &nt) == S_OK) {
            if (nt == 1 /* XmlNodeType_Element */) saw_elem = 1;
        }
        CHECK(saw_elem, "IXmlReader did not read root element");
    }
    if (r) r->lpVtbl->Release(r);
    if (rin) rin->lpVtbl->Release(rin);
    stm->lpVtbl->Release(stm);
}

static DWORD WINAPI xmllite_race_worker(LPVOID arg)
{
    while (!InterlockedCompareExchange(&g_xml_go, 0, 0)) SwitchToThread();
    xmllite_exercise(arg);
    return 0;
}

static void test_xmllite(void)
{
    HANDLE thrs[4];
    g_xml_go = 0;
    for (int i = 0; i < 4; i++) thrs[i] = CreateThread(NULL, 0, xmllite_race_worker, NULL, 0, NULL);
    InterlockedExchange(&g_xml_go, 1);
    WaitForMultipleObjects(4, thrs, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(thrs[i]);
    CHECK(run_check_xmm(xmllite_exercise, NULL, 0x3333444455556666ULL), "xmllite clobbered XMM6-15");
}

/* ==================== 4 & 5. mftransform.cpp & mfsession.cpp ==================== */
typedef HRESULT (WINAPI *pfn_MFCreateSampleCopierMFT)(IMFTransform_c **);
typedef HRESULT (WINAPI *pfn_MFTranscodeGetAudioOutputAvailableTypes)(const GUID *, DWORD, void *, IUnknown **);
typedef HRESULT (WINAPI *pfn_MFEnumDeviceSources)(IMFAttributes_c *, void ***, UINT32 *);
typedef HRESULT (WINAPI *pfn_MFGetSupportedMimeTypes)(PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_MFGetSupportedSchemes)(PROPVARIANT *);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes_c **, UINT32);
typedef HRESULT (WINAPI *pfn_MFTGetInfo)(GUID, WCHAR **, void **, UINT32 *, void **, UINT32 *, void **);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, IUnknown *, DWORD, const GUID *, void **);

static void mf_transform_session_call(void *arg)
{
    (void)arg;
    pfn_MFCreateSampleCopierMFT pCopier = (pfn_MFCreateSampleCopierMFT)GetProcAddress(g_mf, "MFCreateSampleCopierMFT");
    pfn_MFCreateMediaType pMt = (pfn_MFCreateMediaType)GetProcAddress(g_mfplat, "MFCreateMediaType");
    pfn_MFTranscodeGetAudioOutputAvailableTypes pTrans = (pfn_MFTranscodeGetAudioOutputAvailableTypes)GetProcAddress(g_mf, "MFTranscodeGetAudioOutputAvailableTypes");
    pfn_MFEnumDeviceSources pEnumDev = (pfn_MFEnumDeviceSources)GetProcAddress(g_mf, "MFEnumDeviceSources");
    pfn_MFGetSupportedMimeTypes pMime = (pfn_MFGetSupportedMimeTypes)GetProcAddress(g_mf, "MFGetSupportedMimeTypes");
    pfn_MFGetSupportedSchemes pSch = (pfn_MFGetSupportedSchemes)GetProcAddress(g_mf, "MFGetSupportedSchemes");
    pfn_MFCreateAttributes pAttrs = (pfn_MFCreateAttributes)GetProcAddress(g_mfplat, "MFCreateAttributes");
    pfn_MFTGetInfo pInfo = (pfn_MFTGetInfo)GetProcAddress(g_mfplat, "MFTGetInfo");
    pfn_CoCreateInstance pCci = (pfn_CoCreateInstance)GetProcAddress(g_ole32, "CoCreateInstance");

    static const GUID CLSID_CColorConvertDMO_c = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
    static const GUID IID_IPropStore_c = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
    if (pCci) {
        IPropStore_c *ps = NULL;
        HRESULT hr = pCci(&CLSID_CColorConvertDMO_c, NULL, 1, &IID_IPropStore_c, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "CColorConvertDMO IPropertyStore hr=%#lx", (unsigned long)hr);
        if (ps) {
            DWORD cnt = 999;
            CHECK(SUCCEEDED(ps->lpVtbl->GetCount(ps, &cnt)) && cnt == 0, "PropStoreTearOff::GetCount=%lu", (unsigned long)cnt);
            CHECK(SUCCEEDED(ps->lpVtbl->Commit(ps)), "PropStoreTearOff::Commit");
            ps->lpVtbl->Release(ps);
        }
    }
    if (pInfo) {
        WCHAR *nm = NULL;
        HRESULT hr = pInfo(CLSID_CColorConvertDMO_c, &nm, NULL, NULL, NULL, NULL, NULL);
        (void)hr;
        typedef void (WINAPI *pfn_CoFree)(void *);
        pfn_CoFree cf = (pfn_CoFree)GetProcAddress(g_ole32, "CoTaskMemFree");
        if (nm && cf) cf(nm);
    }

    IMFTransform_c *copier = NULL;
    if (pCopier && pMt && SUCCEEDED(pCopier(&copier)) && copier) {
        IMFAttributes_c *mt = NULL;
        if (SUCCEEDED(pMt(&mt)) && mt) {
            static const GUID MF_MT_MAJOR = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
            static const GUID MF_MT_SUB = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
            static const GUID MF_MT_FRAME_SIZE = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
            static const GUID MFMediaType_Video_c = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            static const GUID MFVideoFormat_RGB32_c = { 22, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
            mt->lpVtbl->SetGUID(mt, &MF_MT_MAJOR, &MFMediaType_Video_c);
            mt->lpVtbl->SetGUID(mt, &MF_MT_SUB, &MFVideoFormat_RGB32_c);
            mt->lpVtbl->SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
            CHECK(SUCCEEDED(copier->lpVtbl->SetInputType(copier, 0, mt, 0)), "SampleCopierMFT::SetInputType");
            CHECK(SUCCEEDED(copier->lpVtbl->SetOutputType(copier, 0, mt, 0)), "SampleCopierMFT::SetOutputType");
            mt->lpVtbl->Release(mt);
        }
        copier->lpVtbl->Release(copier);
    }

    if (pTrans) {
        static const GUID MFAudioFormat_PCM_c = { 1, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        IUnknown *col = NULL;
        HRESULT hr = pTrans(&MFAudioFormat_PCM_c, 0x3F, NULL, &col);
        CHECK(SUCCEEDED(hr) && col, "MFTranscodeGetAudioOutputAvailableTypes hr=%#lx", (unsigned long)hr);
        if (col) col->lpVtbl->Release(col);
    }
    if (pEnumDev && pAttrs) {
        IMFAttributes_c *a = NULL;
        if (SUCCEEDED(pAttrs(&a, 1)) && a) {
            static const GUID MF_DEVSOURCE_ATTR_SOURCE_TYPE_c = { 0xc60ac5fe, 0x252a, 0x478f, { 0xa0, 0xef, 0xbc, 0x8f, 0xa5, 0xf7, 0xca, 0xd3 } };
            static const GUID MF_DEVSOURCE_ATTR_AUDCAP_GUID_c = { 0x14dd9a1c, 0x7cff, 0x41be, { 0xb1, 0xb9, 0xba, 0x1a, 0xc6, 0xec, 0xb5, 0x71 } };
            a->lpVtbl->SetGUID(a, &MF_DEVSOURCE_ATTR_SOURCE_TYPE_c, &MF_DEVSOURCE_ATTR_AUDCAP_GUID_c);
            void **acts = NULL; UINT32 cnt = 0;
            HRESULT hr = pEnumDev(a, &acts, &cnt);
            CHECK(SUCCEEDED(hr), "MFEnumDeviceSources hr=%#lx", (unsigned long)hr);
            typedef void (WINAPI *pfn_CoFree)(void *);
            pfn_CoFree cf = (pfn_CoFree)GetProcAddress(g_ole32, "CoTaskMemFree");
            for (UINT32 i = 0; i < cnt; i++) if (acts && acts[i]) ((IUnknown *)acts[i])->lpVtbl->Release((IUnknown *)acts[i]);
            if (acts && cf) cf(acts);
            a->lpVtbl->Release(a);
        }
    }
    typedef HRESULT (WINAPI *pfn_PropVariantClear)(PROPVARIANT *);
    pfn_PropVariantClear pPvClr = (pfn_PropVariantClear)GetProcAddress(g_ole32, "PropVariantClear");
    if (pMime && pSch) {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        CHECK(SUCCEEDED(pMime(&pv)), "MFGetSupportedMimeTypes");
        if (pPvClr) pPvClr(&pv);
        memset(&pv, 0, sizeof(pv));
        CHECK(SUCCEEDED(pSch(&pv)), "MFGetSupportedSchemes");
        if (pPvClr) pPvClr(&pv);
    }
}

static void test_mf_transform_session(void)
{
    CHECK(run_check_xmm(mf_transform_session_call, NULL, 0x4444555566667777ULL), "mftransform/mfsession clobbered XMM6-15");
}

/* ==================== 6. ole32_storage.cpp ==================== */
typedef HRESULT (WINAPI *pfn_StgCreateDocfile)(const WCHAR *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_StgOpenStorage)(const WCHAR *, IStorage *, DWORD, SNB, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_StgIsStorageFile)(const WCHAR *);
typedef HRESULT (WINAPI *pfn_StgSetTimes)(const WCHAR *, const FILETIME *, const FILETIME *, const FILETIME *);

static void storage_exercise(void *arg)
{
    (void)arg;
    pfn_StgCreateDocfile pCreate = (pfn_StgCreateDocfile)GetProcAddress(g_ole32, "StgCreateDocfile");
    pfn_StgOpenStorage pOpen = (pfn_StgOpenStorage)GetProcAddress(g_ole32, "StgOpenStorage");
    pfn_StgIsStorageFile pIsStg = (pfn_StgIsStorageFile)GetProcAddress(g_ole32, "StgIsStorageFile");
    pfn_StgSetTimes pSetTimes = (pfn_StgSetTimes)GetProcAddress(g_ole32, "StgSetTimes");

    WCHAR p1[MAX_PATH], p2[MAX_PATH];
    make_tmp_path(p1, MAX_PATH, L"stgA");
    make_tmp_path(p2, MAX_PATH, L"stgB");

    IStorage *s1 = NULL, *s2 = NULL, *sub = NULL;
    IStream *stm = NULL;
    CHECK(SUCCEEDED(pCreate(p1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1)) && s1, "StgCreateDocfile p1");
    CHECK(SUCCEEDED(pCreate(p2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s2)) && s2, "StgCreateDocfile p2");
    if (s1 && s2) {
        STATSTG st;
        memset(&st, 0, sizeof(st));
        CHECK(SUCCEEDED(s1->lpVtbl->Stat(s1, &st, STATFLAG_NONAME)), "Storage::Stat");
        CHECK(SUCCEEDED(s1->lpVtbl->CreateStorage(s1, L"Sub", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub)) && sub, "CreateStorage");
        if (sub) {
            CHECK(SUCCEEDED(sub->lpVtbl->CreateStream(sub, L"Data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm)) && stm, "CreateStream");
            if (stm) {
                ULONG wr = 0;
                CHECK(SUCCEEDED(stm->lpVtbl->Write(stm, "HELLO", 5, &wr)) && wr == 5, "Stream::Write");
                stm->lpVtbl->Release(stm);
            }
            sub->lpVtbl->Release(sub);
        }
        /* MoveElementTo exercises copy_foreign with nullptr skip_names */
        CHECK(SUCCEEDED(s1->lpVtbl->MoveElementTo(s1, L"Sub", s2, L"SubMoved", STGMOVE_COPY)), "MoveElementTo copy");
        s1->lpVtbl->Release(s1);
        s2->lpVtbl->Release(s2);
    }

    CHECK(pIsStg(p1) == S_OK, "StgIsStorageFile p1");
    FILETIME ft = { 0x10000000, 0x01DB0000 };
    CHECK(SUCCEEDED(pSetTimes(p1, &ft, &ft, &ft)), "StgSetTimes p1");

    IStorage *ro = NULL;
    CHECK(SUCCEEDED(pOpen(p2, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &ro)) && ro, "StgOpenStorage p2");
    if (ro) {
        IStorage *sub2 = NULL;
        CHECK(SUCCEEDED(ro->lpVtbl->OpenStorage(ro, L"SubMoved", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub2)) && sub2, "OpenStorage SubMoved");
        if (sub2) sub2->lpVtbl->Release(sub2);
        ro->lpVtbl->Release(ro);
    }

    DeleteFileW(p1);
    DeleteFileW(p2);
}

static void test_storage(void)
{
    CHECK(run_check_xmm(storage_exercise, NULL, 0x5555666677778888ULL), "storage clobbered XMM6-15");
}

int main(void)
{
    g_ole32 = LoadLibraryA("ole32.dll");
    g_mfplat = LoadLibraryA("mfplat.dll");
    g_mf = LoadLibraryA("mf.dll");
    g_xmllite = LoadLibraryA("xmllite.dll");
    CHECK(g_ole32 && g_mfplat && g_mf && g_xmllite, "LoadLibrary failed");
    if (!g_ole32 || !g_mfplat || !g_mf || !g_xmllite) return 1;

    typedef HRESULT (WINAPI *pfn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *pfn_CoUninit)(void);
    pfn_CoInitEx pCoInit = (pfn_CoInitEx)GetProcAddress(g_ole32, "CoInitializeEx");
    pfn_CoUninit pCoUninit = (pfn_CoUninit)GetProcAddress(g_ole32, "CoUninitialize");
    pfn_MFStartup pMfStart = (pfn_MFStartup)GetProcAddress(g_mfplat, "MFStartup");
    pfn_MFShutdown pMfShut = (pfn_MFShutdown)GetProcAddress(g_mfplat, "MFShutdown");

    if (pCoInit) pCoInit(NULL, COINIT_MULTITHREADED);
    if (pMfStart) pMfStart(0x00020070, 0);

    test_mf_ext();
    test_monikers();
    test_xmllite();
    test_mf_transform_session();
    test_storage();

    if (pMfShut) pMfShut();
    if (pCoUninit) pCoUninit();

    if (g_fails != 0) {
        printf("TEST_SIB_CXA_MF_OLE_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_MF_OLE_1440 OK\n");
    return 0;
}

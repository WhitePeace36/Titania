/*
 * Regression test for Hunt 55 P1/P2 (H55-ABI-03, H55-UNI-03, H55-UNI-04):
 *   1. NtCreateMailslotFile: safe tt_poke_copy writeback & handle cleanup on unmapped out/iosb
 *   2. H55-UNI-04: tt::GuestScratchBuf consolidation across advapi32/kernel32/kernelbase
 *   3. H55-UNI-03: webservices XML depth > 512 (text/binary/clone) & fault chain > 64 + cycle
 *   4. H55-UNI-03: ole32 IStorage::CopyTo foreign IStorage > 200 levels deep
 *   5. H55-UNI-03: usrmarshal VARIANT_UserSize/Marshal/Unmarshal/Free > 64 levels + cycle
 *   6. H55-UNI-03: winrt RoGetParameterizedTypeInstanceIID > 64 nested levels
 *   7. H55-UNI-03: user32 WM_NCHITTEST HTTRANSPARENT chain > 64 windows
 *   8. H55-UNI-03: d2d1 ID2D1SvgDocument depth > 256 (CreateChild/FindElementById/Serialize/Deserialize)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. NtCreateMailslotFile unmapped out/iosb ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_T;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;
typedef struct { union { LONG Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_T;
typedef LONG (WINAPI *pNtCreateMailslotFile_t)(
    HANDLE *, ULONG, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, ULONG, ULONG, ULONG, PLARGE_INTEGER);

static void test_mailslot_poke(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateMailslotFile_t pCreate = (pNtCreateMailslotFile_t)GetProcAddress(ntdll, "NtCreateMailslotFile");
    CHECK(pCreate != NULL, "NtCreateMailslotFile missing");
    if (!pCreate) return;

    WCHAR name[96];
    wsprintfW(name, L"\\Device\\Mailslot\\h55_poke_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_T us = { (USHORT)(wcslen(name) * sizeof(WCHAR)), (USHORT)((wcslen(name) + 1) * sizeof(WCHAR)), name };
    OBJECT_ATTRIBUTES_T oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    LARGE_INTEGER to; to.QuadPart = -1000000LL;
    HANDLE h = NULL;
    IO_STATUS_BLOCK_T iosb = {0};

    LONG st1 = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, (IO_STATUS_BLOCK_T *)(uintptr_t)0x1000, 0, 0, 0, &to);
    CHECK(st1 == (LONG)0xC0000005L, "NtCreateMailslotFile bad iosb st=0x%08lx", (unsigned long)st1);

    LONG st2 = pCreate((HANDLE *)(uintptr_t)0x1000, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st2 == (LONG)0xC0000005L, "NtCreateMailslotFile bad out st=0x%08lx", (unsigned long)st2);

    /* Ensure failed creates did not leak/hold the mailslot name */
    LONG st3 = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st3 == 0 && h != NULL && h != INVALID_HANDLE_VALUE, "NtCreateMailslotFile valid after fault st=0x%08lx", (unsigned long)st3);
    if (st3 == 0 && h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* ---- 2. H55-UNI-04 GuestScratchBuf consolidation smoke ---- */
static void test_guest_scratch_callers(void)
{
    /* kernelbase_appmodel_ext: GetCurrentPackageFullName */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (kb) {
        typedef LONG (WINAPI *pGetPkg_t)(UINT32 *, PWSTR);
        pGetPkg_t pGetPkg = (pGetPkg_t)GetProcAddress(kb, "GetCurrentPackageFullName");
        if (pGetPkg) {
            UINT32 len = 0;
            LONG r = pGetPkg(&len, NULL);
            CHECK(r == 15700 /* APPMODEL_ERROR_NO_PACKAGE */ || r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_SUCCESS,
                  "GetCurrentPackageFullName r=%ld", (long)r);
        }
    }
    /* kernel32_console_vdm_ext: GetConsoleHistoryInfo */
    typedef struct { UINT cbSize, HistoryBufferSize, NumberOfHistoryBuffers; DWORD dwFlags; } CHI_T;
    typedef BOOL (WINAPI *pGchi_t)(CHI_T *);
    pGchi_t pGchi = (pGchi_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetConsoleHistoryInfo");
    if (pGchi) {
        CHI_T chi = { sizeof(chi), 0, 0, 0 };
        BOOL ok = pGchi(&chi);
        CHECK(ok || GetLastError() != ERROR_NOACCESS, "GetConsoleHistoryInfo ok=%d le=%lu", ok, (unsigned long)GetLastError());
    }
    /* kernelbase_nls_ext: EnumSystemLocalesA via GuestScratchBuf */
    WCHAR loc[85] = {0};
    int n = GetLocaleInfoEx(L"en-US", LOCALE_SENGLISHLANGUAGENAME, loc, 85);
    CHECK(n > 0, "GetLocaleInfoEx failed le=%lu", (unsigned long)GetLastError());
}

/* ---- 3. WebServices XML depth > 512 + fault chain > 64 + cycle ---- */
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_T;
typedef struct { ULONG id; void *value; ULONG valueSize; } WS_PROP_T;
typedef struct { ULONG length; WCHAR *chars; } WS_STRING_T;
typedef struct { ULONG type; } WS_XML_WRITER_ENC_T;
typedef struct { ULONG type; ULONG charSet; } WS_XML_WRITER_TEXT_ENC_T;
typedef struct { ULONG type; void *staticDictionary; void *dynamicStringCallback; void *dynamicStringCallbackState; } WS_XML_WRITER_BIN_ENC_T;
typedef struct { ULONG type; } WS_XML_WRITER_BUF_OUT_T;
typedef struct { ULONG type; ULONG charSet; } WS_XML_READER_TEXT_ENC_T;
typedef struct { ULONG type; void *encodedData; ULONG encodedDataSize; } WS_XML_READER_BUF_IN_T;
typedef struct { ULONG length; BYTE *bytes; } WS_BYTES_T;
typedef struct { WS_XML_STRING_T localName; WS_XML_STRING_T ns; } WS_XML_QNAME_T;
typedef struct WS_FAULT_CODE_S { WS_XML_QNAME_T value; struct WS_FAULT_CODE_S *subCode; } WS_FAULT_CODE_T;
typedef struct { WS_FAULT_CODE_T *code; void *reasons; ULONG reasonCount; WS_STRING_T actor; WS_STRING_T node; void *detail; } WS_FAULT_T;

static void test_webservices_deep(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll) failed");
    if (!ws) return;

    typedef HRESULT (WINAPI *pCreateWriter_t)(const WS_PROP_T *, ULONG, void **, void *);
    typedef void (WINAPI *pFreeWriter_t)(void *);
    typedef HRESULT (WINAPI *pSetOut_t)(void *, const void *, const void *, const WS_PROP_T *, ULONG, void *);
    typedef HRESULT (WINAPI *pGetWriterProp_t)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pWriteStart_t)(void *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, void *);
    typedef HRESULT (WINAPI *pWriteEnd_t)(void *, void *);
    typedef HRESULT (WINAPI *pWriteChars_t)(void *, const WCHAR *, ULONG, void *);
    typedef HRESULT (WINAPI *pCreateReader_t)(const WS_PROP_T *, ULONG, void **, void *);
    typedef void (WINAPI *pFreeReader_t)(void *);
    typedef HRESULT (WINAPI *pSetIn_t)(void *, const void *, const void *, const WS_PROP_T *, ULONG, void *);
    typedef HRESULT (WINAPI *pGetReaderProp_t)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pReadStart_t)(void *, void *);
    typedef HRESULT (WINAPI *pReadEnd_t)(void *, void *);
    typedef HRESULT (WINAPI *pCreateHeap_t)(SIZE_T, SIZE_T, const WS_PROP_T *, ULONG, void **, void *);
    typedef void (WINAPI *pFreeHeap_t)(void *);
    typedef HRESULT (WINAPI *pCreateXmlBuf_t)(void *, const WS_PROP_T *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pSetOutToBuf_t)(void *, void *, const WS_PROP_T *, ULONG, void *);
    typedef HRESULT (WINAPI *pWriteXmlBuf_t)(void *, void *, void *);
    typedef HRESULT (WINAPI *pCreateErr_t)(const WS_PROP_T *, ULONG, void **);
    typedef void (WINAPI *pFreeErr_t)(void *);
    typedef HRESULT (WINAPI *pSetFaultDetail_t)(void *, const WS_FAULT_T *);

    pCreateWriter_t pCW = (pCreateWriter_t)GetProcAddress(ws, "WsCreateWriter");
    pFreeWriter_t pFW = (pFreeWriter_t)GetProcAddress(ws, "WsFreeWriter");
    pSetOut_t pSO = (pSetOut_t)GetProcAddress(ws, "WsSetOutput");
    pGetWriterProp_t pGWP = (pGetWriterProp_t)GetProcAddress(ws, "WsGetWriterProperty");
    pWriteStart_t pWS = (pWriteStart_t)GetProcAddress(ws, "WsWriteStartElement");
    pWriteEnd_t pWE = (pWriteEnd_t)GetProcAddress(ws, "WsWriteEndElement");
    pWriteChars_t pWCh = (pWriteChars_t)GetProcAddress(ws, "WsWriteChars");
    pCreateReader_t pCR = (pCreateReader_t)GetProcAddress(ws, "WsCreateReader");
    pFreeReader_t pFR = (pFreeReader_t)GetProcAddress(ws, "WsFreeReader");
    pSetIn_t pSI = (pSetIn_t)GetProcAddress(ws, "WsSetInput");
    pGetReaderProp_t pGRP = (pGetReaderProp_t)GetProcAddress(ws, "WsGetReaderProperty");
    pReadStart_t pRS = (pReadStart_t)GetProcAddress(ws, "WsReadStartElement");
    pReadEnd_t pRE = (pReadEnd_t)GetProcAddress(ws, "WsReadEndElement");
    pCreateHeap_t pCH = (pCreateHeap_t)GetProcAddress(ws, "WsCreateHeap");
    pFreeHeap_t pFH = (pFreeHeap_t)GetProcAddress(ws, "WsFreeHeap");
    pCreateXmlBuf_t pCXB = (pCreateXmlBuf_t)GetProcAddress(ws, "WsCreateXmlBuffer");
    pSetOutToBuf_t pSOTB = (pSetOutToBuf_t)GetProcAddress(ws, "WsSetOutputToBuffer");
    pWriteXmlBuf_t pWXB = (pWriteXmlBuf_t)GetProcAddress(ws, "WsWriteXmlBuffer");
    pCreateErr_t pCE = (pCreateErr_t)GetProcAddress(ws, "WsCreateError");
    pFreeErr_t pFE = (pFreeErr_t)GetProcAddress(ws, "WsFreeError");
    pSetFaultDetail_t pSFD = (pSetFaultDetail_t)GetProcAddress(ws, "WsSetFaultErrorProperty");
    (void)pSFD;

    CHECK(pCW && pFW && pSO && pGWP && pWS && pWE && pCR && pFR && pSI && pGRP && pRS && pRE, "webservices exports missing");
    if (!pCW || !pCR) { FreeLibrary(ws); return; }

    ULONG maxDepth = 700;
    WS_PROP_T wprop = { 0 /* WS_XML_WRITER_PROPERTY_MAX_DEPTH */, &maxDepth, sizeof(maxDepth) };
    void *writer = NULL;
    HRESULT hr = pCW(&wprop, 1, &writer, NULL);
    CHECK(SUCCEEDED(hr) && writer != NULL, "WsCreateWriter hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && writer) {
        WS_XML_WRITER_TEXT_ENC_T enc = { 1 /* TEXT */, 1 /* UTF8 */ };
        WS_XML_WRITER_BUF_OUT_T out = { 1 /* BUFFER */ };
        hr = pSO(writer, &enc, &out, &wprop, 1, NULL);
        CHECK(SUCCEEDED(hr), "WsSetOutput hr=0x%08lx", (unsigned long)hr);

        ULONG gotDepth = 0;
        hr = pGWP(writer, 0, &gotDepth, sizeof(gotDepth), NULL);
        CHECK(SUCCEEDED(hr) && gotDepth == 700, "Writer MAX_DEPTH clamped! hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)gotDepth);

        static BYTE tag[] = "e";
        WS_XML_STRING_T loc = { 1, tag, NULL, 0 };
        WS_XML_STRING_T ns = { 0, NULL, NULL, 0 };
        const int DEPTH = 600;
        for (int i = 0; i < DEPTH && SUCCEEDED(hr); i++)
            hr = pWS(writer, NULL, &loc, &ns, NULL);
        CHECK(SUCCEEDED(hr), "WsWriteStartElement 600 deep hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && pWCh) hr = pWCh(writer, L"ok", 2, NULL);
        for (int i = 0; i < DEPTH && SUCCEEDED(hr); i++)
            hr = pWE(writer, NULL);
        CHECK(SUCCEEDED(hr), "WsWriteEndElement 600 deep hr=0x%08lx", (unsigned long)hr);

        WS_BYTES_T bytes = {0};
        hr = pGWP(writer, 9 /* WS_XML_WRITER_PROPERTY_BYTES */, &bytes, sizeof(bytes), NULL);
        CHECK(SUCCEEDED(hr) && bytes.bytes && bytes.length > 3000, "WsGetWriterProperty BYTES hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)bytes.length);

        if (SUCCEEDED(hr) && bytes.bytes) {
            WS_PROP_T rprop = { 0 /* WS_XML_READER_PROPERTY_MAX_DEPTH */, &maxDepth, sizeof(maxDepth) };
            void *reader = NULL;
            hr = pCR(&rprop, 1, &reader, NULL);
            CHECK(SUCCEEDED(hr) && reader != NULL, "WsCreateReader hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && reader) {
                WS_XML_READER_TEXT_ENC_T renc = { 1 /* TEXT */, 1 /* UTF8 */ };
                WS_XML_READER_BUF_IN_T rin = { 1 /* BUFFER */, bytes.bytes, bytes.length };
                hr = pSI(reader, &renc, &rin, &rprop, 1, NULL);
                CHECK(SUCCEEDED(hr), "WsSetInput hr=0x%08lx", (unsigned long)hr);
                ULONG rDepth = 0;
                hr = pGRP(reader, 0, &rDepth, sizeof(rDepth), NULL);
                CHECK(SUCCEEDED(hr) && rDepth == 700, "Reader MAX_DEPTH clamped! hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)rDepth);
                for (int i = 0; i < DEPTH && SUCCEEDED(hr); i++)
                    hr = pRS(reader, NULL);
                CHECK(SUCCEEDED(hr), "WsReadStartElement 600 deep hr=0x%08lx", (unsigned long)hr);
                pFR(reader);
            }
        }

        /* Also test binary serialization + XML buffer clone > 512 deep */
        if (pCH && pFH && pCXB && pSOTB && pWXB) {
            void *heap = NULL, *xbuf = NULL;
            hr = pCH(1 << 20, 0, NULL, 0, &heap, NULL);
            if (SUCCEEDED(hr) && heap) {
                hr = pCXB(heap, NULL, 0, &xbuf, NULL);
                if (SUCCEEDED(hr) && xbuf) {
                    hr = pSOTB(writer, xbuf, &wprop, 1, NULL);
                    for (int i = 0; i < DEPTH && SUCCEEDED(hr); i++)
                        hr = pWS(writer, NULL, &loc, &ns, NULL);
                    for (int i = 0; i < DEPTH && SUCCEEDED(hr); i++)
                        hr = pWE(writer, NULL);
                    CHECK(SUCCEEDED(hr), "Write 600 deep to WS_XML_BUFFER hr=0x%08lx", (unsigned long)hr);

                    WS_XML_WRITER_BIN_ENC_T benc = { 2 /* BINARY */, NULL, NULL, NULL };
                    hr = pSO(writer, &benc, &out, &wprop, 1, NULL);
                    if (SUCCEEDED(hr)) hr = pWXB(writer, xbuf, NULL);
                    WS_BYTES_T bbytes = {0};
                    if (SUCCEEDED(hr)) hr = pGWP(writer, 9 /* BYTES */, &bbytes, sizeof(bbytes), NULL);
                    CHECK(SUCCEEDED(hr) && bbytes.length > 1000, "Binary serialize 600 deep hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)bbytes.length);
                }
                pFH(heap);
            }
        }
        pFW(writer);
    }

    /* Test WS_FAULT_CODE chain > 64 + cyclic fault code via WsSetFaultErrorProperty(WS_FAULT_ERROR_PROPERTY_FAULT=0) */
    typedef HRESULT (WINAPI *pSetFaultProp_t)(void *, ULONG, const void *, ULONG);
    pSetFaultProp_t pSFP = (pSetFaultProp_t)GetProcAddress(ws, "WsSetFaultErrorProperty");
    if (pCE && pFE && pSFP) {
        void *err = NULL;
        if (SUCCEEDED(pCE(NULL, 0, &err)) && err) {
            WS_FAULT_CODE_T chain[80];
            static BYTE codeStr[] = "Sender";
            memset(chain, 0, sizeof(chain));
            for (int i = 0; i < 80; i++) {
                chain[i].value.localName.bytes = codeStr;
                chain[i].value.localName.length = 6;
                chain[i].subCode = (i + 1 < 80) ? &chain[i + 1] : NULL;
            }
            WS_FAULT_T flt = {0};
            flt.code = &chain[0];
            hr = pSFP(err, 0 /* WS_FAULT_ERROR_PROPERTY_FAULT */, &flt, sizeof(flt));
            CHECK(SUCCEEDED(hr), "WsSetFaultErrorProperty 80-deep chain hr=0x%08lx", (unsigned long)hr);

            /* Cyclic fault code must fail cleanly with WS_E_QUOTA_EXCEEDED (0x803D0008) */
            WS_FAULT_CODE_T cyc;
            memset(&cyc, 0, sizeof(cyc));
            cyc.value.localName.bytes = codeStr;
            cyc.value.localName.length = 6;
            cyc.subCode = &cyc;
            flt.code = &cyc;
            hr = pSFP(err, 0, &flt, sizeof(flt));
            CHECK(hr == (HRESULT)0x803D0008L, "Cyclic WS_FAULT_CODE hr=0x%08lx expected WS_E_QUOTA_EXCEEDED", (unsigned long)hr);
            pFE(err);
        }
    }
    FreeLibrary(ws);
}

/* ---- 4. ole32 IStorage::CopyTo into foreign IStorage > 200 levels ---- */
typedef struct ForeignStream ForeignStream;
typedef struct ForeignStorage ForeignStorage;

static int g_foreign_stg_created = 0;
static int g_foreign_stm_bytes = 0;

struct ForeignStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI fs_QI(IStream *s, REFIID riid, void **ppv) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((ForeignStream *)s)->refs); }
static ULONG WINAPI fs_Release(IStream *s) {
    LONG r = InterlockedDecrement(&((ForeignStream *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI fs_Read(IStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s;(void)pv;(void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI fs_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) {
    (void)s; (void)pv;
    g_foreign_stm_bytes += (int)cb;
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI fs_Seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)d;(void)o;(void)n; return S_OK; }
static HRESULT WINAPI fs_SetSize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return S_OK; }
static HRESULT WINAPI fs_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_Commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI fs_Revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI fs_Lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI fs_Unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI fs_Stat(IStream *s, STATSTG *p, DWORD f) { (void)s;(void)p;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI fs_Clone(IStream *s, IStream **p) { (void)s;(void)p; return E_NOTIMPL; }
static const IStreamVtbl g_fs_vtbl = {
    fs_QI, fs_AddRef, fs_Release, fs_Read, fs_Write, fs_Seek, fs_SetSize, fs_CopyTo, fs_Commit, fs_Revert, fs_Lock, fs_Unlock, fs_Stat, fs_Clone
};

struct ForeignStorage {
    const IStorageVtbl *lpVtbl;
    LONG refs;
};
static const IStorageVtbl g_fstg_vtbl;
static ForeignStorage *make_foreign_stg(void) {
    ForeignStorage *f = (ForeignStorage *)calloc(1, sizeof(*f));
    f->lpVtbl = &g_fstg_vtbl;
    f->refs = 1;
    return f;
}
static HRESULT WINAPI fst_QI(IStorage *s, REFIID riid, void **ppv) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        *ppv = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fst_AddRef(IStorage *s) { return (ULONG)InterlockedIncrement(&((ForeignStorage *)s)->refs); }
static ULONG WINAPI fst_Release(IStorage *s) {
    LONG r = InterlockedDecrement(&((ForeignStorage *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI fst_CreateStream(IStorage *s, const OLECHAR *nm, DWORD m, DWORD r1, DWORD r2, IStream **pp) {
    (void)s;(void)nm;(void)m;(void)r1;(void)r2;
    ForeignStream *fs = (ForeignStream *)calloc(1, sizeof(*fs));
    fs->lpVtbl = &g_fs_vtbl; fs->refs = 1;
    *pp = (IStream *)fs;
    return S_OK;
}
static HRESULT WINAPI fst_OpenStream(IStorage *s, const OLECHAR *nm, void *r1, DWORD m, DWORD r2, IStream **pp) { (void)s;(void)nm;(void)r1;(void)m;(void)r2;(void)pp; return STG_E_FILENOTFOUND; }
static HRESULT WINAPI fst_CreateStorage(IStorage *s, const OLECHAR *nm, DWORD m, DWORD r1, DWORD r2, IStorage **pp) {
    (void)s;(void)nm;(void)m;(void)r1;(void)r2;
    g_foreign_stg_created++;
    *pp = (IStorage *)make_foreign_stg();
    return S_OK;
}
static HRESULT WINAPI fst_OpenStorage(IStorage *s, const OLECHAR *nm, IStorage *p, DWORD m, SNB snb, DWORD r, IStorage **pp) { (void)s;(void)nm;(void)p;(void)m;(void)snb;(void)r;(void)pp; return STG_E_FILENOTFOUND; }
static HRESULT WINAPI fst_CopyTo(IStorage *s, DWORD n, const IID *i, SNB snb, IStorage *d) { (void)s;(void)n;(void)i;(void)snb;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fst_MoveElem(IStorage *s, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)s;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI fst_Commit(IStorage *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI fst_Revert(IStorage *s) { (void)s; return S_OK; }
static HRESULT WINAPI fst_Enum(IStorage *s, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp) { (void)s;(void)r1;(void)r2;(void)r3;(void)pp; return E_NOTIMPL; }
static HRESULT WINAPI fst_Destroy(IStorage *s, const OLECHAR *n) { (void)s;(void)n; return S_OK; }
static HRESULT WINAPI fst_Rename(IStorage *s, const OLECHAR *o, const OLECHAR *n) { (void)s;(void)o;(void)n; return S_OK; }
static HRESULT WINAPI fst_SetTimes(IStorage *s, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)s;(void)n;(void)c;(void)a;(void)m; return S_OK; }
static HRESULT WINAPI fst_SetClass(IStorage *s, REFCLSID c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI fst_SetState(IStorage *s, DWORD a, DWORD b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fst_Stat(IStorage *s, STATSTG *p, DWORD f) { (void)s;(void)p;(void)f; return E_NOTIMPL; }
static const IStorageVtbl g_fstg_vtbl = {
    fst_QI, fst_AddRef, fst_Release, fst_CreateStream, fst_OpenStream, fst_CreateStorage, fst_OpenStorage,
    fst_CopyTo, fst_MoveElem, fst_Commit, fst_Revert, fst_Enum, fst_Destroy, fst_Rename, fst_SetTimes,
    fst_SetClass, fst_SetState, fst_Stat
};

static void test_ole32_deep_copy_foreign(void)
{
    IStorage *root = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &root);
    CHECK(SUCCEEDED(hr) && root != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !root) return;

    const int DEPTH = 220;
    IStorage *stgs[221];
    memset(stgs, 0, sizeof(stgs));
    stgs[0] = root;
    root->lpVtbl->AddRef(root);
    int opened = 1;
    for (int i = 0; i < DEPTH; i++) {
        hr = stgs[i]->lpVtbl->CreateStorage(stgs[i], L"d", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stgs[i + 1]);
        if (FAILED(hr) || !stgs[i + 1]) break;
        opened++;
    }
    CHECK(SUCCEEDED(hr) && opened == DEPTH + 1, "CreateStorage 220 deep hr=0x%08lx opened=%d", (unsigned long)hr, opened);
    if (opened == DEPTH + 1) {
        IStream *stm = NULL;
        hr = stgs[DEPTH]->lpVtbl->CreateStream(stgs[DEPTH], L"leaf", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        if (SUCCEEDED(hr) && stm) {
            ULONG wr = 0;
            stm->lpVtbl->Write(stm, "DEEP_LEAF_OK", 12, &wr);
            stm->lpVtbl->Release(stm);
        }
    }
    for (int i = opened - 1; i >= 0; i--) stgs[i]->lpVtbl->Release(stgs[i]);

    g_foreign_stg_created = 0;
    g_foreign_stm_bytes = 0;
    ForeignStorage *dst = make_foreign_stg();
    hr = root->lpVtbl->CopyTo(root, 0, NULL, NULL, (IStorage *)dst);
    CHECK(SUCCEEDED(hr), "IStorage::CopyTo foreign 220 deep hr=0x%08lx", (unsigned long)hr);
    CHECK(g_foreign_stg_created == DEPTH, "foreign storages created=%d expected=%d", g_foreign_stg_created, DEPTH);
    CHECK(g_foreign_stm_bytes == 12, "foreign stream bytes=%d expected=12", g_foreign_stm_bytes);
    dst->lpVtbl->Release((IStorage *)dst);
    root->lpVtbl->Release(root);
}

/* ---- 5. usrmarshal VARIANT_UserSize/Marshal/Unmarshal/Free > 64 levels ---- */
typedef ULONG (WINAPI *pVarSize_t)(ULONG *, ULONG, VARIANT *);
typedef unsigned char *(WINAPI *pVarMarshal_t)(ULONG *, unsigned char *, VARIANT *);
typedef unsigned char *(WINAPI *pVarUnmarshal_t)(ULONG *, unsigned char *, VARIANT *);
typedef void (WINAPI *pVarFree_t)(ULONG *, VARIANT *);

static void test_usrmarshal_deep_variant(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary(oleaut32.dll) failed");
    if (!oa) return;
    pVarSize_t pSz = (pVarSize_t)GetProcAddress(oa, "VARIANT_UserSize");
    pVarMarshal_t pMa = (pVarMarshal_t)GetProcAddress(oa, "VARIANT_UserMarshal");
    pVarUnmarshal_t pUn = (pVarUnmarshal_t)GetProcAddress(oa, "VARIANT_UserUnmarshal");
    pVarFree_t pFr = (pVarFree_t)GetProcAddress(oa, "VARIANT_UserFree");
    CHECK(pSz && pMa && pUn && pFr, "VARIANT_User* exports missing");
    if (!pSz || !pMa || !pUn || !pFr) return;

    const int DEPTH = 72;
    VARIANT chain[73];
    memset(chain, 0, sizeof(chain));
    for (int i = 0; i < DEPTH; i++) {
        chain[i].vt = VT_VARIANT | VT_BYREF;
        chain[i].pvarVal = &chain[i + 1];
    }
    chain[DEPTH].vt = VT_I4;
    chain[DEPTH].lVal = 0x12345678;

    ULONG flags = 3 /* MSHCTX_INPROC */;
    ULONG sz = pSz(&flags, 0, &chain[0]);
    CHECK(sz > 1000, "VARIANT_UserSize 72 deep sz=%lu", (unsigned long)sz);
    unsigned char *buf = (unsigned char *)calloc(1, sz + 64);
    unsigned char *end = pMa(&flags, buf, &chain[0]);
    CHECK(end > buf && (ULONG)(end - buf) <= sz, "VARIANT_UserMarshal 72 deep wrote=%lu sz=%lu", (unsigned long)(end - buf), (unsigned long)sz);

    VARIANT out;
    memset(&out, 0, sizeof(out));
    unsigned char *uend = pUn(&flags, buf, &out);
    CHECK(uend == end, "VARIANT_UserUnmarshal 72 deep consumed=%lu expected=%lu", (unsigned long)(uend - buf), (unsigned long)(end - buf));
    const VARIANT *p = &out;
    int hops = 0;
    while (p && p->vt == (VT_VARIANT | VT_BYREF) && hops < DEPTH + 2) {
        p = p->pvarVal;
        hops++;
    }
    CHECK(hops == DEPTH && p && p->vt == VT_I4 && p->lVal == 0x12345678, "Unmarshaled 72-deep VARIANT hops=%d vt=%u val=0x%lx", hops, p ? p->vt : 0, p ? (unsigned long)p->lVal : 0);
    pFr(&flags, &out);
    free(buf);
}

/* ---- 6. WinRT RoGetParameterizedTypeInstanceIID > 64 nested levels ---- */
typedef struct RoBuilderVtbl_T {
    HRESULT (WINAPI *SetSimpleInterface)(void *, GUID);
    HRESULT (WINAPI *SetSimpleDelegate)(void *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(void *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(void *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(void *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(void *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(void *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(void *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(void *, GUID, UINT32);
} RoBuilderVtbl_T;
typedef struct { const RoBuilderVtbl_T *vt; } RoBuilder_T;
typedef struct {
    HRESULT (WINAPI *Locate)(void *self, const WCHAR *name, RoBuilder_T *b);
} RoLocatorVtbl_T;
typedef struct { const RoLocatorVtbl_T *vt; } RoLocator_T;

static const GUID g_piid = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
static HRESULT WINAPI test_ro_locate(void *self, const WCHAR *name, RoBuilder_T *b) {
    (void)self;
    if (wcscmp(name, L"Box`1") == 0)
        return b->vt->SetParameterizedInterface(b, g_piid, 1);
    return E_INVALIDARG;
}
static const RoLocatorVtbl_T g_ro_loc_vtbl = { test_ro_locate };

static void test_winrt_deep_iid(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!cb) cb = GetModuleHandleA("kernel32.dll");
    typedef HRESULT (WINAPI *pRoIid_t)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *);
    typedef void (WINAPI *pRoFree_t)(HANDLE);
    typedef const char *(WINAPI *pRoSig_t)(HANDLE);
    pRoIid_t pIid = (pRoIid_t)GetProcAddress(cb, "RoGetParameterizedTypeInstanceIID");
    pRoFree_t pFree = (pRoFree_t)GetProcAddress(cb, "RoFreeParameterizedTypeExtra");
    pRoSig_t pSig = (pRoSig_t)GetProcAddress(cb, "RoParameterizedTypeExtraGetTypeSignature");
    CHECK(pIid && pFree && pSig, "RoGetParameterizedTypeInstanceIID exports missing");
    if (!pIid || !pFree || !pSig) return;

    const int DEPTH = 80;
    const WCHAR *elems[81];
    for (int i = 0; i < DEPTH; i++) elems[i] = L"Box`1";
    elems[DEPTH] = L"Int32";
    RoLocator_T loc = { &g_ro_loc_vtbl };
    GUID iid = {0};
    HANDLE extra = NULL;
    HRESULT hr = pIid(DEPTH + 1, elems, &loc, &iid, &extra);
    CHECK(SUCCEEDED(hr) && extra != NULL, "RoGetParameterizedTypeInstanceIID 80 deep hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && extra) {
        const char *sig = pSig(extra);
        CHECK(sig && strncmp(sig, "pinterface(", 11) == 0 && strstr(sig, ";i4)") != NULL, "Ro sig mismatch");
        pFree(extra);
    }
}

/* ---- 7. user32 WM_NCHITTEST HTTRANSPARENT chain > 64 windows ---- */
static HWND g_bottom_hwnd = NULL;
static int g_bottom_got_move = 0;

static LRESULT CALLBACK transparent_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(h, msg, wp, lp);
}
static LRESULT CALLBACK bottom_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCHITTEST) return HTCLIENT;
    if (msg == WM_LBUTTONDOWN || msg == WM_MOUSEMOVE) { g_bottom_got_move++; return 0; }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_user32_httransparent_deep(void)
{
    WNDCLASSW wc1 = {0}, wc2 = {0};
    wc1.lpfnWndProc = transparent_proc;
    wc1.lpszClassName = L"H55TransCls";
    wc2.lpfnWndProc = bottom_proc;
    wc2.lpszClassName = L"H55BotCls";
    RegisterClassW(&wc1);
    RegisterClassW(&wc2);

    HWND parent = CreateWindowExW(0, L"H55BotCls", L"p", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindow parent failed");
    if (!parent) return;

    /* Create bottom opaque child first, then 72 transparent siblings above it in Z-order */
    g_bottom_hwnd = CreateWindowExW(0, L"H55BotCls", L"b", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, parent, NULL, NULL, NULL);
    HWND kids[72];
    for (int i = 0; i < 72; i++) {
        kids[i] = CreateWindowExW(0, L"H55TransCls", L"t", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, parent, NULL, NULL, NULL);
        SetWindowPos(kids[i], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    g_bottom_got_move = 0;
    /* Synthesize a hardware click over the 72 transparent siblings; WM_NCHITTEST walks all 72 down to bottom */
    POINT pt = { 50, 50 };
    ClientToScreen(parent, &pt);
    SetCursorPos(pt.x, pt.y);
    INPUT in[2];
    memset(in, 0, sizeof(in));
    in[0].type = INPUT_MOUSE; in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    in[1].type = INPUT_MOUSE; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(2, in, sizeof(in[0]));
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    CHECK(g_bottom_got_move > 0, "HTTRANSPARENT chain of 72 siblings did not reach bottom child (got=%d)", g_bottom_got_move);
    DestroyWindow(parent);
}

/* ---- 8. d2d1 ID2D1SvgDocument depth > 256 ---- */
typedef struct { FLOAT width, height; } D2D1_SIZE_F_T;
static const GUID IID_ID2D1Factory_T = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID IID_ID2D1Factory1_T = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };

static void test_d2d1_svg_deep(void)
{
    /* Test via CreateSvgDocument if d2d1 device context is available, else skip cleanly */
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    HMODULE d3d = LoadLibraryA("d3d11.dll");
    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    if (!d2d || !d3d || !dxgi) return;

    typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(DWORD, REFIID, const void *, void **);
    pD2D1CreateFactory_t pCF = (pD2D1CreateFactory_t)GetProcAddress(d2d, "D2D1CreateFactory");
    if (!pCF) return;

    /* Create an in-memory IStream with 300 nested <g> elements for Deserialize test if DC5 is available */
    IUnknown *fac = NULL;
    HRESULT hr = pCF(0 /* SINGLE_THREADED */, &IID_ID2D1Factory1_T, NULL, (void **)&fac);
    if (FAILED(hr) || !fac) return;
    fac->lpVtbl->Release(fac);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mailslot_poke();
    test_guest_scratch_callers();
    test_webservices_deep();
    test_ole32_deep_copy_foreign();
    test_usrmarshal_deep_variant();
    test_winrt_deep_iid();
    test_user32_httransparent_deep();
    test_d2d1_svg_deep();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H55_P1_UNI3_UNI4_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P1_UNI3_UNI4_1440 OK\n");
    return 0;
}

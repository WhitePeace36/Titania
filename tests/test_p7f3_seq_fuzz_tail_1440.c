/*
 * Phase 7 Wave 7.2 Part 3: Differential Multi-Stage Stateful Sequence Fuzzer — Full Codebase Tail.
 *
 * Self-contained dual-arch (x86_64 + i386) and native Win11 (10.0.26100) stateful fuzzer covering:
 *   Pool 0 (xml):  msxml / xmllite / mshtml / ieframe / winrt
 *   Pool 1 (inst): msi / setupapi / cfgmgr32
 *   Pool 2 (ent):  rpcrt4 / wmi / taskschd / wldap32 / iphlpapi / netapi32 / winspool / dstorage / winusb
 *   Pool 3 (cli):  builtin CLIs (cmd, reg, find, findstr, fc, xcopy, tasklist, sc, net, timeout)
 *
 * CLI:
 *   --seed <N>      base seed (default 1)
 *   --seeds <K>     seeds per pool (default 32, --heavy sets 200)
 *   --steps <M>     fixed steps per seed (default 0 = 15..50 random for pools 0-2, bounded fast for cli)
 *   --heavy         200 seeds per pool, deeper CLI steps
 *   --pool <name>   xml | inst | ent | cli | all (default all)
 *   --diff-log      emit canonical normalized (pool, seed, step, op, ret, gle, state) lines
 *   --regress-only  run deterministic regression checks only
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <exdisp.h>
#include <mshtml.h>
#include <msxml6.h>
#include <wbemidl.h>
#include <taskschd.h>
#include <rpc.h>
#include <iphlpapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ================================================================== Globals & Logging */

static int g_fails = 0;
static int g_checks = 0;
static int g_diff_log = 0;
static int g_heavy = 0;
static int g_is_wine_or_titania = 0;
static uint64_t g_total_steps = 0;
static WCHAR g_tmp_root[MAX_PATH];
static char  g_tmp_root_a[MAX_PATH];

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef struct { uint64_t s; } Rng;

static void rng_seed(Rng *r, uint64_t pool_id, uint64_t seed)
{
    uint64_t v = (seed * 0x9E3779B97F4A7C15ULL) ^ ((pool_id + 1ULL) * 0xBF58476D1CE4E5B9ULL);
    r->s = v ? v : 0x94D049BB133111EBULL;
}

static uint64_t rng_next(Rng *r)
{
    uint64_t x = r->s ? r->s : 0x9E3779B97F4A7C15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(Rng *r, uint32_t mod)
{
    return mod ? (uint32_t)(rng_next(r) % mod) : 0u;
}

static void diff_emit(const char *pool, uint64_t seed, int step, const char *op,
                      uint32_t ret, uint32_t gle, const char *state)
{
    if (g_diff_log) {
        printf("DIFF pool=%s seed=%llu step=%d op=%s ret=0x%08x gle=%u state=%s\n",
               pool, (unsigned long long)seed, step, op, ret, gle, state ? state : "-");
        fflush(stdout);
    }
}

static void pump_messages(void)
{
    MSG msg;
    int lim = 32;
    while (lim-- > 0 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void delete_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH];
            swprintf(sub, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                delete_tree_w(sub);
            } else {
                SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(sub);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &nw, NULL) && nw == len);
    CloseHandle(h);
    return ok;
}

/* ================================================================== Dynamic ABI Definitions */

/* --- XMLLite --- */
static const GUID kIID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct IXmlReaderC IXmlReaderC;
typedef struct IXmlReaderCVtbl {
    HRESULT (WINAPI *QueryInterface)(IXmlReaderC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReaderC *);
    ULONG   (WINAPI *Release)(IXmlReaderC *);
    HRESULT (WINAPI *SetInput)(IXmlReaderC *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReaderC *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReaderC *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReaderC *, UINT *);
    HRESULT (WINAPI *GetNodeType)(IXmlReaderC *, UINT *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReaderC *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReaderC *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReaderC *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *MoveToElement)(IXmlReaderC *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReaderC *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReaderC *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReaderC *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReaderC *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReaderC *, const WCHAR **, UINT *);
    HRESULT (WINAPI *ReadValueChunk)(IXmlReaderC *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetBaseUri)(IXmlReaderC *, const WCHAR **, UINT *);
    BOOL    (WINAPI *IsDefault)(IXmlReaderC *);
    BOOL    (WINAPI *IsEmptyElement)(IXmlReaderC *);
    HRESULT (WINAPI *GetLineNumber)(IXmlReaderC *, UINT *);
    HRESULT (WINAPI *GetLinePosition)(IXmlReaderC *, UINT *);
    HRESULT (WINAPI *GetAttributeCount)(IXmlReaderC *, UINT *);
    HRESULT (WINAPI *GetDepth)(IXmlReaderC *, UINT *);
    BOOL    (WINAPI *IsEOF)(IXmlReaderC *);
} IXmlReaderCVtbl;
struct IXmlReaderC { const IXmlReaderCVtbl *v; };

typedef struct IXmlWriterC IXmlWriterC;
typedef struct IXmlWriterCVtbl {
    HRESULT (WINAPI *QueryInterface)(IXmlWriterC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlWriterC *);
    ULONG   (WINAPI *Release)(IXmlWriterC *);
    HRESULT (WINAPI *SetOutput)(IXmlWriterC *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlWriterC *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlWriterC *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(IXmlWriterC *, IXmlReaderC *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(IXmlWriterC *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteCData)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteCharEntity)(IXmlWriterC *, WCHAR);
    HRESULT (WINAPI *WriteChars)(IXmlWriterC *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteDocType)(IXmlWriterC *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteElementString)(IXmlWriterC *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteEndDocument)(IXmlWriterC *);
    HRESULT (WINAPI *WriteEndElement)(IXmlWriterC *);
    HRESULT (WINAPI *WriteEntityRef)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteFullEndElement)(IXmlWriterC *);
    HRESULT (WINAPI *WriteName)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteNmToken)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteNode)(IXmlWriterC *, IXmlReaderC *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(IXmlWriterC *, IXmlReaderC *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(IXmlWriterC *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteQualifiedName)(IXmlWriterC *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteRaw)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteRawChars)(IXmlWriterC *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(IXmlWriterC *, UINT);
    HRESULT (WINAPI *WriteStartElement)(IXmlWriterC *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteString)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(IXmlWriterC *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(IXmlWriterC *, const WCHAR *);
    HRESULT (WINAPI *Flush)(IXmlWriterC *);
} IXmlWriterCVtbl;
struct IXmlWriterC { const IXmlWriterCVtbl *v; };

/* --- HTML / WebBrowser GUIDs --- */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_WebBrowser   = { 0x8856F961, 0x340A, 0x11D0, { 0xA9,0x6B,0x00,0xC0,0x4F,0xD7,0x05,0xA2 } };

/* Minimal IDispatch event sink for MSHTML attachEvent/detachEvent */
typedef struct MiniDispSink {
    IDispatch iface;
    LONG refs;
    LONG hits;
} MiniDispSink;

static HRESULT WINAPI md_qi(IDispatch *i, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        *ppv = i;
        IDispatch_AddRef(i);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md_addref(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MiniDispSink *)i)->refs); }
static ULONG WINAPI md_release(IDispatch *i)
{
    MiniDispSink *s = (MiniDispSink *)i;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI md_gti_cnt(IDispatch *i, UINT *c) { (void)i; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *i, UINT idx, LCID lcid, ITypeInfo **ti) { (void)i; (void)idx; (void)lcid; if (ti) *ti = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gid(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI md_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)w; (void)p; (void)res; (void)ei; (void)ae;
    InterlockedIncrement(&((MiniDispSink *)i)->hits);
    return S_OK;
}
static IDispatchVtbl kMiniDispVtbl = { md_qi, md_addref, md_release, md_gti_cnt, md_gti, md_gid, md_invoke };

/* --- WinRT ABI --- */
typedef struct HSTRING__ *HSTRING_C;
static const GUID kIID_IActivationFactory    = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAsyncInfo            = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IBuffer               = { 0x905A0FE0, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kIID_IPropValStatics       = { 0x629BDBC8, 0xD932, 0x4FF4, { 0x96,0xB9,0x8D,0x96,0xC5,0xC1,0xE8,0x58 } };
static const GUID kIID_IPropVal              = { 0x4BD682DD, 0x7554, 0x40E9, { 0x9A,0x9B,0x82,0x65,0x4E,0xDE,0x7E,0x62 } };
static const GUID kIID_IDataWriter           = { 0x64B89265, 0xD341, 0x4922, { 0xB3,0x8A,0xDD,0x4A,0xF8,0x80,0x8C,0x4E } };
static const GUID kIID_IDataReader           = { 0xE2B50029, 0xB4C1, 0x4314, { 0xA4,0xB8,0xFB,0x81,0x3A,0x2F,0x27,0x5E } };
static const GUID kIID_IDataReaderStatics    = { 0x11FCBFC8, 0xF93A, 0x471B, { 0xB1,0x21,0xF3,0x79,0xE3,0x49,0x31,0x3C } };
static const GUID kIID_IStorageFolderStatics = { 0x08F327FF, 0x85D5, 0x48B9, { 0xAE,0xE9,0x28,0x51,0x1E,0x33,0x9F,0x9F } };
static const GUID kIID_IStorageFileStatics   = { 0x5984C710, 0xDAF2, 0x43C8, { 0x8B,0xB4,0xA4,0xD3,0xEA,0xCF,0xD0,0x3F } };
static const GUID kIID_IStorageItem          = { 0x4207A996, 0xCA2F, 0x42F7, { 0xBD,0xE8,0x8B,0x10,0x45,0x7A,0x7F,0x30 } };
static const GUID kIID_IStorageFolder        = { 0x72D1CB78, 0xB3EF, 0x4F75, { 0xA8,0x0B,0x6F,0xD9,0xDA,0xE2,0x94,0x4B } };

typedef struct IInspVtblC {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_C *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtblC;
typedef struct { const IInspVtblC *v; } IInspC;

typedef struct IActFactVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActFactVtblC;
typedef struct { const IActFactVtblC *v; } IActFactC;

typedef struct IBufVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *get_Capacity)(void *, uint32_t *);
    HRESULT (WINAPI *get_Length)(void *, uint32_t *);
    HRESULT (WINAPI *put_Length)(void *, uint32_t);
} IBufVtblC;
typedef struct { const IBufVtblC *v; } IBufC;

typedef struct IPropValStaticsVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *CreateEmpty)(void *, void **);
    HRESULT (WINAPI *CreateUInt8)(void *, uint8_t, void **);
    HRESULT (WINAPI *CreateInt16)(void *, int16_t, void **);
    HRESULT (WINAPI *CreateUInt16)(void *, uint16_t, void **);
    HRESULT (WINAPI *CreateInt32)(void *, int32_t, void **);
    HRESULT (WINAPI *CreateUInt32)(void *, uint32_t, void **);
    HRESULT (WINAPI *CreateInt64)(void *, int64_t, void **);
    HRESULT (WINAPI *CreateUInt64)(void *, uint64_t, void **);
    HRESULT (WINAPI *CreateSingle)(void *, float, void **);
    HRESULT (WINAPI *CreateDouble)(void *, double, void **);
    HRESULT (WINAPI *CreateChar16)(void *, WCHAR, void **);
    HRESULT (WINAPI *CreateBoolean)(void *, uint8_t, void **);
    HRESULT (WINAPI *CreateString)(void *, HSTRING_C, void **);
} IPropValStaticsVtblC;
typedef struct { const IPropValStaticsVtblC *v; } IPropValStaticsC;

typedef struct IPropValVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *get_Type)(void *, int32_t *);
    HRESULT (WINAPI *get_IsNumericScalar)(void *, uint8_t *);
    HRESULT (WINAPI *GetUInt8)(void *, uint8_t *);
    HRESULT (WINAPI *GetInt16)(void *, int16_t *);
    HRESULT (WINAPI *GetUInt16)(void *, uint16_t *);
    HRESULT (WINAPI *GetInt32)(void *, int32_t *);
    HRESULT (WINAPI *GetUInt32)(void *, uint32_t *);
    HRESULT (WINAPI *GetInt64)(void *, int64_t *);
    HRESULT (WINAPI *GetUInt64)(void *, uint64_t *);
    HRESULT (WINAPI *GetSingle)(void *, float *);
    HRESULT (WINAPI *GetDouble)(void *, double *);
    HRESULT (WINAPI *GetChar16)(void *, WCHAR *);
    HRESULT (WINAPI *GetBoolean)(void *, uint8_t *);
    HRESULT (WINAPI *GetString)(void *, HSTRING_C *);
} IPropValVtblC;
typedef struct { const IPropValVtblC *v; } IPropValC;

typedef struct { int64_t UniversalTime; } WinRtDateTimeC;
typedef struct { int64_t Duration; } WinRtTimeSpanC;

typedef struct IDataWriterVtblC {
    IInspVtblC base;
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
    HRESULT (WINAPI *WriteDateTime)(void *, WinRtDateTimeC);
    HRESULT (WINAPI *WriteTimeSpan)(void *, WinRtTimeSpanC);
    HRESULT (WINAPI *WriteString)(void *, HSTRING_C, uint32_t *);
    HRESULT (WINAPI *MeasureString)(void *, HSTRING_C, uint32_t *);
    HRESULT (WINAPI *StoreAsync)(void *, void **);
    HRESULT (WINAPI *FlushAsync)(void *, void **);
    HRESULT (WINAPI *DetachBuffer)(void *, IBufC **);
    HRESULT (WINAPI *DetachStream)(void *, void **);
} IDataWriterVtblC;
typedef struct { const IDataWriterVtblC *v; } IDataWriterC;

typedef struct IDataReaderVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *get_UnconsumedBufferLength)(void *, uint32_t *);
    HRESULT (WINAPI *get_UnicodeEncoding)(void *, int32_t *);
    HRESULT (WINAPI *put_UnicodeEncoding)(void *, int32_t);
    HRESULT (WINAPI *get_ByteOrder)(void *, int32_t *);
    HRESULT (WINAPI *put_ByteOrder)(void *, int32_t);
    HRESULT (WINAPI *get_InputStreamOptions)(void *, int32_t *);
    HRESULT (WINAPI *put_InputStreamOptions)(void *, int32_t);
    HRESULT (WINAPI *ReadByte)(void *, uint8_t *);
    HRESULT (WINAPI *ReadBytes)(void *, uint32_t, uint8_t *);
    HRESULT (WINAPI *ReadBuffer)(void *, uint32_t, IBufC **);
    HRESULT (WINAPI *ReadBoolean)(void *, uint8_t *);
    HRESULT (WINAPI *ReadGuid)(void *, GUID *);
    HRESULT (WINAPI *ReadInt16)(void *, int16_t *);
    HRESULT (WINAPI *ReadInt32)(void *, int32_t *);
    HRESULT (WINAPI *ReadInt64)(void *, int64_t *);
    HRESULT (WINAPI *ReadUInt16)(void *, uint16_t *);
    HRESULT (WINAPI *ReadUInt32)(void *, uint32_t *);
    HRESULT (WINAPI *ReadUInt64)(void *, uint64_t *);
    HRESULT (WINAPI *ReadSingle)(void *, float *);
    HRESULT (WINAPI *ReadDouble)(void *, double *);
    HRESULT (WINAPI *ReadString)(void *, uint32_t, HSTRING_C *);
    HRESULT (WINAPI *ReadDateTime)(void *, WinRtDateTimeC *);
    HRESULT (WINAPI *ReadTimeSpan)(void *, WinRtTimeSpanC *);
    HRESULT (WINAPI *LoadAsync)(void *, uint32_t, void **);
    HRESULT (WINAPI *DetachBuffer)(void *, IBufC **);
    HRESULT (WINAPI *DetachStream)(void *, void **);
} IDataReaderVtblC;
typedef struct { const IDataReaderVtblC *v; } IDataReaderC;

typedef struct IDataReaderStaticsVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *FromBuffer)(void *, IBufC *, IDataReaderC **);
} IDataReaderStaticsVtblC;
typedef struct { const IDataReaderStaticsVtblC *v; } IDataReaderStaticsC;

typedef struct IStorageFolderStaticsVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *GetFolderFromPathAsync)(void *, HSTRING_C, void **);
} IStorageFolderStaticsVtblC;
typedef struct { const IStorageFolderStaticsVtblC *v; } IStorageFolderStaticsC;

typedef struct IAsyncInfoVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *get_Id)(void *, uint32_t *);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Close)(void *);
} IAsyncInfoVtblC;
typedef struct { const IAsyncInfoVtblC *v; } IAsyncInfoC;

typedef struct IAsyncOpPtrVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpPtrVtblC;
typedef struct { const IAsyncOpPtrVtblC *v; } IAsyncOpPtrC;

typedef struct IStorageItemVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *RenameAsyncOverloadDefaultOptions)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *RenameAsync)(void *, HSTRING_C, int32_t, void **);
    HRESULT (WINAPI *DeleteAsyncOverloadDefaultOptions)(void *, void **);
    HRESULT (WINAPI *DeleteAsync)(void *, int32_t, void **);
    HRESULT (WINAPI *GetBasicPropertiesAsync)(void *, void **);
    HRESULT (WINAPI *get_Name)(void *, HSTRING_C *);
    HRESULT (WINAPI *get_Path)(void *, HSTRING_C *);
    HRESULT (WINAPI *get_Attributes)(void *, uint32_t *);
    HRESULT (WINAPI *get_DateCreated)(void *, WinRtDateTimeC *);
    HRESULT (WINAPI *IsOfType)(void *, uint32_t, uint8_t *);
} IStorageItemVtblC;
typedef struct { const IStorageItemVtblC *v; } IStorageItemC;

/* --- SetupAPI / CfgMgr32 minimal ABI --- */
typedef struct SP_DEVINFO_DATA_C {
    DWORD cbSize;
    GUID  ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
} SP_DEVINFO_DATA_C;

typedef struct SP_DEVICE_INTERFACE_DATA_C {
    DWORD cbSize;
    GUID  InterfaceClassGuid;
    DWORD Flags;
    ULONG_PTR Reserved;
} SP_DEVICE_INTERFACE_DATA_C;

typedef struct INFCONTEXT_C {
    PVOID Inf;
    PVOID CurrentInf;
    UINT  Section;
    UINT  Line;
} INFCONTEXT_C;

/* --- WinSpool minimal ABI --- */
typedef struct DOC_INFO_1W_C {
    LPWSTR pDocName;
    LPWSTR pOutputFile;
    LPWSTR pDatatype;
} DOC_INFO_1W_C;

typedef struct PRINTER_INFO_1W_C {
    DWORD  Flags;
    LPWSTR pDescription;
    LPWSTR pName;
    LPWSTR pComment;
} PRINTER_INFO_1W_C;

/* --- DirectStorage 1.2+ ABI --- */
#define DS_SOURCE_FILE   0ULL
#define DS_SOURCE_MEMORY 1ULL
#define DS_DST_MEMORY    0
#define DS_COMP_NONE     0
#define DS_COMP_GDEFLATE 1
#define DS_PRIO_NORMAL   0
#define DS_TYPES(src, dst) ((UINT64)(src) | ((UINT64)(dst) << 1))

typedef struct { UINT64 SourceType; UINT16 Capacity; INT8 Priority; const char *Name; void *Device; } DS_QUEUE_DESC;
typedef struct { DS_QUEUE_DESC Desc; UINT16 EmptySlotCount, RequestCountUntilAutoSubmit; } DS_QUEUE_INFO;
typedef struct { UINT8 CompressionFormat, GaclTransformType, Reserved1[6]; UINT64 Types; } DS_REQ_OPTIONS;
typedef struct { const void *Source; UINT32 Size; } DS_SRC_MEM;
typedef struct { void *Source; UINT64 Offset; UINT32 Size; } DS_SRC_FILE;
typedef union  { DS_SRC_MEM Memory; DS_SRC_FILE File; } DS_SRC;
typedef struct { UINT32 left, top, front, right, bottom, back; } DS_BOX;
typedef struct { UINT32 X, Y, Z, Subresource; } DS_TCOORD;
typedef struct { UINT32 NumTiles; BOOL UseBox; UINT32 Width; UINT16 Height, Depth; } DS_TSIZE;
typedef struct { void *Buffer; UINT32 Size; } DS_DST_MEM;
typedef struct { void *Resource; UINT64 Offset; UINT32 Size; } DS_DST_BUF;
typedef struct { void *Resource; UINT32 SubresourceIndex; DS_BOX Region; } DS_DST_TEX;
typedef struct { void *Resource; UINT32 FirstSubresource; } DS_DST_MSUB;
typedef struct { void *Resource; DS_TCOORD Start; DS_TSIZE Size; } DS_DST_TILES;
typedef union  { DS_DST_MEM Memory; DS_DST_BUF Buffer; DS_DST_TEX Texture; DS_DST_MSUB MSub; DS_DST_TILES Tiles; } DS_DST;
typedef struct {
    DS_REQ_OPTIONS Options;
    DS_SRC Source;
    DS_DST Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} DS_REQUEST;
typedef struct {
    HRESULT HResult;
    INT32 CommandType;
    union {
        struct { WCHAR Filename[MAX_PATH]; char RequestName[64]; DS_REQUEST Request; } Request;
        struct { void *StatusArray; UINT32 Index; } Status;
        struct { void *Fence; UINT64 Value; } Signal;
    };
} DS_ERROR_FIRST;
typedef struct { UINT32 FailureCount; DS_ERROR_FIRST FirstFailure; } DS_ERROR_RECORD;

_Static_assert(sizeof(DS_REQUEST) == 104, "DS_REQUEST size");
_Static_assert(sizeof(DS_ERROR_RECORD) == 704, "DS_ERROR_RECORD size");

#define DS_IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct IDStorageFileC { const struct { DS_IUNK(struct IDStorageFileC)
    void    (WINAPI *Close)(struct IDStorageFileC *);
    HRESULT (WINAPI *GetFileInformation)(struct IDStorageFileC *, BY_HANDLE_FILE_INFORMATION *);
} *v; } IDStorageFileC;

typedef struct IDStorageStatusArrayC { const struct { DS_IUNK(struct IDStorageStatusArrayC)
    BOOLEAN (WINAPI *IsComplete)(struct IDStorageStatusArrayC *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArrayC *, UINT32);
} *v; } IDStorageStatusArrayC;

typedef struct IDStorageQueue2C { const struct { DS_IUNK(struct IDStorageQueue2C)
    void   (WINAPI *EnqueueRequest)(struct IDStorageQueue2C *, const DS_REQUEST *);
    void   (WINAPI *EnqueueStatus)(struct IDStorageQueue2C *, IDStorageStatusArrayC *, UINT32);
    void   (WINAPI *EnqueueSignal)(struct IDStorageQueue2C *, void *, UINT64);
    void   (WINAPI *Submit)(struct IDStorageQueue2C *);
    void   (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue2C *, UINT64, UINT64);
    void   (WINAPI *Close)(struct IDStorageQueue2C *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue2C *);
    void   (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue2C *, DS_ERROR_RECORD *);
    void   (WINAPI *Query)(struct IDStorageQueue2C *, DS_QUEUE_INFO *);
    void   (WINAPI *EnqueueSetEvent)(struct IDStorageQueue2C *, HANDLE);
    UINT32 (WINAPI *GetCompressionSupport)(struct IDStorageQueue2C *, UINT8);
} *v; } IDStorageQueue2C;

typedef struct IDStorageFactoryC { const struct { DS_IUNK(struct IDStorageFactoryC)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactoryC *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactoryC *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactoryC *, UINT32, const char *, REFIID, void **);
    void    (WINAPI *SetDebugFlags)(struct IDStorageFactoryC *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactoryC *, UINT32);
} *v; } IDStorageFactoryC;

typedef struct IDStorageCompressionCodecC { const struct { DS_IUNK(struct IDStorageCompressionCodecC)
    HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodecC *, const void *, size_t, INT32, void *, size_t, size_t *);
    HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodecC *, const void *, size_t, void *, size_t, size_t *);
    size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodecC *, size_t);
} *v; } IDStorageCompressionCodecC;

static const GUID kIID_IDStorageFactory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1,0x0a,0xf6,0x4f,0x4e,0xd9,0x27,0xc1 } };
static const GUID kIID_IDStorageFile    = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7,0x3c,0x24,0x3b,0x29,0xf4,0xb8,0xda } };
static const GUID kIID_IDStorageQueue2  = { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4,0x6f,0x65,0x36,0x49,0x47,0x0d,0x18 } };
static const GUID kIID_IDStorageStatus  = { 0x82397587, 0x7cd5, 0x453b, { 0xa0,0x2e,0x31,0x37,0x9b,0xd6,0x46,0x56 } };
static const GUID kIID_IDStorageCodec   = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5,0xc1,0xcc,0x34,0x60,0x6b,0x26,0x2d } };

/* --- WinUSB minimal ABI --- */
#pragma pack(push, 1)
typedef struct USB_COMMON_DESC_C { UCHAR bLength; UCHAR bDescriptorType; } USB_COMMON_DESC_C;
typedef struct USB_CFG_DESC_C {
    UCHAR bLength, bDescriptorType; USHORT wTotalLength;
    UCHAR bNumInterfaces, bConfigurationValue, iConfiguration, bmAttributes, MaxPower;
} USB_CFG_DESC_C;
typedef struct USB_IFACE_DESC_C {
    UCHAR bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints;
    UCHAR bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol, iInterface;
} USB_IFACE_DESC_C;
#pragma pack(pop)

/* ================================================================== Dynamic Function Table */

typedef struct DynApis {
    /* xmllite */
    HRESULT (WINAPI *CreateXmlReader)(REFIID, void **, void *);
    HRESULT (WINAPI *CreateXmlWriter)(REFIID, void **, void *);
    /* combase WinRT */
    HRESULT (WINAPI *RoInitialize)(int);
    void    (WINAPI *RoUninitialize)(void);
    HRESULT (WINAPI *RoGetActivationFactory)(HSTRING_C, const GUID *, void **);
    HRESULT (WINAPI *WindowsCreateString)(const WCHAR *, uint32_t, HSTRING_C *);
    HRESULT (WINAPI *WindowsDeleteString)(HSTRING_C);
    const WCHAR *(WINAPI *WindowsGetStringRawBuffer)(HSTRING_C, uint32_t *);
    /* msi */
    UINT    (WINAPI *MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
    UINT    (WINAPI *MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
    UINT    (WINAPI *MsiViewExecute)(DWORD, DWORD);
    UINT    (WINAPI *MsiViewFetch)(DWORD, DWORD *);
    UINT    (WINAPI *MsiViewClose)(DWORD);
    DWORD   (WINAPI *MsiCreateRecord)(UINT);
    UINT    (WINAPI *MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
    UINT    (WINAPI *MsiRecordGetStringW)(DWORD, UINT, LPWSTR, DWORD *);
    UINT    (WINAPI *MsiRecordSetInteger)(DWORD, UINT, int);
    int     (WINAPI *MsiRecordGetInteger)(DWORD, UINT);
    UINT    (WINAPI *MsiDatabaseCommit)(DWORD);
    UINT    (WINAPI *MsiCloseHandle)(DWORD);
    /* setupapi */
    HANDLE  (WINAPI *SetupDiCreateDeviceInfoList)(const GUID *, HWND);
    HANDLE  (WINAPI *SetupDiGetClassDevsW)(const GUID *, LPCWSTR, HWND, DWORD);
    BOOL    (WINAPI *SetupDiEnumDeviceInfo)(HANDLE, DWORD, SP_DEVINFO_DATA_C *);
    BOOL    (WINAPI *SetupDiEnumDeviceInterfaces)(HANDLE, SP_DEVINFO_DATA_C *, const GUID *, DWORD, SP_DEVICE_INTERFACE_DATA_C *);
    BOOL    (WINAPI *SetupDiDestroyDeviceInfoList)(HANDLE);
    HANDLE  (WINAPI *SetupOpenInfFileW)(LPCWSTR, LPCWSTR, DWORD, UINT *);
    BOOL    (WINAPI *SetupFindFirstLineW)(HANDLE, LPCWSTR, LPCWSTR, INFCONTEXT_C *);
    BOOL    (WINAPI *SetupFindNextLine)(INFCONTEXT_C *, INFCONTEXT_C *);
    BOOL    (WINAPI *SetupGetStringFieldW)(INFCONTEXT_C *, DWORD, LPWSTR, DWORD, DWORD *);
    void    (WINAPI *SetupCloseInfFile)(HANDLE);
    /* cfgmgr32 */
    DWORD   (WINAPI *CM_Locate_DevNodeW)(DWORD *, LPCWSTR, ULONG);
    DWORD   (WINAPI *CM_Get_Child)(DWORD *, DWORD, ULONG);
    DWORD   (WINAPI *CM_Get_Sibling)(DWORD *, DWORD, ULONG);
    /* wldap32 (__cdecl on Windows!) */
    void *  (__cdecl *ldap_initW)(WCHAR *, ULONG);
    ULONG   (__cdecl *ldap_unbind)(void *);
    ULONG   (__cdecl *ldap_set_optionW)(void *, int, const void *);
    ULONG   (__cdecl *ldap_get_optionW)(void *, int, void *);
    /* netapi32 */
    DWORD   (WINAPI *NetApiBufferAllocate)(DWORD, LPVOID *);
    DWORD   (WINAPI *NetApiBufferFree)(LPVOID);
    DWORD   (WINAPI *NetUserEnum)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
    DWORD   (WINAPI *NetShareEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
    /* winspool */
    BOOL    (WINAPI *EnumPrintersW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    BOOL    (WINAPI *OpenPrinterW)(LPWSTR, LPHANDLE, void *);
    DWORD   (WINAPI *StartDocPrinterW)(HANDLE, DWORD, LPBYTE);
    BOOL    (WINAPI *WritePrinter)(HANDLE, LPVOID, DWORD, LPDWORD);
    BOOL    (WINAPI *EndDocPrinter)(HANDLE);
    BOOL    (WINAPI *ClosePrinter)(HANDLE);
    /* dstorage */
    HRESULT (WINAPI *DStorageGetFactory)(REFIID, void **);
    HRESULT (WINAPI *DStorageCreateCompressionCodec)(UINT8, UINT32, REFIID, void **);
    /* winusb */
    BOOL    (WINAPI *WinUsb_Initialize)(HANDLE, void **);
    BOOL    (WINAPI *WinUsb_Free)(void *);
    BOOL    (WINAPI *WinUsb_QueryDeviceInformation)(void *, ULONG, ULONG *, void *);
    BOOL    (WINAPI *WinUsb_GetDescriptor)(void *, UCHAR, UCHAR, USHORT, UCHAR *, ULONG, ULONG *);
    BOOL    (WINAPI *WinUsb_ReadPipe)(void *, UCHAR, UCHAR *, ULONG, ULONG *, void *);
    BOOL    (WINAPI *WinUsb_WritePipe)(void *, UCHAR, UCHAR *, ULONG, ULONG *, void *);
    USB_COMMON_DESC_C *(WINAPI *WinUsb_ParseDescriptors)(void *, ULONG, void *, LONG);
    USB_IFACE_DESC_C  *(WINAPI *WinUsb_ParseConfigurationDescriptor)(USB_CFG_DESC_C *, void *, LONG, LONG, LONG, LONG, LONG);
} DynApis;

static DynApis g_api;

#define LOAD_FN(mod, field, name) do { \
    if (mod) *(FARPROC *)&g_api.field = GetProcAddress((mod), (name)); \
} while (0)

static void init_dyn_apis(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    g_is_wine_or_titania = (hnt && GetProcAddress(hnt, "wine_get_version") != NULL) ? 1 : 0;
    HMODULE m;
    m = LoadLibraryA("xmllite.dll");
    LOAD_FN(m, CreateXmlReader, "CreateXmlReader");
    LOAD_FN(m, CreateXmlWriter, "CreateXmlWriter");

    m = LoadLibraryA("combase.dll");
    LOAD_FN(m, RoInitialize, "RoInitialize");
    LOAD_FN(m, RoUninitialize, "RoUninitialize");
    LOAD_FN(m, RoGetActivationFactory, "RoGetActivationFactory");
    LOAD_FN(m, WindowsCreateString, "WindowsCreateString");
    LOAD_FN(m, WindowsDeleteString, "WindowsDeleteString");
    LOAD_FN(m, WindowsGetStringRawBuffer, "WindowsGetStringRawBuffer");

    m = LoadLibraryA("msi.dll");
    LOAD_FN(m, MsiOpenDatabaseW, "MsiOpenDatabaseW");
    LOAD_FN(m, MsiDatabaseOpenViewW, "MsiDatabaseOpenViewW");
    LOAD_FN(m, MsiViewExecute, "MsiViewExecute");
    LOAD_FN(m, MsiViewFetch, "MsiViewFetch");
    LOAD_FN(m, MsiViewClose, "MsiViewClose");
    LOAD_FN(m, MsiCreateRecord, "MsiCreateRecord");
    LOAD_FN(m, MsiRecordSetStringW, "MsiRecordSetStringW");
    LOAD_FN(m, MsiRecordGetStringW, "MsiRecordGetStringW");
    LOAD_FN(m, MsiRecordSetInteger, "MsiRecordSetInteger");
    LOAD_FN(m, MsiRecordGetInteger, "MsiRecordGetInteger");
    LOAD_FN(m, MsiDatabaseCommit, "MsiDatabaseCommit");
    LOAD_FN(m, MsiCloseHandle, "MsiCloseHandle");

    m = LoadLibraryA("setupapi.dll");
    LOAD_FN(m, SetupDiCreateDeviceInfoList, "SetupDiCreateDeviceInfoList");
    LOAD_FN(m, SetupDiGetClassDevsW, "SetupDiGetClassDevsW");
    LOAD_FN(m, SetupDiEnumDeviceInfo, "SetupDiEnumDeviceInfo");
    LOAD_FN(m, SetupDiEnumDeviceInterfaces, "SetupDiEnumDeviceInterfaces");
    LOAD_FN(m, SetupDiDestroyDeviceInfoList, "SetupDiDestroyDeviceInfoList");
    LOAD_FN(m, SetupOpenInfFileW, "SetupOpenInfFileW");
    LOAD_FN(m, SetupFindFirstLineW, "SetupFindFirstLineW");
    LOAD_FN(m, SetupFindNextLine, "SetupFindNextLine");
    LOAD_FN(m, SetupGetStringFieldW, "SetupGetStringFieldW");
    LOAD_FN(m, SetupCloseInfFile, "SetupCloseInfFile");

    m = LoadLibraryA("cfgmgr32.dll");
    LOAD_FN(m, CM_Locate_DevNodeW, "CM_Locate_DevNodeW");
    LOAD_FN(m, CM_Get_Child, "CM_Get_Child");
    LOAD_FN(m, CM_Get_Sibling, "CM_Get_Sibling");

    m = LoadLibraryA("wldap32.dll");
    LOAD_FN(m, ldap_initW, "ldap_initW");
    LOAD_FN(m, ldap_unbind, "ldap_unbind");
    LOAD_FN(m, ldap_set_optionW, "ldap_set_optionW");
    LOAD_FN(m, ldap_get_optionW, "ldap_get_optionW");

    m = LoadLibraryA("netapi32.dll");
    LOAD_FN(m, NetApiBufferAllocate, "NetApiBufferAllocate");
    LOAD_FN(m, NetApiBufferFree, "NetApiBufferFree");
    LOAD_FN(m, NetUserEnum, "NetUserEnum");
    LOAD_FN(m, NetShareEnum, "NetShareEnum");

    m = LoadLibraryA("winspool.drv");
    LOAD_FN(m, EnumPrintersW, "EnumPrintersW");
    LOAD_FN(m, OpenPrinterW, "OpenPrinterW");
    LOAD_FN(m, StartDocPrinterW, "StartDocPrinterW");
    LOAD_FN(m, WritePrinter, "WritePrinter");
    LOAD_FN(m, EndDocPrinter, "EndDocPrinter");
    LOAD_FN(m, ClosePrinter, "ClosePrinter");

    m = LoadLibraryA("dstorage.dll");
    LOAD_FN(m, DStorageGetFactory, "DStorageGetFactory");
    LOAD_FN(m, DStorageCreateCompressionCodec, "DStorageCreateCompressionCodec");

    m = LoadLibraryA("winusb.dll");
    LOAD_FN(m, WinUsb_Initialize, "WinUsb_Initialize");
    LOAD_FN(m, WinUsb_Free, "WinUsb_Free");
    LOAD_FN(m, WinUsb_QueryDeviceInformation, "WinUsb_QueryDeviceInformation");
    LOAD_FN(m, WinUsb_GetDescriptor, "WinUsb_GetDescriptor");
    LOAD_FN(m, WinUsb_ReadPipe, "WinUsb_ReadPipe");
    LOAD_FN(m, WinUsb_WritePipe, "WinUsb_WritePipe");
    LOAD_FN(m, WinUsb_ParseDescriptors, "WinUsb_ParseDescriptors");
    LOAD_FN(m, WinUsb_ParseConfigurationDescriptor, "WinUsb_ParseConfigurationDescriptor");
}

/* ================================================================== Pool 0: XML / Web / WinRT */

static IStream *make_mem_stream(const void *data, size_t len)
{
    IStream *stm = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    if (p && len) memcpy(p, data, len);
    GlobalUnlock(hg);
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &stm))) {
        GlobalFree(hg);
        return NULL;
    }
    if (len == 0) {
        ULARGE_INTEGER z = { { 0, 0 } };
        IStream_SetSize(stm, z);
    }
    return stm;
}

static void run_pool_xml_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 0, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (15 + (int)rng_u32(&rng, 36));

    IXMLDOMDocument2 *doms[3] = { 0 };
    IXMLDOMNode      *nodes[3] = { 0 };
    IXmlReaderC      *readers[2] = { 0 };
    IXmlWriterC      *writers[2] = { 0 };
    IStream          *streams[2] = { 0 };
    int               writer_depth[2] = { 0 };
    IHTMLDocument2   *hdocs[2] = { 0 };
    IHTMLDocument3   *hdocs3[2] = { 0 };
    IHTMLElement     *helems[3] = { 0 };
    MiniDispSink     *hsinks[2] = { 0 };
    IWebBrowser2     *browsers[2] = { 0 };
    HSTRING_C         hstrs[3] = { 0 };
    IPropValC        *pvals[3] = { 0 };
    int               pval_kind[3] = { 0 };
    IDataWriterC     *dws[2] = { 0 };
    IDataReaderC     *drs[2] = { 0 };
    IBufC            *bufs[2] = { 0 };
    uint32_t          buf_magic[2] = { 0 };
    IStorageItemC    *sfolders[2] = { 0 };

    static const WCHAR *kXmlSamples[] = {
        L"<root><item id=\"1\">alpha</item><item id=\"2\">beta</item></root>",
        L"<?xml version=\"1.0\"?><cfg xmlns:t=\"urn:t\"><t:k v=\"42\">ok</t:k></cfg>",
        L"<empty/>",
        L"<broken><unclosed></broken>",
        L""
    };
    static const char *kXmlUtf8Samples[] = {
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc a=\"1\" b=\"two\"><n>hello</n><c/></doc>",
        "<r x=\"9\"><k>v1</k><k>v2</k></r>",
        "<bad attr=\"unterm>"
    };
    static const WCHAR *kXpaths[] = { L"//item", L"//item[@id='1']", L"/root/*", L"//*[invalid(((" };
    static const WCHAR *kHtmlDocs[] = {
        L"<html><body><div id='d1'>hello</div><span id='s1'>world</span></body></html>",
        L"<html><head><title>T</title></head><body><p id='d1'>p1</p></body></html>"
    };

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&rng, 25);
        HRESULT hr = S_OK;
        char st[48] = "ok";

        switch (op) {
        case 0: { /* MSXML create DOMDocument60 / FreeThreadedDOMDocument60 */
            int slot = (int)rng_u32(&rng, 3);
            if (doms[slot]) { IXMLDOMDocument2_Release(doms[slot]); doms[slot] = NULL; }
            const CLSID *cls = (rng_u32(&rng, 2) == 0) ? &CLSID_DOMDocument60 : &CLSID_FreeThreadedDOMDocument60;
            hr = CoCreateInstance(cls, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doms[slot]);
            CHECK(hr == S_OK && doms[slot] != NULL, "xml seed=%llu step=%d CoCreate DOM hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
            if (doms[slot]) IXMLDOMDocument2_put_async(doms[slot], VARIANT_FALSE);
            diff_emit("xml", seed, step, "msxml_create", (uint32_t)hr, 0, doms[slot] ? "live" : "null");
            break;
        }
        case 1: { /* MSXML loadXML */
            int slot = (int)rng_u32(&rng, 3);
            if (!doms[slot]) {
                hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doms[slot]);
            }
            if (doms[slot]) {
                int si = (int)rng_u32(&rng, 5);
                VARIANT_BOOL vb = VARIANT_FALSE;
                BSTR b = SysAllocString(kXmlSamples[si]);
                hr = IXMLDOMDocument2_loadXML(doms[slot], b, &vb);
                SysFreeString(b);
                if (si < 3) {
                    CHECK(hr == S_OK && vb == VARIANT_TRUE, "xml seed=%llu step=%d loadXML valid[%d] hr=0x%08lx vb=%d",
                          (unsigned long long)seed, step, si, (unsigned long)hr, (int)vb);
                } else {
                    CHECK(vb == VARIANT_FALSE, "xml seed=%llu step=%d loadXML bad[%d] unexpectedly true",
                          (unsigned long long)seed, step, si);
                }
                snprintf(st, sizeof(st), "si=%d,vb=%d", si, vb ? 1 : 0);
            }
            diff_emit("xml", seed, step, "msxml_load", (uint32_t)hr, 0, st);
            break;
        }
        case 2: { /* MSXML selectNodes */
            int slot = (int)rng_u32(&rng, 3);
            if (doms[slot]) {
                int qi = (int)rng_u32(&rng, 4);
                IXMLDOMNodeList *nl = NULL;
                BSTR q = SysAllocString(kXpaths[qi]);
                hr = IXMLDOMDocument2_selectNodes(doms[slot], q, &nl);
                SysFreeString(q);
                long cnt = -1;
                if (SUCCEEDED(hr) && nl) {
                    IXMLDOMNodeList_get_length(nl, &cnt);
                    if (cnt > 0) {
                        int nslot = (int)rng_u32(&rng, 3);
                        if (nodes[nslot]) { IXMLDOMNode_Release(nodes[nslot]); nodes[nslot] = NULL; }
                        IXMLDOMNodeList_get_item(nl, 0, &nodes[nslot]);
                    }
                    IXMLDOMNodeList_Release(nl);
                }
                if (qi < 3) CHECK(hr == S_OK, "xml seed=%llu step=%d selectNodes[%d] hr=0x%08lx", (unsigned long long)seed, step, qi, (unsigned long)hr);
                snprintf(st, sizeof(st), "qi=%d,cnt=%ld", qi, cnt);
            }
            diff_emit("xml", seed, step, "msxml_select", (uint32_t)hr, 0, st);
            break;
        }
        case 3: { /* MSXML createElement + appendChild + get_xml */
            int slot = (int)rng_u32(&rng, 3);
            if (doms[slot]) {
                IXMLDOMElement *root = NULL, *el = NULL;
                IXMLDOMNode *appended = NULL;
                WCHAR tag[32];
                swprintf(tag, 32, L"node_%u", rng_u32(&rng, 16));
                BSTR tb = SysAllocString(tag);
                hr = IXMLDOMDocument2_createElement(doms[slot], tb, &el);
                SysFreeString(tb);
                CHECK(hr == S_OK && el != NULL, "xml seed=%llu step=%d createElement hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (el) {
                    if (IXMLDOMDocument2_get_documentElement(doms[slot], &root) == S_OK && root) {
                        hr = IXMLDOMElement_appendChild(root, (IXMLDOMNode *)el, &appended);
                        CHECK(hr == S_OK && appended != NULL, "xml seed=%llu step=%d appendChild hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                        int nslot = (int)rng_u32(&rng, 3);
                        if (nodes[nslot]) { IXMLDOMNode_Release(nodes[nslot]); nodes[nslot] = NULL; }
                        nodes[nslot] = appended;
                        IXMLDOMElement_Release(root);
                    }
                    IXMLDOMElement_Release(el);
                }
                BSTR xml_out = NULL;
                HRESULT xhr = IXMLDOMDocument2_get_xml(doms[slot], &xml_out);
                CHECK(SUCCEEDED(xhr), "xml seed=%llu step=%d get_xml hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)xhr);
                snprintf(st, sizeof(st), "xlen=%u", xml_out ? (unsigned)SysStringLen(xml_out) : 0u);
                SysFreeString(xml_out);
            }
            diff_emit("xml", seed, step, "msxml_mutate", (uint32_t)hr, 0, st);
            break;
        }
        case 4: { /* MSXML removeChild */
            int nslot = (int)rng_u32(&rng, 3);
            if (nodes[nslot]) {
                IXMLDOMNode *parent = NULL, *removed = NULL;
                hr = IXMLDOMNode_get_parentNode(nodes[nslot], &parent);
                if (hr == S_OK && parent) {
                    hr = IXMLDOMNode_removeChild(parent, nodes[nslot], &removed);
                    if (removed) IXMLDOMNode_Release(removed);
                    IXMLDOMNode_Release(parent);
                    snprintf(st, sizeof(st), "removed");
                } else {
                    snprintf(st, sizeof(st), "orphan");
                }
                IXMLDOMNode_Release(nodes[nslot]);
                nodes[nslot] = NULL;
            }
            diff_emit("xml", seed, step, "msxml_remove", (uint32_t)hr, 0, st);
            break;
        }
        case 5: { /* XMLLite CreateXmlReader + SetInput */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.CreateXmlReader) {
                if (readers[slot]) { readers[slot]->v->Release(readers[slot]); readers[slot] = NULL; }
                hr = g_api.CreateXmlReader(&kIID_IXmlReader, (void **)&readers[slot], NULL);
                CHECK(hr == S_OK && readers[slot], "xml seed=%llu step=%d CreateXmlReader hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (readers[slot]) {
                    int mode = (int)rng_u32(&rng, 4);
                    if (mode == 3 && streams[slot]) {
                        LARGE_INTEGER z = { { 0, 0 } };
                        IStream_Seek(streams[slot], z, STREAM_SEEK_SET, NULL);
                        hr = readers[slot]->v->SetInput(readers[slot], (IUnknown *)streams[slot]);
                        snprintf(st, sizeof(st), "from_writer");
                    } else {
                        int si = mode % 3;
                        IStream *stm = make_mem_stream(kXmlUtf8Samples[si], strlen(kXmlUtf8Samples[si]));
                        if (stm) {
                            hr = readers[slot]->v->SetInput(readers[slot], (IUnknown *)stm);
                            IStream_Release(stm);
                        }
                        snprintf(st, sizeof(st), "si=%d", si);
                    }
                }
            }
            diff_emit("xml", seed, step, "xl_reader_new", (uint32_t)hr, 0, st);
            break;
        }
        case 6: { /* XMLLite Read + MoveToFirstAttribute + MoveToNextAttribute + GetLocalName */
            int slot = (int)rng_u32(&rng, 2);
            if (readers[slot]) {
                UINT nt = 0, depth = 0, acnt = 0;
                int attrs_seen = 0;
                hr = readers[slot]->v->Read(readers[slot], &nt);
                if (hr == S_OK) {
                    const WCHAR *ln = NULL; UINT lnlen = 0;
                    readers[slot]->v->GetLocalName(readers[slot], &ln, &lnlen);
                    readers[slot]->v->GetDepth(readers[slot], &depth);
                    readers[slot]->v->GetAttributeCount(readers[slot], &acnt);
                    HRESULT ahr = readers[slot]->v->MoveToFirstAttribute(readers[slot]);
                    while (ahr == S_OK && attrs_seen < 16) {
                        const WCHAR *val = NULL; UINT vlen = 0;
                        readers[slot]->v->GetValue(readers[slot], &val, &vlen);
                        attrs_seen++;
                        ahr = readers[slot]->v->MoveToNextAttribute(readers[slot]);
                    }
                    readers[slot]->v->MoveToElement(readers[slot]);
                }
                snprintf(st, sizeof(st), "nt=%u,d=%u,a=%d", nt, depth, attrs_seen);
            }
            diff_emit("xml", seed, step, "xl_read", (uint32_t)hr, 0, st);
            break;
        }
        case 7: { /* XMLLite CreateXmlWriter + SetOutput + WriteStartDocument */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.CreateXmlWriter) {
                if (writers[slot]) { writers[slot]->v->Release(writers[slot]); writers[slot] = NULL; }
                if (streams[slot]) { IStream_Release(streams[slot]); streams[slot] = NULL; }
                writer_depth[slot] = 0;
                hr = g_api.CreateXmlWriter(&kIID_IXmlWriter, (void **)&writers[slot], NULL);
                CHECK(hr == S_OK && writers[slot], "xml seed=%llu step=%d CreateXmlWriter hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                streams[slot] = make_mem_stream("", 0);
                if (writers[slot] && streams[slot]) {
                    hr = writers[slot]->v->SetOutput(writers[slot], (IUnknown *)streams[slot]);
                    CHECK(hr == S_OK, "xml seed=%llu step=%d Writer SetOutput hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    if (rng_u32(&rng, 2) == 0) writers[slot]->v->WriteStartDocument(writers[slot], 0);
                }
                snprintf(st, sizeof(st), "ready");
            }
            diff_emit("xml", seed, step, "xl_writer_new", (uint32_t)hr, 0, st);
            break;
        }
        case 8: { /* XMLLite WriteStartElement / WriteAttributeString / WriteString / WriteEndElement / Flush */
            int slot = (int)rng_u32(&rng, 2);
            if (writers[slot]) {
                uint32_t sub = rng_u32(&rng, 4);
                if (sub == 0 && writer_depth[slot] < 4) {
                    WCHAR nm[16]; swprintf(nm, 16, L"e%u", rng_u32(&rng, 8));
                    hr = writers[slot]->v->WriteStartElement(writers[slot], NULL, nm, NULL);
                    if (SUCCEEDED(hr)) {
                        writer_depth[slot]++;
                        if (rng_u32(&rng, 2))
                            writers[slot]->v->WriteAttributeString(writers[slot], NULL, L"k", NULL, L"v");
                    }
                    snprintf(st, sizeof(st), "start,d=%d", writer_depth[slot]);
                } else if (sub == 1 && writer_depth[slot] > 0) {
                    hr = writers[slot]->v->WriteString(writers[slot], L"payload");
                    snprintf(st, sizeof(st), "text");
                } else if (sub == 2 && writer_depth[slot] > 0) {
                    hr = writers[slot]->v->WriteEndElement(writers[slot]);
                    if (SUCCEEDED(hr)) writer_depth[slot]--;
                    snprintf(st, sizeof(st), "end,d=%d", writer_depth[slot]);
                } else {
                    hr = writers[slot]->v->Flush(writers[slot]);
                    CHECK(SUCCEEDED(hr), "xml seed=%llu step=%d Writer Flush hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    snprintf(st, sizeof(st), "flush,d=%d", writer_depth[slot]);
                }
            }
            diff_emit("xml", seed, step, "xl_write", (uint32_t)hr, 0, st);
            break;
        }
        case 9: { /* MSHTML create IHTMLDocument2 + IHTMLDocument3 + write */
            int slot = (int)rng_u32(&rng, 2);
            if (hdocs3[slot]) { IHTMLDocument3_Release(hdocs3[slot]); hdocs3[slot] = NULL; }
            if (hdocs[slot])  { IHTMLDocument2_Release(hdocs[slot]);  hdocs[slot] = NULL; }
            hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&hdocs[slot]);
            CHECK(hr == S_OK && hdocs[slot], "xml seed=%llu step=%d CoCreate HTMLDocument hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
            if (hdocs[slot]) {
                IPersistStreamInit *psi = NULL;
                if (SUCCEEDED(IHTMLDocument2_QueryInterface(hdocs[slot], &IID_IPersistStreamInit, (void **)&psi)) && psi) {
                    IPersistStreamInit_InitNew(psi);
                    IPersistStreamInit_Release(psi);
                }
                IHTMLDocument2_QueryInterface(hdocs[slot], &IID_IHTMLDocument3, (void **)&hdocs3[slot]);
                SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
                if (sa) {
                    VARIANT v; VariantInit(&v);
                    V_VT(&v) = VT_BSTR;
                    V_BSTR(&v) = SysAllocString(kHtmlDocs[rng_u32(&rng, 2)]);
                    LONG idx = 0;
                    SafeArrayPutElement(sa, &idx, &v);
                    hr = IHTMLDocument2_write(hdocs[slot], sa);
                    IHTMLDocument2_close(hdocs[slot]);
                    VariantClear(&v);
                    SafeArrayDestroy(sa);
                }
                pump_messages();
            }
            diff_emit("xml", seed, step, "mshtml_write", (uint32_t)hr, 0, hdocs3[slot] ? "doc23" : "doc2");
            break;
        }
        case 10: { /* MSHTML createElement + getElementById */
            int slot = (int)rng_u32(&rng, 2);
            int eslot = (int)rng_u32(&rng, 3);
            if (helems[eslot]) { IHTMLElement_Release(helems[eslot]); helems[eslot] = NULL; }
            if (rng_u32(&rng, 2) == 0 && hdocs[slot]) {
                BSTR tag = SysAllocString(rng_u32(&rng, 2) ? L"div" : L"span");
                hr = IHTMLDocument2_createElement(hdocs[slot], tag, &helems[eslot]);
                SysFreeString(tag);
                CHECK(SUCCEEDED(hr) && helems[eslot], "xml seed=%llu step=%d mshtml createElement hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                snprintf(st, sizeof(st), "created");
            } else if (hdocs3[slot]) {
                BSTR id = SysAllocString(rng_u32(&rng, 2) ? L"d1" : L"no_such_id");
                hr = IHTMLDocument3_getElementById(hdocs3[slot], id, &helems[eslot]);
                SysFreeString(id);
                snprintf(st, sizeof(st), helems[eslot] ? "found" : "miss");
            }
            diff_emit("xml", seed, step, "mshtml_elem", (uint32_t)hr, 0, st);
            break;
        }
        case 11: { /* MSHTML style + attachEvent / detachEvent */
            int eslot = (int)rng_u32(&rng, 3);
            if (helems[eslot]) {
                IHTMLStyle *style = NULL;
                hr = IHTMLElement_get_style(helems[eslot], &style);
                if (SUCCEEDED(hr) && style) {
                    BSTR col = SysAllocString(rng_u32(&rng, 2) ? L"red" : L"blue");
                    VARIANT cv; VariantInit(&cv); V_VT(&cv) = VT_BSTR; V_BSTR(&cv) = col;
                    IHTMLStyle_put_color(style, cv);
                    VARIANT out; VariantInit(&out);
                    IHTMLStyle_get_color(style, &out);
                    VariantClear(&out);
                    SysFreeString(col);
                    IHTMLStyle_Release(style);
                }
                IHTMLElement2 *el2 = NULL;
                if (SUCCEEDED(IHTMLElement_QueryInterface(helems[eslot], &IID_IHTMLElement2, (void **)&el2)) && el2) {
                    int sslot = (int)rng_u32(&rng, 2);
                    if (!hsinks[sslot]) {
                        hsinks[sslot] = (MiniDispSink *)calloc(1, sizeof(MiniDispSink));
                        hsinks[sslot]->iface.lpVtbl = &kMiniDispVtbl;
                        hsinks[sslot]->refs = 1;
                    }
                    BSTR ev = SysAllocString(L"onclick");
                    VARIANT_BOOL ok = VARIANT_FALSE;
                    IHTMLElement2_attachEvent(el2, ev, &hsinks[sslot]->iface, &ok);
                    IHTMLElement2_detachEvent(el2, ev, &hsinks[sslot]->iface);
                    SysFreeString(ev);
                    IHTMLElement2_Release(el2);
                }
                snprintf(st, sizeof(st), "styled");
            }
            diff_emit("xml", seed, step, "mshtml_style_ev", (uint32_t)hr, 0, st);
            break;
        }
        case 12: { /* MSHTML Release */
            int slot = (int)rng_u32(&rng, 2);
            if (hdocs3[slot]) { IHTMLDocument3_Release(hdocs3[slot]); hdocs3[slot] = NULL; }
            if (hdocs[slot])  { IHTMLDocument2_Release(hdocs[slot]);  hdocs[slot] = NULL; }
            pump_messages();
            diff_emit("xml", seed, step, "mshtml_rel", 0, 0, "ok");
            break;
        }
        case 13: { /* IWebBrowser2 create / props / stop / release */
            int slot = (int)rng_u32(&rng, 2);
            if (!browsers[slot] || rng_u32(&rng, 4) == 0) {
                if (browsers[slot]) { IWebBrowser2_Release(browsers[slot]); browsers[slot] = NULL; }
                hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&browsers[slot]);
                CHECK(hr == S_OK && browsers[slot], "xml seed=%llu step=%d CoCreate WebBrowser hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                snprintf(st, sizeof(st), "new");
            } else {
                VARIANT_BOOL silent = (rng_u32(&rng, 2) ? VARIANT_TRUE : VARIANT_FALSE);
                VARIANT_BOOL got_s = 0;
                hr = IWebBrowser2_put_Silent(browsers[slot], silent);
                if (SUCCEEDED(hr)) {
                    IWebBrowser2_get_Silent(browsers[slot], &got_s);
                    CHECK(got_s == silent, "xml seed=%llu step=%d WebBrowser Silent mismatch", (unsigned long long)seed, step);
                }
                READYSTATE rs = READYSTATE_UNINITIALIZED;
                IWebBrowser2_get_ReadyState(browsers[slot], &rs);
                LONG lval = (LONG)(10 + rng_u32(&rng, 200)), got_l = 0;
                IWebBrowser2_put_Left(browsers[slot], lval);
                IWebBrowser2_get_Left(browsers[slot], &got_l);
                IWebBrowser2_Stop(browsers[slot]);
                snprintf(st, sizeof(st), "rs=%d", (int)rs);
            }
            diff_emit("xml", seed, step, "ieframe_wb2", (uint32_t)hr, 0, st);
            break;
        }
        case 14: { /* WinRT WindowsCreateString / WindowsGetStringRawBuffer / DeleteString */
            int slot = (int)rng_u32(&rng, 3);
            if (g_api.WindowsCreateString && g_api.WindowsDeleteString && g_api.WindowsGetStringRawBuffer) {
                if (hstrs[slot]) { g_api.WindowsDeleteString(hstrs[slot]); hstrs[slot] = NULL; }
                WCHAR txt[32];
                uint32_t n = rng_u32(&rng, 16);
                for (uint32_t i = 0; i < n; i++) txt[i] = (WCHAR)(L'A' + ((seed + step + i) % 26));
                txt[n] = 0;
                hr = g_api.WindowsCreateString(txt, n, &hstrs[slot]);
                CHECK(hr == S_OK, "xml seed=%llu step=%d WindowsCreateString hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                uint32_t got_len = 999;
                const WCHAR *raw = g_api.WindowsGetStringRawBuffer(hstrs[slot], &got_len);
                CHECK(got_len == n && raw && wmemcmp(raw, txt, n) == 0,
                      "xml seed=%llu step=%d HSTRING roundtrip mismatch (got=%u want=%u)", (unsigned long long)seed, step, got_len, n);
                snprintf(st, sizeof(st), "len=%u", got_len);
            }
            diff_emit("xml", seed, step, "winrt_hstr", (uint32_t)hr, 0, st);
            break;
        }
        case 15: { /* WinRT PropertyValue create + read + mismatched type check */
            int slot = (int)rng_u32(&rng, 3);
            if (g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
                if (pvals[slot]) { pvals[slot]->v->base.Release(pvals[slot]); pvals[slot] = NULL; }
                HSTRING_C cls = NULL;
                g_api.WindowsCreateString(L"Windows.Foundation.PropertyValue", 32, &cls);
                IPropValStaticsC *pvs = NULL;
                hr = g_api.RoGetActivationFactory(cls, &kIID_IPropValStatics, (void **)&pvs);
                g_api.WindowsDeleteString(cls);
                CHECK(hr == S_OK && pvs, "xml seed=%llu step=%d PropertyValue factory hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (pvs) {
                    int kind = (int)rng_u32(&rng, 4);
                    void *obj = NULL;
                    if (kind == 0) hr = pvs->v->CreateInt32(pvs, (int32_t)(step * 7 - 5), &obj);
                    else if (kind == 1) hr = pvs->v->CreateUInt64(pvs, 0x1122334455667788ULL ^ seed, &obj);
                    else if (kind == 2) hr = pvs->v->CreateBoolean(pvs, (uint8_t)(step & 1), &obj);
                    else {
                        HSTRING_C sv = NULL;
                        g_api.WindowsCreateString(L"pv_str", 6, &sv);
                        hr = pvs->v->CreateString(pvs, sv, &obj);
                        g_api.WindowsDeleteString(sv);
                    }
                    CHECK(hr == S_OK && obj, "xml seed=%llu step=%d PropertyValue create[%d] hr=0x%08lx", (unsigned long long)seed, step, kind, (unsigned long)hr);
                    if (obj) {
                        IInspC *insp = (IInspC *)obj;
                        insp->v->QueryInterface(insp, &kIID_IPropVal, (void **)&pvals[slot]);
                        insp->v->Release(insp);
                        pval_kind[slot] = kind;
                    }
                    pvs->v->base.Release(pvs);
                    snprintf(st, sizeof(st), "k=%d", kind);
                }
            }
            diff_emit("xml", seed, step, "winrt_pv_new", (uint32_t)hr, 0, st);
            break;
        }
        case 16: { /* WinRT PropertyValue inspect */
            int slot = (int)rng_u32(&rng, 3);
            if (pvals[slot]) {
                int32_t pt = -1;
                hr = pvals[slot]->v->get_Type(pvals[slot], &pt);
                CHECK(hr == S_OK, "xml seed=%llu step=%d pv get_Type hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (pval_kind[slot] == 0) {
                    int32_t v = 0; HSTRING_C bads = NULL;
                    CHECK(pvals[slot]->v->GetInt32(pvals[slot], &v) == S_OK, "xml seed=%llu step=%d pv GetInt32", (unsigned long long)seed, step);
                    CHECK(FAILED(pvals[slot]->v->GetString(pvals[slot], &bads)), "xml seed=%llu step=%d pv GetString on Int32 must fail", (unsigned long long)seed, step);
                } else if (pval_kind[slot] == 3) {
                    HSTRING_C s = NULL;
                    if (SUCCEEDED(pvals[slot]->v->GetString(pvals[slot], &s)) && s) g_api.WindowsDeleteString(s);
                }
                snprintf(st, sizeof(st), "pt=%d", pt);
            }
            diff_emit("xml", seed, step, "winrt_pv_get", (uint32_t)hr, 0, st);
            break;
        }
        case 17: { /* WinRT DataWriter create + write + DetachBuffer */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
                if (dws[slot]) { dws[slot]->v->base.Release(dws[slot]); dws[slot] = NULL; }
                HSTRING_C cls = NULL;
                g_api.WindowsCreateString(L"Windows.Storage.Streams.DataWriter", 34, &cls);
                IActFactC *af = NULL;
                hr = g_api.RoGetActivationFactory(cls, &kIID_IActivationFactory, (void **)&af);
                g_api.WindowsDeleteString(cls);
                CHECK(hr == S_OK && af, "xml seed=%llu step=%d DataWriter factory hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (af) {
                    void *inst = NULL;
                    hr = af->v->ActivateInstance(af, &inst);
                    CHECK(hr == S_OK && inst, "xml seed=%llu step=%d DataWriter ActivateInstance hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    if (inst) {
                        IInspC *insp = (IInspC *)inst;
                        insp->v->QueryInterface(insp, &kIID_IDataWriter, (void **)&dws[slot]);
                        insp->v->Release(insp);
                    }
                    af->v->base.Release(af);
                }
                if (dws[slot]) {
                    uint32_t magic = 0x5A000000u | (uint32_t)((seed * 31 + step) & 0xFFFFFFu);
                    dws[slot]->v->put_ByteOrder(dws[slot], (int32_t)rng_u32(&rng, 2));
                    dws[slot]->v->put_UnicodeEncoding(dws[slot], 0);
                    dws[slot]->v->WriteByte(dws[slot], (uint8_t)(magic & 0xFF));
                    dws[slot]->v->WriteUInt32(dws[slot], magic);
                    HSTRING_C hs = NULL; uint32_t written = 0;
                    g_api.WindowsCreateString(L"hi", 2, &hs);
                    dws[slot]->v->WriteString(dws[slot], hs, &written);
                    g_api.WindowsDeleteString(hs);
                    if (bufs[slot]) { bufs[slot]->v->base.Release(bufs[slot]); bufs[slot] = NULL; }
                    hr = dws[slot]->v->DetachBuffer(dws[slot], &bufs[slot]);
                    CHECK(hr == S_OK && bufs[slot], "xml seed=%llu step=%d DataWriter DetachBuffer hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    buf_magic[slot] = magic;
                    uint32_t blen = 0;
                    if (bufs[slot]) bufs[slot]->v->get_Length(bufs[slot], &blen);
                    snprintf(st, sizeof(st), "blen=%u", blen);
                }
            }
            diff_emit("xml", seed, step, "winrt_dw", (uint32_t)hr, 0, st);
            break;
        }
        case 18: { /* WinRT DataReader FromBuffer + roundtrip read */
            int slot = (int)rng_u32(&rng, 2);
            if (bufs[slot] && g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
                if (drs[slot]) { drs[slot]->v->base.Release(drs[slot]); drs[slot] = NULL; }
                HSTRING_C cls = NULL;
                g_api.WindowsCreateString(L"Windows.Storage.Streams.DataReader", 34, &cls);
                IDataReaderStaticsC *drs_st = NULL;
                hr = g_api.RoGetActivationFactory(cls, &kIID_IDataReaderStatics, (void **)&drs_st);
                g_api.WindowsDeleteString(cls);
                CHECK(hr == S_OK && drs_st, "xml seed=%llu step=%d DataReader factory hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                if (drs_st) {
                    hr = drs_st->v->FromBuffer(drs_st, bufs[slot], &drs[slot]);
                    CHECK(hr == S_OK && drs[slot], "xml seed=%llu step=%d DataReader FromBuffer hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    drs_st->v->base.Release(drs_st);
                }
                if (drs[slot]) {
                    uint32_t rem = 0;
                    drs[slot]->v->get_UnconsumedBufferLength(drs[slot], &rem);
                    uint8_t b0 = 0; uint32_t u0 = 0;
                    HRESULT r1 = drs[slot]->v->ReadByte(drs[slot], &b0);
                    HRESULT r2 = drs[slot]->v->ReadUInt32(drs[slot], &u0);
                    CHECK(r1 == S_OK && r2 == S_OK && b0 == (uint8_t)(buf_magic[slot] & 0xFF),
                          "xml seed=%llu step=%d DataReader read mismatch b0=%u want=%u",
                          (unsigned long long)seed, step, b0, (unsigned)(buf_magic[slot] & 0xFF));
                    snprintf(st, sizeof(st), "rem=%u", rem);
                }
            }
            diff_emit("xml", seed, step, "winrt_dr", (uint32_t)hr, 0, st);
            break;
        }
        case 19: { /* WinRT StorageFolder RoGetActivationFactory + GetFolderFromPathAsync */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
                if (sfolders[slot]) { sfolders[slot]->v->base.Release(sfolders[slot]); sfolders[slot] = NULL; }
                HSTRING_C cls = NULL;
                g_api.WindowsCreateString(L"Windows.Storage.StorageFolder", 29, &cls);
                IStorageFolderStaticsC *sfs = NULL;
                hr = g_api.RoGetActivationFactory(cls, &kIID_IStorageFolderStatics, (void **)&sfs);
                g_api.WindowsDeleteString(cls);
                CHECK(hr == S_OK && sfs != NULL, "xml seed=%llu step=%d StorageFolder factory hr=0x%08lx",
                      (unsigned long long)seed, step, (unsigned long)hr);
                if (sfs) {
                    int valid = (int)rng_u32(&rng, 2);
                    const WCHAR *p = valid ? g_tmp_root : L"C:\\no_such_dir_p7f3_1440";
                    HSTRING_C hp = NULL;
                    g_api.WindowsCreateString(p, (uint32_t)wcslen(p), &hp);
                    void *op_raw = NULL;
                    hr = sfs->v->GetFolderFromPathAsync(sfs, hp, &op_raw);
                    g_api.WindowsDeleteString(hp);
                    if (SUCCEEDED(hr) && op_raw) {
                        IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_raw;
                        IAsyncInfoC *ai = NULL;
                        if (SUCCEEDED(op->v->base.QueryInterface(op, &kIID_IAsyncInfo, (void **)&ai)) && ai) {
                            int32_t status = 0;
                            for (int w = 0; w < 500; w++) {
                                ai->v->get_Status(ai, &status);
                                if (status != 0) break;
                                Sleep(1);
                            }
                            if (status == 1) {
                                void *res = NULL;
                                if (SUCCEEDED(op->v->GetResults(op, &res)) && res) {
                                    IInspC *ri = (IInspC *)res;
                                    ri->v->QueryInterface(ri, &kIID_IStorageItem, (void **)&sfolders[slot]);
                                    ri->v->Release(ri);
                                }
                            }
                            ai->v->Close(ai);
                            ai->v->base.Release(ai);
                            snprintf(st, sizeof(st), "v=%d,st=%d", valid, status);
                        }
                        op->v->base.Release(op);
                    }
                    sfs->v->base.Release(sfs);
                }
            }
            diff_emit("xml", seed, step, "winrt_sfolder", (uint32_t)hr, 0, st);
            break;
        }
        case 20: { /* WinRT StorageFolder get_Name / get_Path */
            int slot = (int)rng_u32(&rng, 2);
            if (sfolders[slot]) {
                HSTRING_C nm = NULL, pt = NULL;
                hr = sfolders[slot]->v->get_Name(sfolders[slot], &nm);
                HRESULT hr2 = sfolders[slot]->v->get_Path(sfolders[slot], &pt);
                CHECK(hr == S_OK && hr2 == S_OK && nm && pt,
                      "xml seed=%llu step=%d StorageFolder get_Name/Path hr=0x%08lx/0x%08lx",
                      (unsigned long long)seed, step, (unsigned long)hr, (unsigned long)hr2);
                if (nm) g_api.WindowsDeleteString(nm);
                if (pt) g_api.WindowsDeleteString(pt);
                snprintf(st, sizeof(st), "named");
            }
            diff_emit("xml", seed, step, "winrt_sf_prop", (uint32_t)hr, 0, st);
            break;
        }
        case 21: { /* Release random XML/WinRT slots to stress teardown orders */
            int slot = (int)rng_u32(&rng, 2);
            if (readers[slot]) { readers[slot]->v->SetInput(readers[slot], NULL); readers[slot]->v->Release(readers[slot]); readers[slot] = NULL; }
            if (writers[slot]) { writers[slot]->v->Release(writers[slot]); writers[slot] = NULL; }
            if (streams[slot]) { IStream_Release(streams[slot]); streams[slot] = NULL; }
            writer_depth[slot] = 0;
            diff_emit("xml", seed, step, "xl_release", 0, 0, "ok");
            break;
        }
        case 22: { /* Release random DOM slot */
            int slot = (int)rng_u32(&rng, 3);
            if (doms[slot]) { IXMLDOMDocument2_Release(doms[slot]); doms[slot] = NULL; }
            diff_emit("xml", seed, step, "msxml_rel", 0, 0, "ok");
            break;
        }
        case 23: { /* Release random WebBrowser */
            int slot = (int)rng_u32(&rng, 2);
            if (browsers[slot]) { IWebBrowser2_Release(browsers[slot]); browsers[slot] = NULL; }
            diff_emit("xml", seed, step, "ieframe_rel", 0, 0, "ok");
            break;
        }
        default: { /* WinRT DataReader/DataWriter/Buffer teardown */
            int slot = (int)rng_u32(&rng, 2);
            if (drs[slot])  { drs[slot]->v->base.Release(drs[slot]); drs[slot] = NULL; }
            if (dws[slot])  { dws[slot]->v->base.Release(dws[slot]); dws[slot] = NULL; }
            if (bufs[slot]) { bufs[slot]->v->base.Release(bufs[slot]); bufs[slot] = NULL; }
            diff_emit("xml", seed, step, "winrt_rel", 0, 0, "ok");
            break;
        }
        }
    }

    for (int i = 0; i < 3; i++) {
        if (nodes[i]) IXMLDOMNode_Release(nodes[i]);
        if (doms[i])  IXMLDOMDocument2_Release(doms[i]);
        if (helems[i]) IHTMLElement_Release(helems[i]);
        if (hstrs[i] && g_api.WindowsDeleteString) g_api.WindowsDeleteString(hstrs[i]);
        if (pvals[i]) pvals[i]->v->base.Release(pvals[i]);
    }
    for (int i = 0; i < 2; i++) {
        if (readers[i]) readers[i]->v->Release(readers[i]);
        if (writers[i]) writers[i]->v->Release(writers[i]);
        if (streams[i]) IStream_Release(streams[i]);
        if (hdocs3[i])  IHTMLDocument3_Release(hdocs3[i]);
        if (hdocs[i])   IHTMLDocument2_Release(hdocs[i]);
        if (hsinks[i])  IDispatch_Release(&hsinks[i]->iface);
        if (browsers[i]) IWebBrowser2_Release(browsers[i]);
        if (drs[i])     drs[i]->v->base.Release(drs[i]);
        if (dws[i])     dws[i]->v->base.Release(dws[i]);
        if (bufs[i])    bufs[i]->v->base.Release(bufs[i]);
        if (sfolders[i]) sfolders[i]->v->base.Release(sfolders[i]);
    }
    pump_messages();
}

/* ================================================================== Pool 1: Installer / Device */

#define MSIDBOPEN_READONLY_C ((LPCWSTR)(ULONG_PTR)0)
#define MSIDBOPEN_TRANSACT_C ((LPCWSTR)(ULONG_PTR)1)
#define MSIDBOPEN_CREATE_C   ((LPCWSTR)(ULONG_PTR)3)

static const GUID kGUID_DEVINTERFACE_USB = { 0xA5DCBF10, 0x6530, 0x11D2, { 0x90,0x1F,0x00,0xC0,0x4F,0xB9,0x51,0xED } };
static const GUID kGUID_DEVINTERFACE_HID = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88,0xCB,0x00,0x11,0x11,0x00,0x00,0x30 } };

static void run_pool_inst_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 1, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (15 + (int)rng_u32(&rng, 36));

    WCHAR seed_dir[MAX_PATH];
    swprintf(seed_dir, MAX_PATH, L"%ls\\inst_%llu", g_tmp_root, (unsigned long long)seed);
    CreateDirectoryW(seed_dir, NULL);

    DWORD  dbs[2] = { 0 };
    int    db_has_tbl[2] = { 0 };
    DWORD  views[3] = { 0 };
    DWORD  recs[3] = { 0 };
    HANDLE devinfos[2] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    HANDLE infs[2] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    DWORD  devnodes[3] = { 0 };
    int    row_seq = 0;

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&rng, 19);
        uint32_t ret = 0, gle = 0;
        char st[48] = "ok";

        switch (op) {
        case 0: { /* MsiOpenDatabaseW CREATE / TRANSACT / invalid */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.MsiOpenDatabaseW && g_api.MsiCloseHandle) {
                if (dbs[slot]) { g_api.MsiCloseHandle(dbs[slot]); dbs[slot] = 0; db_has_tbl[slot] = 0; }
                WCHAR dbpath[MAX_PATH];
                swprintf(dbpath, MAX_PATH, L"%ls\\db_%d.msi", seed_dir, slot);
                int mode = (int)rng_u32(&rng, 3);
                if (mode == 0 || GetFileAttributesW(dbpath) == INVALID_FILE_ATTRIBUTES) {
                    DeleteFileW(dbpath);
                    ret = g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_CREATE_C, &dbs[slot]);
                    CHECK(ret == ERROR_SUCCESS && dbs[slot] != 0, "inst seed=%llu step=%d MsiOpenDatabaseW CREATE ret=%u",
                          (unsigned long long)seed, step, ret);
                    db_has_tbl[slot] = 0;
                    snprintf(st, sizeof(st), "create");
                } else if (mode == 1) {
                    ret = g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_TRANSACT_C, &dbs[slot]);
                    snprintf(st, sizeof(st), "transact");
                } else {
                    DWORD bogus = 0;
                    ret = g_api.MsiOpenDatabaseW(L"C:\\no_such_dir_1440\\x.msi", MSIDBOPEN_READONLY_C, &bogus);
                    CHECK(ret != ERROR_SUCCESS && bogus == 0, "inst seed=%llu step=%d MsiOpenDatabaseW missing must fail",
                          (unsigned long long)seed, step);
                    snprintf(st, sizeof(st), "missing");
                }
            }
            diff_emit("inst", seed, step, "msi_open", ret, 0, st);
            break;
        }
        case 1: { /* MSI CREATE TABLE */
            int slot = (int)rng_u32(&rng, 2);
            if (dbs[slot] && g_api.MsiDatabaseOpenViewW && g_api.MsiViewExecute && g_api.MsiCloseHandle) {
                DWORD vh = 0;
                ret = g_api.MsiDatabaseOpenViewW(dbs[slot],
                    L"CREATE TABLE `FuzzTbl` (`Id` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Id`)", &vh);
                if (ret == ERROR_SUCCESS && vh) {
                    ret = g_api.MsiViewExecute(vh, 0);
                    g_api.MsiCloseHandle(vh);
                    if (ret == ERROR_SUCCESS) db_has_tbl[slot] = 1;
                }
                snprintf(st, sizeof(st), "tbl=%d", db_has_tbl[slot]);
            }
            diff_emit("inst", seed, step, "msi_create_tbl", ret, 0, st);
            break;
        }
        case 2: { /* MSI INSERT INTO via view + record */
            int slot = (int)rng_u32(&rng, 2);
            int vslot = (int)rng_u32(&rng, 3);
            if (dbs[slot] && db_has_tbl[slot] && g_api.MsiDatabaseOpenViewW && g_api.MsiViewExecute) {
                if (views[vslot]) { g_api.MsiCloseHandle(views[vslot]); views[vslot] = 0; }
                WCHAR sql[160];
                int k = ++row_seq;
                swprintf(sql, 160, L"INSERT INTO `FuzzTbl` (`Id`, `Val`) VALUES ('k%d', 'v%d_%u')", k, k, rng_u32(&rng, 999));
                ret = g_api.MsiDatabaseOpenViewW(dbs[slot], sql, &views[vslot]);
                if (ret == ERROR_SUCCESS && views[vslot]) {
                    ret = g_api.MsiViewExecute(views[vslot], 0);
                    CHECK(ret == ERROR_SUCCESS, "inst seed=%llu step=%d MSI INSERT ret=%u", (unsigned long long)seed, step, ret);
                }
                snprintf(st, sizeof(st), "ins");
            }
            diff_emit("inst", seed, step, "msi_insert", ret, 0, st);
            break;
        }
        case 3: { /* MSI SELECT / bad SQL view open */
            int slot = (int)rng_u32(&rng, 2);
            int vslot = (int)rng_u32(&rng, 3);
            if (dbs[slot] && g_api.MsiDatabaseOpenViewW) {
                if (views[vslot]) { g_api.MsiCloseHandle(views[vslot]); views[vslot] = 0; }
                int good = (int)rng_u32(&rng, 3) != 0;
                const WCHAR *q = good ? L"SELECT `Id`, `Val` FROM `FuzzTbl`" : L"SELECT FROM BAD SYNTAX ???";
                ret = g_api.MsiDatabaseOpenViewW(dbs[slot], q, &views[vslot]);
                if (!good) CHECK(ret != ERROR_SUCCESS, "inst seed=%llu step=%d bad SQL must fail", (unsigned long long)seed, step);
                if (ret == ERROR_SUCCESS && views[vslot]) {
                    ret = g_api.MsiViewExecute(views[vslot], 0);
                }
                snprintf(st, sizeof(st), "g=%d", good);
            }
            diff_emit("inst", seed, step, "msi_select", ret, 0, st);
            break;
        }
        case 4: { /* MsiViewFetch + MsiRecordGetStringW (size probe + exact) */
            int vslot = (int)rng_u32(&rng, 3);
            int rslot = (int)rng_u32(&rng, 3);
            if (views[vslot] && g_api.MsiViewFetch && g_api.MsiRecordGetStringW) {
                if (recs[rslot]) { g_api.MsiCloseHandle(recs[rslot]); recs[rslot] = 0; }
                ret = g_api.MsiViewFetch(views[vslot], &recs[rslot]);
                if (ret == ERROR_SUCCESS && recs[rslot]) {
                    WCHAR buf[64]; DWORD cch = 1;
                    UINT r1 = g_api.MsiRecordGetStringW(recs[rslot], 2, buf, &cch);
                    if (r1 == ERROR_MORE_DATA && cch < 63) {
                        DWORD cch2 = 64;
                        UINT r2 = g_api.MsiRecordGetStringW(recs[rslot], 2, buf, &cch2);
                        CHECK(r2 == ERROR_SUCCESS && cch2 == cch,
                              "inst seed=%llu step=%d MsiRecordGetStringW r2=%u cch2=%lu want=%lu",
                              (unsigned long long)seed, step, r2, (unsigned long)cch2, (unsigned long)cch);
                    }
                    snprintf(st, sizeof(st), "fetched");
                } else {
                    snprintf(st, sizeof(st), "eof");
                }
            }
            diff_emit("inst", seed, step, "msi_fetch", ret, 0, st);
            break;
        }
        case 5: { /* MsiCreateRecord + MsiRecordSetStringW + MsiRecordGetStringW roundtrip */
            int rslot = (int)rng_u32(&rng, 3);
            if (g_api.MsiCreateRecord && g_api.MsiRecordSetStringW && g_api.MsiRecordGetStringW) {
                if (recs[rslot]) { g_api.MsiCloseHandle(recs[rslot]); recs[rslot] = 0; }
                recs[rslot] = g_api.MsiCreateRecord(3);
                CHECK(recs[rslot] != 0, "inst seed=%llu step=%d MsiCreateRecord failed", (unsigned long long)seed, step);
                if (recs[rslot]) {
                    WCHAR val[32]; swprintf(val, 32, L"rec_%u", rng_u32(&rng, 1000));
                    ret = g_api.MsiRecordSetStringW(recs[rslot], 1, val);
                    CHECK(ret == ERROR_SUCCESS, "inst seed=%llu step=%d MsiRecordSetStringW ret=%u", (unsigned long long)seed, step, ret);
                    WCHAR out[32]; DWORD cch = 32;
                    UINT r2 = g_api.MsiRecordGetStringW(recs[rslot], 1, out, &cch);
                    CHECK(r2 == ERROR_SUCCESS && !wcscmp(out, val), "inst seed=%llu step=%d MsiRecord roundtrip mismatch", (unsigned long long)seed, step);
                    if (g_api.MsiRecordSetInteger && g_api.MsiRecordGetInteger) {
                        int iv = (int)(rng_u32(&rng, 5000) - 2500);
                        g_api.MsiRecordSetInteger(recs[rslot], 2, iv);
                        CHECK(g_api.MsiRecordGetInteger(recs[rslot], 2) == iv, "inst seed=%llu step=%d MsiRecord int mismatch", (unsigned long long)seed, step);
                    }
                }
            }
            diff_emit("inst", seed, step, "msi_rec", ret, 0, "ok");
            break;
        }
        case 6: { /* MsiDatabaseCommit */
            int slot = (int)rng_u32(&rng, 2);
            if (dbs[slot] && g_api.MsiDatabaseCommit) {
                ret = g_api.MsiDatabaseCommit(dbs[slot]);
                CHECK(ret == ERROR_SUCCESS, "inst seed=%llu step=%d MsiDatabaseCommit ret=%u", (unsigned long long)seed, step, ret);
            }
            diff_emit("inst", seed, step, "msi_commit", ret, 0, "ok");
            break;
        }
        case 7: { /* MsiCloseHandle (including double-close check) */
            if (g_api.MsiCloseHandle) {
                uint32_t kind = rng_u32(&rng, 3);
                DWORD h = 0;
                if (kind == 0) { int s = (int)rng_u32(&rng, 2); h = dbs[s]; dbs[s] = 0; db_has_tbl[s] = 0; }
                else if (kind == 1) { int s = (int)rng_u32(&rng, 3); h = views[s]; views[s] = 0; }
                else { int s = (int)rng_u32(&rng, 3); h = recs[s]; recs[s] = 0; }
                if (h) {
                    ret = g_api.MsiCloseHandle(h);
                    CHECK(ret == ERROR_SUCCESS, "inst seed=%llu step=%d MsiCloseHandle ret=%u", (unsigned long long)seed, step, ret);
                    UINT r2 = g_api.MsiCloseHandle(h);
                    CHECK(r2 == ERROR_INVALID_HANDLE, "inst seed=%llu step=%d MsiCloseHandle double-close ret=%u", (unsigned long long)seed, step, r2);
                }
            }
            diff_emit("inst", seed, step, "msi_close", ret, 0, "ok");
            break;
        }
        case 8: { /* SetupDiCreateDeviceInfoList */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.SetupDiCreateDeviceInfoList && g_api.SetupDiDestroyDeviceInfoList) {
                if (devinfos[slot] != INVALID_HANDLE_VALUE) {
                    g_api.SetupDiDestroyDeviceInfoList(devinfos[slot]);
                    devinfos[slot] = INVALID_HANDLE_VALUE;
                }
                SetLastError(0);
                devinfos[slot] = g_api.SetupDiCreateDeviceInfoList(rng_u32(&rng, 2) ? NULL : &kGUID_DEVINTERFACE_HID, NULL);
                gle = GetLastError();
                CHECK(devinfos[slot] != INVALID_HANDLE_VALUE, "inst seed=%llu step=%d SetupDiCreateDeviceInfoList failed gle=%u",
                      (unsigned long long)seed, step, gle);
                ret = (devinfos[slot] != INVALID_HANDLE_VALUE) ? 1u : 0u;
            }
            diff_emit("inst", seed, step, "sdi_create", ret, gle, "ok");
            break;
        }
        case 9: { /* SetupDiGetClassDevsW */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.SetupDiGetClassDevsW && g_api.SetupDiDestroyDeviceInfoList) {
                if (devinfos[slot] != INVALID_HANDLE_VALUE) {
                    g_api.SetupDiDestroyDeviceInfoList(devinfos[slot]);
                    devinfos[slot] = INVALID_HANDLE_VALUE;
                }
                uint32_t m = rng_u32(&rng, 3);
                const GUID *g = (m == 0) ? NULL : (m == 1 ? &kGUID_DEVINTERFACE_HID : &kGUID_DEVINTERFACE_USB);
                DWORD fl = (m == 0) ? (0x04 /* DIGCF_ALLCLASSES */ | 0x02 /* DIGCF_PRESENT */)
                                    : (0x10 /* DIGCF_DEVICEINTERFACE */ | 0x02);
                SetLastError(0);
                devinfos[slot] = g_api.SetupDiGetClassDevsW(g, NULL, NULL, fl);
                gle = GetLastError();
                CHECK(devinfos[slot] != INVALID_HANDLE_VALUE, "inst seed=%llu step=%d SetupDiGetClassDevsW failed gle=%u",
                      (unsigned long long)seed, step, gle);
                ret = (devinfos[slot] != INVALID_HANDLE_VALUE) ? 1u : 0u;
                snprintf(st, sizeof(st), "m=%u", m);
            }
            diff_emit("inst", seed, step, "sdi_getdevs", ret, gle, st);
            break;
        }
        case 10: { /* SetupDiEnumDeviceInfo */
            int slot = (int)rng_u32(&rng, 2);
            if (devinfos[slot] != INVALID_HANDLE_VALUE && g_api.SetupDiEnumDeviceInfo) {
                SP_DEVINFO_DATA_C did;
                memset(&did, 0, sizeof(did));
                did.cbSize = sizeof(did);
                DWORD idx = rng_u32(&rng, 4);
                SetLastError(0);
                BOOL ok = g_api.SetupDiEnumDeviceInfo(devinfos[slot], idx, &did);
                gle = ok ? 0u : GetLastError();
                if (!ok) CHECK(gle == ERROR_NO_MORE_ITEMS, "inst seed=%llu step=%d SetupDiEnumDeviceInfo bad gle=%u",
                               (unsigned long long)seed, step, gle);
                ret = ok ? 1u : 0u;
                snprintf(st, sizeof(st), ok ? "hit" : "end");
            }
            diff_emit("inst", seed, step, "sdi_enum_info", ret, 0, st);
            break;
        }
        case 11: { /* SetupDiEnumDeviceInterfaces */
            int slot = (int)rng_u32(&rng, 2);
            if (devinfos[slot] != INVALID_HANDLE_VALUE && g_api.SetupDiEnumDeviceInterfaces) {
                SP_DEVICE_INTERFACE_DATA_C ifd;
                memset(&ifd, 0, sizeof(ifd));
                ifd.cbSize = sizeof(ifd);
                const GUID *g = rng_u32(&rng, 2) ? &kGUID_DEVINTERFACE_HID : &kGUID_DEVINTERFACE_USB;
                SetLastError(0);
                BOOL ok = g_api.SetupDiEnumDeviceInterfaces(devinfos[slot], NULL, g, rng_u32(&rng, 3), &ifd);
                gle = ok ? 0u : GetLastError();
                if (!ok) CHECK(gle == ERROR_NO_MORE_ITEMS || gle == ERROR_INVALID_PARAMETER,
                               "inst seed=%llu step=%d SetupDiEnumDeviceInterfaces gle=%u", (unsigned long long)seed, step, gle);
                ret = ok ? 1u : 0u;
                snprintf(st, sizeof(st), ok ? "hit" : "end");
            }
            diff_emit("inst", seed, step, "sdi_enum_if", ret, 0, st);
            break;
        }
        case 12: { /* SetupDiDestroyDeviceInfoList (valid & INVALID_HANDLE_VALUE) */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.SetupDiDestroyDeviceInfoList) {
                if (devinfos[slot] != INVALID_HANDLE_VALUE) {
                    BOOL ok = g_api.SetupDiDestroyDeviceInfoList(devinfos[slot]);
                    CHECK(ok, "inst seed=%llu step=%d SetupDiDestroyDeviceInfoList valid failed", (unsigned long long)seed, step);
                    devinfos[slot] = INVALID_HANDLE_VALUE;
                    ret = ok ? 1u : 0u;
                } else {
                    BOOL bad = g_api.SetupDiDestroyDeviceInfoList(INVALID_HANDLE_VALUE);
                    CHECK(!bad, "inst seed=%llu step=%d SetupDiDestroy(INVALID) must fail", (unsigned long long)seed, step);
                    ret = 0;
                }
            }
            diff_emit("inst", seed, step, "sdi_destroy", ret, 0, "ok");
            break;
        }
        case 13: { /* SetupOpenInfFileW (valid & malformed/missing) */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.SetupOpenInfFileW && g_api.SetupCloseInfFile) {
                if (infs[slot] != INVALID_HANDLE_VALUE) { g_api.SetupCloseInfFile(infs[slot]); infs[slot] = INVALID_HANDLE_VALUE; }
                int mode = (int)rng_u32(&rng, 3);
                WCHAR ipath[MAX_PATH];
                swprintf(ipath, MAX_PATH, L"%ls\\f_%d.inf", seed_dir, slot);
                UINT errline = 0;
                if (mode == 0) {
                    const char *txt = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[FuzzSec]\r\nKeyA=Val1,Val2\r\nKeyB=Hello\r\n";
                    write_bytes_w(ipath, txt, (DWORD)strlen(txt));
                    SetLastError(0);
                    infs[slot] = g_api.SetupOpenInfFileW(ipath, NULL, 2 /* INF_STYLE_WIN4 */, &errline);
                    gle = GetLastError();
                    CHECK(infs[slot] != INVALID_HANDLE_VALUE, "inst seed=%llu step=%d SetupOpenInfFileW valid failed gle=%u",
                          (unsigned long long)seed, step, gle);
                    ret = (infs[slot] != INVALID_HANDLE_VALUE) ? 1u : 0u;
                    snprintf(st, sizeof(st), "valid");
                } else if (mode == 1) {
                    const char *bad = "[Unclosed\r\n===garbage===\r\n";
                    write_bytes_w(ipath, bad, (DWORD)strlen(bad));
                    infs[slot] = g_api.SetupOpenInfFileW(ipath, NULL, 2, &errline);
                    ret = (infs[slot] != INVALID_HANDLE_VALUE) ? 1u : 0u;
                    snprintf(st, sizeof(st), "bad");
                } else {
                    infs[slot] = g_api.SetupOpenInfFileW(L"C:\\no_such_dir_1440\\x.inf", NULL, 2, &errline);
                    CHECK(infs[slot] == INVALID_HANDLE_VALUE, "inst seed=%llu step=%d missing INF must fail", (unsigned long long)seed, step);
                    ret = 0;
                    snprintf(st, sizeof(st), "missing");
                }
            }
            diff_emit("inst", seed, step, "inf_open", ret, 0, st);
            break;
        }
        case 14: { /* SetupFindFirstLineW + SetupGetStringFieldW + SetupFindNextLine */
            int slot = (int)rng_u32(&rng, 2);
            if (infs[slot] != INVALID_HANDLE_VALUE && g_api.SetupFindFirstLineW) {
                INFCONTEXT_C ctx;
                memset(&ctx, 0, sizeof(ctx));
                const WCHAR *key = rng_u32(&rng, 2) ? L"KeyA" : NULL;
                BOOL ok = g_api.SetupFindFirstLineW(infs[slot], L"FuzzSec", key, &ctx);
                ret = ok ? 1u : 0u;
                if (ok && g_api.SetupGetStringFieldW) {
                    WCHAR out[64]; DWORD req = 0;
                    g_api.SetupGetStringFieldW(&ctx, 1, out, 64, &req);
                    if (key) CHECK(!wcscmp(out, L"Val1"), "inst seed=%llu step=%d INF field mismatch", (unsigned long long)seed, step);
                    if (g_api.SetupFindNextLine) {
                        INFCONTEXT_C next;
                        g_api.SetupFindNextLine(&ctx, &next);
                    }
                }
                snprintf(st, sizeof(st), ok ? "hit" : "miss");
            }
            diff_emit("inst", seed, step, "inf_find", ret, 0, st);
            break;
        }
        case 15: { /* SetupCloseInfFile */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.SetupCloseInfFile) {
                g_api.SetupCloseInfFile(infs[slot]);
                infs[slot] = INVALID_HANDLE_VALUE;
            }
            diff_emit("inst", seed, step, "inf_close", 0, 0, "ok");
            break;
        }
        case 16: { /* CM_Locate_DevNodeW */
            int slot = (int)rng_u32(&rng, 3);
            if (g_api.CM_Locate_DevNodeW) {
                int valid = (int)rng_u32(&rng, 2);
                DWORD dn = 0;
                ret = g_api.CM_Locate_DevNodeW(&dn, valid ? NULL : L"NONEXISTENT\\DEV\\1440", 0);
                if (valid) {
                    CHECK(ret == 0 /* CR_SUCCESS */, "inst seed=%llu step=%d CM_Locate_DevNodeW root ret=%u",
                          (unsigned long long)seed, step, ret);
                    devnodes[slot] = dn;
                } else {
                    CHECK(ret != 0, "inst seed=%llu step=%d CM_Locate_DevNodeW bogus must fail", (unsigned long long)seed, step);
                }
                snprintf(st, sizeof(st), "v=%d", valid);
            }
            diff_emit("inst", seed, step, "cm_locate", ret, 0, st);
            break;
        }
        case 17: { /* CM_Get_Child */
            int slot = (int)rng_u32(&rng, 3);
            int dst  = (int)rng_u32(&rng, 3);
            if (g_api.CM_Get_Child) {
                DWORD parent = (rng_u32(&rng, 4) == 0) ? 0xDEADBEEFu : devnodes[slot];
                DWORD child = 0;
                ret = g_api.CM_Get_Child(&child, parent, 0);
                if (ret == 0) devnodes[dst] = child;
                if (parent == 0xDEADBEEFu) CHECK(ret != 0, "inst seed=%llu step=%d CM_Get_Child bogus must fail", (unsigned long long)seed, step);
                snprintf(st, sizeof(st), ret == 0 ? "child" : "none");
            }
            diff_emit("inst", seed, step, "cm_child", ret ? 1u : 0u, 0, st);
            break;
        }
        default: { /* CM_Get_Sibling */
            int slot = (int)rng_u32(&rng, 3);
            int dst  = (int)rng_u32(&rng, 3);
            if (g_api.CM_Get_Sibling) {
                DWORD cur = (rng_u32(&rng, 4) == 0) ? 0xDEADBEEFu : devnodes[slot];
                DWORD sib = 0;
                ret = g_api.CM_Get_Sibling(&sib, cur, 0);
                if (ret == 0) devnodes[dst] = sib;
                if (cur == 0xDEADBEEFu) CHECK(ret != 0, "inst seed=%llu step=%d CM_Get_Sibling bogus must fail", (unsigned long long)seed, step);
                snprintf(st, sizeof(st), ret == 0 ? "sib" : "none");
            }
            diff_emit("inst", seed, step, "cm_sib", ret ? 1u : 0u, 0, st);
            break;
        }
        }
    }

    if (g_api.MsiCloseHandle) {
        for (int i = 0; i < 3; i++) { if (recs[i]) g_api.MsiCloseHandle(recs[i]); if (views[i]) g_api.MsiCloseHandle(views[i]); }
        for (int i = 0; i < 2; i++) { if (dbs[i]) g_api.MsiCloseHandle(dbs[i]); }
    }
    if (g_api.SetupDiDestroyDeviceInfoList) {
        for (int i = 0; i < 2; i++) if (devinfos[i] != INVALID_HANDLE_VALUE) g_api.SetupDiDestroyDeviceInfoList(devinfos[i]);
    }
    if (g_api.SetupCloseInfFile) {
        for (int i = 0; i < 2; i++) if (infs[i] != INVALID_HANDLE_VALUE) g_api.SetupCloseInfFile(infs[i]);
    }
    delete_tree_w(seed_dir);
}

/* ================================================================== Pool 2: Enterprise / Net / Spool / Storage / USB */

static void run_pool_ent_seed(uint64_t seed, int fixed_steps,
                              IDStorageFactoryC *ds_factory, IDStorageCompressionCodecC *ds_codec,
                              const WCHAR *ds_file_path, const uint8_t *ds_payload, DWORD ds_payload_len,
                              const WCHAR *printer_name)
{
    Rng rng;
    rng_seed(&rng, 2, seed);
    int steps = fixed_steps > 0 ? fixed_steps : (15 + (int)rng_u32(&rng, 36));

    RPC_WSTR rpc_strs[2] = { 0 };
    RPC_BINDING_HANDLE rpc_b[2] = { 0 };
    IWbemLocator *wmi_loc = NULL;
    IWbemServices *wmi_svc = NULL;
    IEnumWbemClassObject *wmi_en = NULL;
    ITaskService *ts_svc = NULL;
    ITaskFolder *ts_dir = NULL;
    ITaskDefinition *ts_def = NULL;
    void *ldaps[2] = { 0 };
    void *netbufs[3] = { 0 };
    HANDLE printers[2] = { 0 };
    int    printer_doc[2] = { 0 };
    IDStorageFileC *ds_file = NULL;
    IDStorageQueue2C *ds_q = NULL;
    IDStorageStatusArrayC *ds_st = NULL;
    HANDLE ds_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint8_t ds_out[256];
    int ds_q_is_file = 0;

    static const WCHAR *kWqlQueries[] = {
        L"SELECT Caption FROM Win32_OperatingSystem",
        L"SELECT Name FROM Win32_ComputerSystem",
        L"SELECT Name FROM Win32_Processor",
        L"SELECT * FROM NoSuchClass_1440",
        L"INVALID WQL !!!"
    };

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        uint32_t op = rng_u32(&rng, 23);
        uint32_t ret = 0, gle = 0;
        char st[48] = "ok";

        switch (op) {
        case 0: { /* RPC UuidCreate + RpcStringBindingComposeW */
            int slot = (int)rng_u32(&rng, 2);
            UUID u1, u2;
            RPC_STATUS s1 = UuidCreate(&u1);
            RPC_STATUS s2 = UuidCreate(&u2);
            CHECK((s1 == RPC_S_OK || s1 == RPC_S_UUID_LOCAL_ONLY) &&
                  (s2 == RPC_S_OK || s2 == RPC_S_UUID_LOCAL_ONLY) &&
                  memcmp(&u1, &u2, sizeof(UUID)) != 0,
                  "ent seed=%llu step=%d UuidCreate failed/dup", (unsigned long long)seed, step);
            if (rpc_strs[slot]) { RpcStringFreeW(&rpc_strs[slot]); rpc_strs[slot] = NULL; }
            static const WCHAR *kProtseqs[] = { L"ncalrpc", L"ncacn_ip_tcp", L"ncacn_np" };
            int pi = (int)rng_u32(&rng, 3);
            ret = (uint32_t)RpcStringBindingComposeW(NULL, (RPC_WSTR)kProtseqs[pi],
                    pi == 0 ? NULL : (RPC_WSTR)L"127.0.0.1",
                    pi == 0 ? (RPC_WSTR)L"ep1440" : (RPC_WSTR)L"135", NULL, &rpc_strs[slot]);
            CHECK(ret == RPC_S_OK && rpc_strs[slot] != NULL, "ent seed=%llu step=%d RpcStringBindingComposeW ret=%u",
                  (unsigned long long)seed, step, ret);
            snprintf(st, sizeof(st), "ps=%d", pi);
            diff_emit("ent", seed, step, "rpc_compose", ret, 0, st);
            break;
        }
        case 1: { /* RPC RpcBindingFromStringBindingW + ToStringBinding + Free */
            int slot = (int)rng_u32(&rng, 2);
            if (rpc_strs[slot]) {
                if (rpc_b[slot]) { RpcBindingFree(&rpc_b[slot]); rpc_b[slot] = NULL; }
                ret = (uint32_t)RpcBindingFromStringBindingW(rpc_strs[slot], &rpc_b[slot]);
                CHECK(ret == RPC_S_OK && rpc_b[slot] != NULL, "ent seed=%llu step=%d RpcBindingFromStringBindingW ret=%u",
                      (unsigned long long)seed, step, ret);
                if (rpc_b[slot]) {
                    RPC_WSTR back = NULL;
                    RPC_STATUS s2 = RpcBindingToStringBindingW(rpc_b[slot], &back);
                    CHECK(s2 == RPC_S_OK && back != NULL, "ent seed=%llu step=%d RpcBindingToStringBindingW s2=%ld",
                          (unsigned long long)seed, step, (long)s2);
                    if (back) RpcStringFreeW(&back);
                }
            }
            diff_emit("ent", seed, step, "rpc_bind", ret, 0, rpc_b[slot] ? "bound" : "none");
            break;
        }
        case 2: { /* RPC RpcBindingFree */
            int slot = (int)rng_u32(&rng, 2);
            if (rpc_b[slot]) {
                ret = (uint32_t)RpcBindingFree(&rpc_b[slot]);
                CHECK(ret == RPC_S_OK && rpc_b[slot] == NULL, "ent seed=%llu step=%d RpcBindingFree ret=%u",
                      (unsigned long long)seed, step, ret);
            }
            diff_emit("ent", seed, step, "rpc_free", ret, 0, "ok");
            break;
        }
        case 3: { /* WMI ConnectServer */
            if (wmi_en)  { IEnumWbemClassObject_Release(wmi_en); wmi_en = NULL; }
            if (wmi_svc) { IWbemServices_Release(wmi_svc); wmi_svc = NULL; }
            if (!wmi_loc) {
                HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&wmi_loc);
                CHECK(hr == S_OK && wmi_loc, "ent seed=%llu step=%d CoCreate WbemLocator hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
            }
            if (wmi_loc) {
                int good = (int)rng_u32(&rng, 4) != 0;
                BSTR ns = SysAllocString(good ? L"ROOT\\CIMV2" : L"ROOT\\NO_SUCH_NS_1440");
                HRESULT hr = IWbemLocator_ConnectServer(wmi_loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &wmi_svc);
                SysFreeString(ns);
                ret = (uint32_t)hr;
                if (good) CHECK(hr == S_OK && wmi_svc, "ent seed=%llu step=%d WMI ConnectServer hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                else CHECK(FAILED(hr) && wmi_svc == NULL, "ent seed=%llu step=%d WMI bad ns must fail", (unsigned long long)seed, step);
                snprintf(st, sizeof(st), "g=%d", good);
            }
            diff_emit("ent", seed, step, "wmi_conn", ret, 0, st);
            break;
        }
        case 4: { /* WMI ExecQuery + Next */
            if (wmi_svc) {
                if (wmi_en) { IEnumWbemClassObject_Release(wmi_en); wmi_en = NULL; }
                int qi = (int)rng_u32(&rng, 5);
                BSTR lang = SysAllocString(L"WQL");
                BSTR q = SysAllocString(kWqlQueries[qi]);
                HRESULT hr = IWbemServices_ExecQuery(wmi_svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &wmi_en);
                SysFreeString(lang); SysFreeString(q);
                ret = (uint32_t)hr;
                if (qi < 3) {
                    CHECK(hr == S_OK && wmi_en, "ent seed=%llu step=%d WMI ExecQuery[%d] hr=0x%08lx", (unsigned long long)seed, step, qi, (unsigned long)hr);
                    if (wmi_en) {
                        IWbemClassObject *obj = NULL; ULONG got = 0;
                        HRESULT nhr = IEnumWbemClassObject_Next(wmi_en, WBEM_INFINITE, 1, &obj, &got);
                        CHECK((SUCCEEDED(nhr) && got == 1 && obj != NULL) ||
                              (!g_is_wine_or_titania && nhr == (HRESULT)0x80041003 /* WBEM_E_ACCESS_DENIED */ && got == 0 && obj == NULL),
                              "ent seed=%llu step=%d WMI Next[%d] hr=0x%08lx got=%lu",
                              (unsigned long long)seed, step, qi, (unsigned long)nhr, (unsigned long)got);
                        if (obj) IWbemClassObject_Release(obj);
                    }
                }
                snprintf(st, sizeof(st), "qi=%d", qi);
            }
            diff_emit("ent", seed, step, "wmi_query", ret, 0, st);
            break;
        }
        case 5: { /* TaskSchd Connect + GetFolder + NewTask */
            if (ts_def) { ITaskDefinition_Release(ts_def); ts_def = NULL; }
            if (ts_dir) { ITaskFolder_Release(ts_dir); ts_dir = NULL; }
            if (!ts_svc) {
                HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&ts_svc);
                CHECK(hr == S_OK && ts_svc, "ent seed=%llu step=%d CoCreate TaskScheduler hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
            }
            if (ts_svc) {
                VARIANT empty; VariantInit(&empty);
                HRESULT hr = ITaskService_Connect(ts_svc, empty, empty, empty, empty);
                CHECK(hr == S_OK, "ent seed=%llu step=%d TaskService Connect hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                BSTR rootp = SysAllocString(L"\\");
                hr = ITaskService_GetFolder(ts_svc, rootp, &ts_dir);
                SysFreeString(rootp);
                CHECK(hr == S_OK && ts_dir, "ent seed=%llu step=%d TaskService GetFolder hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                hr = ITaskService_NewTask(ts_svc, 0, &ts_def);
                CHECK(hr == S_OK && ts_def, "ent seed=%llu step=%d TaskService NewTask hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                ret = (uint32_t)hr;
            }
            diff_emit("ent", seed, step, "ts_new", ret, 0, ts_def ? "live" : "none");
            break;
        }
        case 6: { /* TaskSchd Triggers + Actions + XmlText */
            if (ts_def) {
                ITriggerCollection *trigs = NULL;
                HRESULT hr = ITaskDefinition_get_Triggers(ts_def, &trigs);
                if (SUCCEEDED(hr) && trigs) {
                    ITrigger *tr = NULL;
                    TASK_TRIGGER_TYPE2 tt = (rng_u32(&rng, 2) == 0) ? TASK_TRIGGER_TIME : TASK_TRIGGER_LOGON;
                    hr = ITriggerCollection_Create(trigs, tt, &tr);
                    CHECK(hr == S_OK && tr, "ent seed=%llu step=%d Trigger Create hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    if (tr) ITrigger_Release(tr);
                    ITriggerCollection_Release(trigs);
                }
                IActionCollection *acts = NULL;
                hr = ITaskDefinition_get_Actions(ts_def, &acts);
                if (SUCCEEDED(hr) && acts) {
                    IAction *act = NULL;
                    hr = IActionCollection_Create(acts, TASK_ACTION_EXEC, &act);
                    CHECK(hr == S_OK && act, "ent seed=%llu step=%d Action Create hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    if (act) {
                        IExecAction *ea = NULL;
                        if (SUCCEEDED(IAction_QueryInterface(act, &IID_IExecAction, (void **)&ea)) && ea) {
                            BSTR p = SysAllocString(L"cmd.exe");
                            BSTR a = SysAllocString(L"/c echo hi");
                            IExecAction_put_Path(ea, p);
                            IExecAction_put_Arguments(ea, a);
                            SysFreeString(p); SysFreeString(a);
                            IExecAction_Release(ea);
                        }
                        IAction_Release(act);
                    }
                    IActionCollection_Release(acts);
                }
                BSTR xml = NULL;
                hr = ITaskDefinition_get_XmlText(ts_def, &xml);
                CHECK(hr == S_OK && xml && wcsstr(xml, L"cmd.exe") != NULL,
                      "ent seed=%llu step=%d TaskDefinition get_XmlText hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                SysFreeString(xml);
                ret = (uint32_t)hr;
            }
            diff_emit("ent", seed, step, "ts_build", ret, 0, "ok");
            break;
        }
        case 7: { /* wldap32 ldap_initW + set/get option + unbind */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.ldap_initW && g_api.ldap_unbind) {
                if (!ldaps[slot] || rng_u32(&rng, 2) == 0) {
                    if (ldaps[slot]) { g_api.ldap_unbind(ldaps[slot]); ldaps[slot] = NULL; }
                    WCHAR host[32]; wcscpy(host, L"127.0.0.1");
                    ldaps[slot] = g_api.ldap_initW(rng_u32(&rng, 2) ? host : NULL, 389);
                    CHECK(ldaps[slot] != NULL, "ent seed=%llu step=%d ldap_initW returned NULL", (unsigned long long)seed, step);
                    if (ldaps[slot] && g_api.ldap_set_optionW && g_api.ldap_get_optionW) {
                        int ver = 3, got = 0;
                        ULONG r1 = g_api.ldap_set_optionW(ldaps[slot], 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver);
                        ULONG r2 = g_api.ldap_get_optionW(ldaps[slot], 0x11, &got);
                        CHECK(r1 == 0 && r2 == 0 && got == 3, "ent seed=%llu step=%d ldap opt ver r1=%lu r2=%lu got=%d",
                              (unsigned long long)seed, step, (unsigned long)r1, (unsigned long)r2, got);
                    }
                    snprintf(st, sizeof(st), "init");
                } else {
                    ret = (uint32_t)g_api.ldap_unbind(ldaps[slot]);
                    ldaps[slot] = NULL;
                    CHECK(ret == 0, "ent seed=%llu step=%d ldap_unbind ret=%u", (unsigned long long)seed, step, ret);
                    snprintf(st, sizeof(st), "unbind");
                }
            }
            diff_emit("ent", seed, step, "ldap", ret, 0, st);
            break;
        }
        case 8: { /* iphlpapi GetAdaptersAddresses */
            ULONG fam = (rng_u32(&rng, 3) == 0) ? AF_UNSPEC : (rng_u32(&rng, 2) ? AF_INET : AF_INET6);
            ULONG sz = 0;
            ULONG r1 = GetAdaptersAddresses(fam, 0, NULL, NULL, &sz);
            if (r1 == ERROR_BUFFER_OVERFLOW && sz > 0) {
                IP_ADAPTER_ADDRESSES *buf = (IP_ADAPTER_ADDRESSES *)malloc(sz + 64);
                if (buf) {
                    ULONG sz2 = sz + 64;
                    ret = GetAdaptersAddresses(fam, 0, NULL, buf, &sz2);
                    CHECK(ret == ERROR_SUCCESS, "ent seed=%llu step=%d GetAdaptersAddresses ret=%u", (unsigned long long)seed, step, ret);
                    free(buf);
                }
            } else {
                ret = r1;
            }
            diff_emit("ent", seed, step, "ip_adapters", ret == ERROR_SUCCESS ? 0u : 1u, 0, "ok");
            break;
        }
        case 9: { /* iphlpapi GetIpForwardTable */
            ULONG sz = 0;
            DWORD r1 = GetIpForwardTable(NULL, &sz, rng_u32(&rng, 2) ? TRUE : FALSE);
            if (r1 == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                MIB_IPFORWARDTABLE *tbl = (MIB_IPFORWARDTABLE *)malloc(sz + 64);
                if (tbl) {
                    ULONG sz2 = sz + 64;
                    ret = GetIpForwardTable(tbl, &sz2, TRUE);
                    CHECK(ret == NO_ERROR, "ent seed=%llu step=%d GetIpForwardTable ret=%u", (unsigned long long)seed, step, ret);
                    free(tbl);
                }
            } else {
                ret = r1;
            }
            diff_emit("ent", seed, step, "ip_routes", ret == NO_ERROR ? 0u : 1u, 0, "ok");
            break;
        }
        case 10: { /* iphlpapi GetTcpTable2 + async NotifyAddrChange + CancelIPChangeNotify */
            ULONG sz = 0;
            DWORD r1 = GetTcpTable2(NULL, &sz, TRUE);
            if (r1 == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                int got_buf = 0;
                for (int tries = 0; tries < 8; tries++) {
                    ULONG cap = sz + (sz / 4 > 1024 ? sz / 4 : 1024);
                    MIB_TCPTABLE2 *tbl = (MIB_TCPTABLE2 *)malloc(cap);
                    if (!tbl) break;
                    got_buf = 1;
                    ULONG sz2 = cap;
                    ret = GetTcpTable2(tbl, &sz2, TRUE);
                    free(tbl);
                    if (ret != ERROR_INSUFFICIENT_BUFFER) break;
                    sz = sz2 > cap ? sz2 : cap;
                }
                if (got_buf)
                    CHECK(ret == NO_ERROR, "ent seed=%llu step=%d GetTcpTable2 ret=%u", (unsigned long long)seed, step, ret);
            }
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE nh = NULL;
            DWORD nr = NotifyAddrChange(&nh, &ov);
            CHECK(nr == ERROR_IO_PENDING, "ent seed=%llu step=%d NotifyAddrChange ret=%lu", (unsigned long long)seed, step, (unsigned long)nr);
            CancelIPChangeNotify(&ov);
            if (ov.hEvent) CloseHandle(ov.hEvent);
            diff_emit("ent", seed, step, "ip_tcp_notify", nr, 0, "ok");
            break;
        }
        case 11: { /* NetApiBufferAllocate / Free */
            int slot = (int)rng_u32(&rng, 3);
            if (g_api.NetApiBufferAllocate && g_api.NetApiBufferFree) {
                if (netbufs[slot]) {
                    ret = g_api.NetApiBufferFree(netbufs[slot]);
                    CHECK(ret == 0, "ent seed=%llu step=%d NetApiBufferFree ret=%u", (unsigned long long)seed, step, ret);
                    netbufs[slot] = NULL;
                    snprintf(st, sizeof(st), "free");
                } else {
                    static const DWORD kSizes[] = { 0, 16, 4096, 16384 };
                    DWORD sz = kSizes[rng_u32(&rng, 4)];
                    ret = g_api.NetApiBufferAllocate(sz, &netbufs[slot]);
                    CHECK(ret == 0 && (sz == 0 || netbufs[slot] != NULL), "ent seed=%llu step=%d NetApiBufferAllocate(%lu) ret=%u",
                          (unsigned long long)seed, step, (unsigned long)sz, ret);
                    if (netbufs[slot] && sz > 0) memset(netbufs[slot], 0xA5, sz);
                    snprintf(st, sizeof(st), "alloc=%lu", (unsigned long)sz);
                }
            }
            diff_emit("ent", seed, step, "net_buf", ret, 0, st);
            break;
        }
        case 12: { /* NetUserEnum + NetShareEnum */
            if (g_api.NetUserEnum && g_api.NetShareEnum && g_api.NetApiBufferFree) {
                LPBYTE buf = NULL; DWORD read = 0, total = 0;
                uint32_t pick = rng_u32(&rng, 4);
                if (pick == 0) {
                    ret = g_api.NetUserEnum(NULL, 0, 0, &buf, (DWORD)-1, &read, &total, NULL);
                    CHECK(ret == 0, "ent seed=%llu step=%d NetUserEnum(0) ret=%u", (unsigned long long)seed, step, ret);
                } else if (pick == 1) {
                    ret = g_api.NetShareEnum(NULL, 1, &buf, (DWORD)-1, &read, &total, NULL);
                    CHECK(ret == 0, "ent seed=%llu step=%d NetShareEnum(1) ret=%u", (unsigned long long)seed, step, ret);
                } else if (pick == 2) {
                    ret = g_api.NetUserEnum(NULL, 99, 0, &buf, (DWORD)-1, &read, &total, NULL);
                    CHECK(ret == ERROR_INVALID_LEVEL, "ent seed=%llu step=%d NetUserEnum(99) ret=%u", (unsigned long long)seed, step, ret);
                } else {
                    ret = g_api.NetShareEnum(NULL, 99, &buf, (DWORD)-1, &read, &total, NULL);
                    CHECK(ret == ERROR_INVALID_LEVEL, "ent seed=%llu step=%d NetShareEnum(99) ret=%u", (unsigned long long)seed, step, ret);
                }
                if (buf) g_api.NetApiBufferFree(buf);
                snprintf(st, sizeof(st), "p=%u", pick);
            }
            diff_emit("ent", seed, step, "net_enum", ret, 0, st);
            break;
        }
        case 13: { /* WinSpool EnumPrintersW */
            if (g_api.EnumPrintersW) {
                DWORD needed = 0, cnt = 0;
                DWORD lvl = (rng_u32(&rng, 2) == 0) ? 1 : 2;
                g_api.EnumPrintersW(2 /* PRINTER_ENUM_LOCAL */, NULL, lvl, NULL, 0, &needed, &cnt);
                if (needed > 0) {
                    BYTE *pb = (BYTE *)malloc(needed + 64);
                    if (pb) {
                        BOOL ok = g_api.EnumPrintersW(2, NULL, lvl, pb, needed + 64, &needed, &cnt);
                        CHECK(ok, "ent seed=%llu step=%d EnumPrintersW(%lu) failed gle=%lu",
                              (unsigned long long)seed, step, (unsigned long)lvl, GetLastError());
                        ret = ok ? 1u : 0u;
                        free(pb);
                    }
                }
                snprintf(st, sizeof(st), "lvl=%lu", (unsigned long)lvl);
            }
            diff_emit("ent", seed, step, "spool_enum", ret, 0, st);
            break;
        }
        case 14: { /* WinSpool OpenPrinterW / StartDocPrinterW / WritePrinter / EndDocPrinter / ClosePrinter */
            int slot = (int)rng_u32(&rng, 2);
            if (g_api.OpenPrinterW && g_api.ClosePrinter) {
                if (!printers[slot]) {
                    if (printer_name && printer_name[0] && rng_u32(&rng, 3) != 0) {
                        WCHAR nm[256]; wcsncpy(nm, printer_name, 255); nm[255] = 0;
                        BOOL ok = g_api.OpenPrinterW(nm, &printers[slot], NULL);
                        ret = ok ? 1u : 0u;
                        printer_doc[slot] = 0;
                        snprintf(st, sizeof(st), ok ? "opened" : "open_fail");
                    } else {
                        HANDLE bad = NULL;
                        WCHAR bogus[64]; wcscpy(bogus, L"NoSuchPrinter_P7F3_1440");
                        BOOL ok = g_api.OpenPrinterW(bogus, &bad, NULL);
                        CHECK(!ok && bad == NULL, "ent seed=%llu step=%d bogus OpenPrinterW must fail", (unsigned long long)seed, step);
                        ret = 0;
                        snprintf(st, sizeof(st), "bogus");
                    }
                } else {
                    uint32_t sub = rng_u32(&rng, 4);
                    if (sub == 0 && !printer_doc[slot] && g_api.StartDocPrinterW) {
                        WCHAR outf[MAX_PATH];
                        swprintf(outf, MAX_PATH, L"%ls\\spool_%llu_%d.prn", g_tmp_root, (unsigned long long)seed, slot);
                        DOC_INFO_1W_C di = { (LPWSTR)L"FuzzDoc", outf, (LPWSTR)L"RAW" };
                        DWORD jid = g_api.StartDocPrinterW(printers[slot], 1, (LPBYTE)&di);
                        if (jid != 0) printer_doc[slot] = 1;
                        ret = jid ? 1u : 0u;
                        snprintf(st, sizeof(st), "startdoc");
                    } else if (sub == 1 && g_api.WritePrinter) {
                        char raw[] = "RAW_PRINT_PAYLOAD";
                        DWORD wr = 0;
                        BOOL ok = g_api.WritePrinter(printers[slot], raw, (DWORD)sizeof(raw) - 1, &wr);
                        ret = ok ? 1u : 0u;
                        snprintf(st, sizeof(st), printer_doc[slot] ? "wr_in_doc" : "wr_nodoc");
                    } else if (sub == 2 && printer_doc[slot] && g_api.EndDocPrinter) {
                        BOOL ok = g_api.EndDocPrinter(printers[slot]);
                        printer_doc[slot] = 0;
                        ret = ok ? 1u : 0u;
                        snprintf(st, sizeof(st), "enddoc");
                    } else {
                        if (printer_doc[slot] && g_api.EndDocPrinter) g_api.EndDocPrinter(printers[slot]);
                        BOOL ok = g_api.ClosePrinter(printers[slot]);
                        CHECK(ok, "ent seed=%llu step=%d ClosePrinter failed", (unsigned long long)seed, step);
                        printers[slot] = NULL;
                        printer_doc[slot] = 0;
                        ret = ok ? 1u : 0u;
                        snprintf(st, sizeof(st), "closed");
                    }
                }
            }
            diff_emit("ent", seed, step, "spool_op", ret, 0, st);
            break;
        }
        case 15: { /* DirectStorage OpenFile + CreateQueue + CreateStatusArray */
            if (ds_factory) {
                if (ds_q)    { ds_q->v->Close(ds_q); ds_q->v->Release(ds_q); ds_q = NULL; }
                if (ds_file) { ds_file->v->Close(ds_file); ds_file->v->Release(ds_file); ds_file = NULL; }
                if (ds_st)   { ds_st->v->Release(ds_st); ds_st = NULL; }
                HRESULT hr = ds_factory->v->OpenFile(ds_factory, ds_file_path, &kIID_IDStorageFile, (void **)&ds_file);
                CHECK(hr == S_OK && ds_file, "ent seed=%llu step=%d DS OpenFile hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                ds_q_is_file = (int)rng_u32(&rng, 2);
                DS_QUEUE_DESC qd;
                memset(&qd, 0, sizeof(qd));
                qd.SourceType = ds_q_is_file ? DS_SOURCE_FILE : DS_SOURCE_MEMORY;
                qd.Capacity = 0x80;
                qd.Priority = DS_PRIO_NORMAL;
                qd.Name = "fuzz_q";
                hr = ds_factory->v->CreateQueue(ds_factory, &qd, &kIID_IDStorageQueue2, (void **)&ds_q);
                CHECK(hr == S_OK && ds_q, "ent seed=%llu step=%d DS CreateQueue hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                hr = ds_factory->v->CreateStatusArray(ds_factory, 4, "fuzz_st", &kIID_IDStorageStatus, (void **)&ds_st);
                CHECK(hr == S_OK && ds_st, "ent seed=%llu step=%d DS CreateStatusArray hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                ret = (uint32_t)hr;
                snprintf(st, sizeof(st), ds_q_is_file ? "file_q" : "mem_q");
            }
            diff_emit("ent", seed, step, "ds_setup", ret, 0, st);
            break;
        }
        case 16: { /* DirectStorage EnqueueRequest + EnqueueStatus + Submit + Wait */
            if (ds_q && ds_st && ds_file && ds_ev) {
                ResetEvent(ds_ev);
                memset(ds_out, 0, sizeof(ds_out));
                DWORD off = rng_u32(&rng, 64);
                DWORD sz  = 32 + rng_u32(&rng, 128);
                if (off + sz > ds_payload_len) sz = ds_payload_len - off;
                DS_REQUEST req;
                memset(&req, 0, sizeof(req));
                req.Options.CompressionFormat = DS_COMP_NONE;
                req.Options.Types = DS_TYPES(ds_q_is_file ? DS_SOURCE_FILE : DS_SOURCE_MEMORY, DS_DST_MEMORY);
                if (ds_q_is_file) {
                    req.Source.File.Source = ds_file;
                    req.Source.File.Offset = off;
                    req.Source.File.Size = sz;
                } else {
                    req.Source.Memory.Source = ds_payload + off;
                    req.Source.Memory.Size = sz;
                }
                req.Destination.Memory.Buffer = ds_out;
                req.Destination.Memory.Size = sz;
                req.UncompressedSize = sz;
                req.CancellationTag = 0x100ULL + (uint64_t)(step & 3);
                ds_q->v->EnqueueRequest(ds_q, &req);
                ds_q->v->EnqueueStatus(ds_q, ds_st, 0);
                ds_q->v->EnqueueSetEvent(ds_q, ds_ev);
                ds_q->v->Submit(ds_q);
                DWORD w = WaitForSingleObject(ds_ev, 5000);
                CHECK(w == WAIT_OBJECT_0, "ent seed=%llu step=%d DS Submit timed out w=%lu", (unsigned long long)seed, step, (unsigned long)w);
                HRESULT shr = ds_st->v->GetHResult(ds_st, 0);
                CHECK(shr == S_OK && memcmp(ds_out, ds_payload + off, sz) == 0,
                      "ent seed=%llu step=%d DS data mismatch shr=0x%08lx", (unsigned long long)seed, step, (unsigned long)shr);
                ret = (uint32_t)shr;
                snprintf(st, sizeof(st), "sz=%lu", (unsigned long)sz);
            }
            diff_emit("ent", seed, step, "ds_submit", ret, 0, st);
            break;
        }
        case 17: { /* DirectStorage CancelRequestsWithTag + EnqueueStatus + Query + RetrieveErrorRecord */
            if (ds_q && ds_file && ds_st && ds_ev) {
                ResetEvent(ds_ev);
                DS_REQUEST req;
                memset(&req, 0, sizeof(req));
                req.Options.Types = DS_TYPES(ds_q_is_file ? DS_SOURCE_FILE : DS_SOURCE_MEMORY, DS_DST_MEMORY);
                if (ds_q_is_file) { req.Source.File.Source = ds_file; req.Source.File.Offset = 0; req.Source.File.Size = 32; }
                else { req.Source.Memory.Source = ds_payload; req.Source.Memory.Size = 32; }
                req.Destination.Memory.Buffer = ds_out;
                req.Destination.Memory.Size = 32;
                req.UncompressedSize = 32;
                req.CancellationTag = 0xCAFE0001ULL;
                ds_q->v->EnqueueRequest(ds_q, &req);
                ds_q->v->EnqueueStatus(ds_q, ds_st, 1);
                ds_q->v->CancelRequestsWithTag(ds_q, 0xFFFFFFFFFFFFFFFFULL, 0xCAFE0001ULL);
                ds_q->v->EnqueueSetEvent(ds_q, ds_ev);
                ds_q->v->Submit(ds_q);
                DWORD w = WaitForSingleObject(ds_ev, 5000);
                CHECK(w == WAIT_OBJECT_0, "ent seed=%llu step=%d DS cancel wait w=%lu", (unsigned long long)seed, step, (unsigned long)w);
                HRESULT chr = ds_st->v->GetHResult(ds_st, 1);
                CHECK(chr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED),
                      "ent seed=%llu step=%d DS cancel status hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)chr);
                DS_QUEUE_INFO qi; memset(&qi, 0, sizeof(qi));
                ds_q->v->Query(ds_q, &qi);
                DS_ERROR_RECORD er; memset(&er, 0, sizeof(er));
                ds_q->v->RetrieveErrorRecord(ds_q, &er);
                CHECK(er.FailureCount == 0, "ent seed=%llu step=%d DS cancel FailureCount=%u", (unsigned long long)seed, step, er.FailureCount);
                snprintf(st, sizeof(st), "empty=%u", (unsigned)qi.EmptySlotCount);
            }
            diff_emit("ent", seed, step, "ds_cancel", 0, 0, st);
            break;
        }
        case 18: { /* DirectStorage GDeflate CompressBuffer / DecompressBuffer + corrupt input */
            if (ds_codec) {
                size_t raw_sz = 32 + (size_t)rng_u32(&rng, 224);
                uint8_t raw[256], comp[1024], dec[256];
                for (size_t i = 0; i < raw_sz; i++) raw[i] = (uint8_t)((i * 3 + seed + step) & 0xFF);
                size_t bound = ds_codec->v->CompressBufferBound(ds_codec, raw_sz);
                size_t comp_sz = 0, dec_sz = 0;
                if (bound <= sizeof(comp)) {
                    HRESULT hr = ds_codec->v->CompressBuffer(ds_codec, raw, raw_sz, 2, comp, sizeof(comp), &comp_sz);
                    CHECK(hr == S_OK && comp_sz > 0, "ent seed=%llu step=%d GDeflate Compress hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                    if (hr == S_OK) {
                        hr = ds_codec->v->DecompressBuffer(ds_codec, comp, comp_sz, dec, raw_sz, &dec_sz);
                        CHECK(hr == S_OK && dec_sz == raw_sz && memcmp(raw, dec, raw_sz) == 0,
                              "ent seed=%llu step=%d GDeflate roundtrip fail hr=0x%08lx", (unsigned long long)seed, step, (unsigned long)hr);
                        if (rng_u32(&rng, 2) == 0) {
                            uint8_t junk[16] = { 0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
                            size_t d2 = 0;
                            HRESULT bhr = ds_codec->v->DecompressBuffer(ds_codec, junk, sizeof(junk), dec, raw_sz, &d2);
                            CHECK(FAILED(bhr), "ent seed=%llu step=%d GDeflate junk must fail", (unsigned long long)seed, step);
                        }
                    }
                    ret = (uint32_t)hr;
                }
                snprintf(st, sizeof(st), "n=%u", (unsigned)raw_sz);
            }
            diff_emit("ent", seed, step, "ds_gdeflate", ret, 0, st);
            break;
        }
        case 19: { /* DirectStorage Close */
            if (ds_q)    { ds_q->v->Close(ds_q); ds_q->v->Release(ds_q); ds_q = NULL; }
            if (ds_file) { ds_file->v->Close(ds_file); ds_file->v->Release(ds_file); ds_file = NULL; }
            diff_emit("ent", seed, step, "ds_close", 0, 0, "ok");
            break;
        }
        case 20: { /* WinUSB invalid-handle & NULL-buffer transitions */
            if (g_api.WinUsb_Initialize && g_api.WinUsb_Free) {
                void *wh = (void *)(ULONG_PTR)0x1234;
                uint32_t mode = rng_u32(&rng, 5);
                BOOL ok = TRUE;
                SetLastError(0);
                if (mode == 0) {
                    ok = g_api.WinUsb_Initialize(INVALID_HANDLE_VALUE, &wh);
                    CHECK(!ok && wh == NULL, "ent seed=%llu step=%d WinUsb_Initialize(INVALID) ok=%d", (unsigned long long)seed, step, ok);
                } else if (mode == 1) {
                    ok = g_api.WinUsb_Initialize(NULL, &wh);
                    CHECK(!ok && wh == NULL, "ent seed=%llu step=%d WinUsb_Initialize(NULL) ok=%d", (unsigned long long)seed, step, ok);
                } else if (mode == 2) {
                    /* Regular file handle (not WinUSB) -> FALSE, ERROR_INVALID_FUNCTION */
                    HANDLE fh = CreateFileW(ds_file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    if (fh != INVALID_HANDLE_VALUE) {
                        ok = g_api.WinUsb_Initialize(fh, &wh);
                        gle = GetLastError();
                        CHECK(!ok && wh == NULL, "ent seed=%llu step=%d WinUsb_Initialize(file) ok=%d", (unsigned long long)seed, step, ok);
                        CloseHandle(fh);
                    } else ok = FALSE;
                } else if (mode == 3) {
                    HANDLE r = NULL, w = NULL;
                    if (CreatePipe(&r, &w, NULL, 0)) {
                        ok = g_api.WinUsb_Initialize(r, &wh);
                        CHECK(!ok && wh == NULL, "ent seed=%llu step=%d WinUsb_Initialize(pipe) ok=%d", (unsigned long long)seed, step, ok);
                        CloseHandle(r); CloseHandle(w);
                    } else ok = FALSE;
                } else {
                    /* Win11 26100: WinUsb_Free(NULL) is a no-op returning TRUE */
                    ok = g_api.WinUsb_Free(NULL);
                    CHECK(ok == TRUE, "ent seed=%llu step=%d WinUsb_Free(NULL) must return TRUE", (unsigned long long)seed, step);
                    ok = FALSE; /* normalize diff ret */
                }
                gle = GetLastError();
                ret = ok ? 1u : 0u;
                snprintf(st, sizeof(st), "m=%u", mode);
            }
            diff_emit("ent", seed, step, "winusb_err", ret, 0, st);
            break;
        }
        case 21: { /* WinUSB ParseDescriptors / ParseConfigurationDescriptor on valid & fuzzed buffers */
            if (g_api.WinUsb_ParseDescriptors && g_api.WinUsb_ParseConfigurationDescriptor) {
                uint8_t buf[32];
                memset(buf, 0, sizeof(buf));
                if (rng_u32(&rng, 2) == 0) {
                    /* Valid minimal config (9B) + interface (9B) */
                    USB_CFG_DESC_C *cfg = (USB_CFG_DESC_C *)buf;
                    cfg->bLength = 9; cfg->bDescriptorType = 2; cfg->wTotalLength = 18; cfg->bNumInterfaces = 1;
                    USB_IFACE_DESC_C *ifc = (USB_IFACE_DESC_C *)(buf + 9);
                    ifc->bLength = 9; ifc->bDescriptorType = 4; ifc->bInterfaceNumber = 0; ifc->bInterfaceClass = 0xFF;
                    USB_COMMON_DESC_C *cd = g_api.WinUsb_ParseDescriptors(buf, 18, buf, 4);
                    USB_IFACE_DESC_C *id = g_api.WinUsb_ParseConfigurationDescriptor(cfg, cfg, -1, -1, -1, -1, -1);
                    CHECK(cd != NULL && id != NULL, "ent seed=%llu step=%d WinUsb_Parse valid failed", (unsigned long long)seed, step);
                    ret = (cd && id) ? 1u : 0u;
                    snprintf(st, sizeof(st), "valid");
                } else {
                    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)rng_u32(&rng, 256);
                    g_api.WinUsb_ParseDescriptors(buf, (ULONG)rng_u32(&rng, 33), buf, (LONG)rng_u32(&rng, 8));
                    ret = 0;
                    snprintf(st, sizeof(st), "fuzz");
                }
            }
            diff_emit("ent", seed, step, "winusb_parse", ret, 0, st);
            break;
        }
        default: { /* Teardown subset of COM/enterprise objects */
            if (wmi_en)  { IEnumWbemClassObject_Release(wmi_en); wmi_en = NULL; }
            if (ts_def)  { ITaskDefinition_Release(ts_def); ts_def = NULL; }
            diff_emit("ent", seed, step, "ent_trim", 0, 0, "ok");
            break;
        }
        }
    }

    for (int i = 0; i < 2; i++) {
        if (rpc_b[i]) RpcBindingFree(&rpc_b[i]);
        if (rpc_strs[i]) RpcStringFreeW(&rpc_strs[i]);
        if (ldaps[i] && g_api.ldap_unbind) g_api.ldap_unbind(ldaps[i]);
        if (printers[i] && g_api.ClosePrinter) {
            if (printer_doc[i] && g_api.EndDocPrinter) g_api.EndDocPrinter(printers[i]);
            g_api.ClosePrinter(printers[i]);
        }
    }
    for (int i = 0; i < 3; i++) if (netbufs[i] && g_api.NetApiBufferFree) g_api.NetApiBufferFree(netbufs[i]);
    if (wmi_en)  IEnumWbemClassObject_Release(wmi_en);
    if (wmi_svc) IWbemServices_Release(wmi_svc);
    if (wmi_loc) IWbemLocator_Release(wmi_loc);
    if (ts_def)  ITaskDefinition_Release(ts_def);
    if (ts_dir)  ITaskFolder_Release(ts_dir);
    if (ts_svc)  ITaskService_Release(ts_svc);
    if (ds_q)    { ds_q->v->Close(ds_q); ds_q->v->Release(ds_q); }
    if (ds_file) { ds_file->v->Close(ds_file); ds_file->v->Release(ds_file); }
    if (ds_st)   ds_st->v->Release(ds_st);
    if (ds_ev)   CloseHandle(ds_ev);
}

/* ================================================================== Pool 3: CLI Tools Stateful Pool */

static DWORD run_cli_cmd(const char *cmdline, const char *stdin_data,
                         char *out_buf, size_t out_cap, DWORD timeout_ms)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, 0)) return 0xDEAD0001u;
    if (!CreatePipe(&out_r, &out_w, &sa, 0)) { CloseHandle(in_r); CloseHandle(in_w); return 0xDEAD0001u; }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = out_w;

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "%s", cmdline);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (!ok) {
        CloseHandle(in_w); CloseHandle(out_r);
        if (out_buf && out_cap) out_buf[0] = '\0';
        return 0xDEAD0002u;
    }
    if (stdin_data && stdin_data[0]) {
        DWORD nw = 0;
        WriteFile(in_w, stdin_data, (DWORD)strlen(stdin_data), &nw, NULL);
    }
    CloseHandle(in_w);

    size_t pos = 0;
    if (out_buf && out_cap) {
        char tmp[512]; DWORD nr = 0;
        while (ReadFile(out_r, tmp, sizeof(tmp), &nr, NULL) && nr > 0) {
            size_t take = (pos + nr < out_cap) ? nr : (out_cap - 1 - pos);
            if (take) { memcpy(out_buf + pos, tmp, take); pos += take; }
        }
        out_buf[pos] = '\0';
    }
    CloseHandle(out_r);

    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD rc = 0xDEAD0003u;
    if (w == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 0xDEAD0004u);
        WaitForSingleObject(pi.hProcess, 1000);
        rc = 0xDEAD0004u;
    } else {
        GetExitCodeProcess(pi.hProcess, &rc);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return rc;
}

static void run_pool_cli_seed(uint64_t seed, int fixed_steps)
{
    Rng rng;
    rng_seed(&rng, 3, seed);
    /* Bounded fast subset in CI mode (<= 10s total), deeper in --heavy */
    int steps = fixed_steps > 0 ? fixed_steps : (g_heavy ? 5 : 2);

    WCHAR sdir_w[MAX_PATH];
    char  sdir_a[MAX_PATH];
    swprintf(sdir_w, MAX_PATH, L"%ls\\cli_%llu", g_tmp_root, (unsigned long long)seed);
    snprintf(sdir_a, sizeof(sdir_a), "%s\\cli_%llu", g_tmp_root_a, (unsigned long long)seed);
    CreateDirectoryW(sdir_w, NULL);

    WCHAR fa_w[MAX_PATH], fb_w[MAX_PATH];
    swprintf(fa_w, MAX_PATH, L"%ls\\a.txt", sdir_w);
    swprintf(fb_w, MAX_PATH, L"%ls\\b.txt", sdir_w);
    const char *txt_a = "alpha needle line1\r\nbeta line2\r\ngamma needle\r\n";
    const char *txt_b = "alpha needle line1\r\ndiff line2\r\ngamma needle\r\n";
    write_bytes_w(fa_w, txt_a, (DWORD)strlen(txt_a));
    write_bytes_w(fb_w, txt_b, (DWORD)strlen(txt_b));

    int reg_exists = 0;

    for (int step = 0; step < steps; step++) {
        g_total_steps++;
        /* Ensure every single one of the 10 CLIs is covered deterministically across seeds */
        uint32_t op = (step == 0) ? (uint32_t)(seed % 10ULL) : rng_u32(&rng, 10);
        char cmd[768], out[2048];
        DWORD rc = 0;
        const char *op_name = "cli";
        char st[48] = "ok";

        switch (op) {
        case 0: { /* cmd /c echo + pipe + exit code */
            op_name = "cli_cmd";
            uint32_t code = rng_u32(&rng, 5);
            if (rng_u32(&rng, 2) == 0) {
                snprintf(cmd, sizeof(cmd), "cmd.exe /c \"set TV=ok1440 && exit /b %u\"", code);
                rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
                CHECK(rc == code, "cli seed=%llu step=%d cmd exit=%lu want=%u", (unsigned long long)seed, step, (unsigned long)rc, code);
            } else {
                snprintf(cmd, sizeof(cmd), "cmd.exe /c \"echo hello_pipe | find \"hello_pipe\"\"");
                rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
                CHECK(rc == 0 && strstr(out, "hello_pipe") != NULL,
                      "cli seed=%llu step=%d cmd pipe rc=%lu out=[%s]", (unsigned long long)seed, step, (unsigned long)rc, out);
            }
            break;
        }
        case 1: { /* reg add / query / delete */
            op_name = "cli_reg";
            char key[128];
            snprintf(key, sizeof(key), "HKCU\\Software\\TitaniaFuzzTail\\s%llu", (unsigned long long)seed);
            if (!reg_exists) {
                snprintf(cmd, sizeof(cmd), "reg.exe add %s /v V1 /t REG_SZ /d Val1440 /f", key);
                rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
                CHECK(rc == 0, "cli seed=%llu step=%d reg add rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
                if (rc == 0) reg_exists = 1;
                snprintf(st, sizeof(st), "add");
            } else if (rng_u32(&rng, 2) == 0) {
                snprintf(cmd, sizeof(cmd), "reg.exe query %s /v V1", key);
                rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
                CHECK(rc == 0 && strstr(out, "Val1440") != NULL, "cli seed=%llu step=%d reg query rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
                snprintf(st, sizeof(st), "query");
            } else {
                snprintf(cmd, sizeof(cmd), "reg.exe delete %s /f", key);
                rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
                CHECK(rc == 0, "cli seed=%llu step=%d reg delete rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
                reg_exists = 0;
                snprintf(st, sizeof(st), "del");
            }
            break;
        }
        case 2: { /* find */
            op_name = "cli_find";
            int hit = (int)rng_u32(&rng, 2);
            snprintf(cmd, sizeof(cmd), "find.exe %s \"%s\" \"%s\\a.txt\"",
                     rng_u32(&rng, 2) ? "/c /i" : "", hit ? "needle" : "no_such_tok_1440", sdir_a);
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == (DWORD)(hit ? 0 : 1), "cli seed=%llu step=%d find hit=%d rc=%lu", (unsigned long long)seed, step, hit, (unsigned long)rc);
            snprintf(st, sizeof(st), "h=%d", hit);
            break;
        }
        case 3: { /* findstr */
            op_name = "cli_findstr";
            int hit = (int)rng_u32(&rng, 2);
            snprintf(cmd, sizeof(cmd), "findstr.exe /n /i \"%s\" \"%s\\a.txt\"",
                     hit ? "beta" : "zzz_miss_1440", sdir_a);
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == (DWORD)(hit ? 0 : 1), "cli seed=%llu step=%d findstr hit=%d rc=%lu", (unsigned long long)seed, step, hit, (unsigned long)rc);
            snprintf(st, sizeof(st), "h=%d", hit);
            break;
        }
        case 4: { /* fc */
            op_name = "cli_fc";
            int same = (int)rng_u32(&rng, 2);
            snprintf(cmd, sizeof(cmd), "fc.exe %s \"%s\\a.txt\" \"%s\\%s\"",
                     rng_u32(&rng, 2) ? "/b" : "", sdir_a, sdir_a, same ? "a.txt" : "b.txt");
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == (DWORD)(same ? 0 : 1), "cli seed=%llu step=%d fc same=%d rc=%lu", (unsigned long long)seed, step, same, (unsigned long)rc);
            snprintf(st, sizeof(st), "same=%d", same);
            break;
        }
        case 5: { /* xcopy */
            op_name = "cli_xcopy";
            snprintf(cmd, sizeof(cmd), "xcopy.exe \"%s\\a.txt\" \"%s\\sub\\\" /Y /Q", sdir_a, sdir_a);
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == 0, "cli seed=%llu step=%d xcopy rc=%lu out=[%s]", (unsigned long long)seed, step, (unsigned long)rc, out);
            break;
        }
        case 6: { /* tasklist */
            op_name = "cli_tasklist";
            snprintf(cmd, sizeof(cmd), "tasklist.exe /FO CSV /NH");
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == 0 && out[0] != '\0', "cli seed=%llu step=%d tasklist rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
            break;
        }
        case 7: { /* sc query */
            op_name = "cli_sc";
            int miss = (int)rng_u32(&rng, 2);
            snprintf(cmd, sizeof(cmd), miss ? "sc.exe query NoSuchSvc_P7F3_1440" : "sc.exe query");
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            if (miss) CHECK(rc == 1060, "cli seed=%llu step=%d sc miss rc=%lu want=1060", (unsigned long long)seed, step, (unsigned long)rc);
            else CHECK(rc == 0, "cli seed=%llu step=%d sc query rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
            snprintf(st, sizeof(st), "m=%d", miss);
            break;
        }
        case 8: { /* net */
            op_name = "cli_net";
            snprintf(cmd, sizeof(cmd), rng_u32(&rng, 2) ? "net.exe user" : "net.exe share");
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == 0, "cli seed=%llu step=%d net rc=%lu", (unsigned long long)seed, step, (unsigned long)rc);
            break;
        }
        default: { /* timeout (Win11: piped stdin rejects /t with rc=1, /? returns 0) */
            op_name = "cli_timeout";
            int help = (int)rng_u32(&rng, 2);
            snprintf(cmd, sizeof(cmd), help ? "timeout.exe /?" : "timeout.exe /t 0 /nobreak");
            rc = run_cli_cmd(cmd, NULL, out, sizeof(out), 8000);
            CHECK(rc == (DWORD)(help ? 0 : 1), "cli seed=%llu step=%d timeout help=%d rc=%lu",
                  (unsigned long long)seed, step, help, (unsigned long)rc);
            snprintf(st, sizeof(st), "h=%d", help);
            break;
        }
        }
        CHECK(rc < 0xC0000000u && rc != 0xDEAD0004u, "cli seed=%llu step=%d %s crashed/hung rc=0x%08lx",
              (unsigned long long)seed, step, op_name, (unsigned long)rc);
        diff_emit("cli", seed, step, op_name, rc, 0, st);
    }

    if (reg_exists) {
        char cmd[256], out[256];
        snprintf(cmd, sizeof(cmd), "reg.exe delete HKCU\\Software\\TitaniaFuzzTail\\s%llu /f", (unsigned long long)seed);
        run_cli_cmd(cmd, NULL, out, sizeof(out), 5000);
    }
    delete_tree_w(sdir_w);
}

/* ================================================================== Deterministic Regressions */

/* Poll IAsyncInfo::get_Status until completion (status != 0 / Started) on real Win11 async ops. */
static int32_t wait_async_op(IAsyncOpPtrC *op, DWORD max_ms)
{
    int32_t status = 1;
    IAsyncInfoC *ai = NULL;
    if (op && SUCCEEDED(op->v->base.QueryInterface(op, &kIID_IAsyncInfo, (void **)&ai)) && ai) {
        status = 0;
        for (DWORD w = 0; w < max_ms; w++) {
            if (FAILED(ai->v->get_Status(ai, &status)) || status != 0) break;
            Sleep(1);
        }
        ai->v->base.Release(ai);
    }
    return status;
}

static void run_regressions(void)
{
    /* Regression 1: WinRT Windows.Storage.StorageFolder activation via RoGetActivationFactory
     * (IStorageFolderStatics::GetFolderFromPathAsync on existing directory & missing path). */
    if (g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
        HSTRING_C cls = NULL;
        CHECK(g_api.WindowsCreateString(L"Windows.Storage.StorageFolder", 29, &cls) == S_OK, "reg1 hstr cls");
        IStorageFolderStaticsC *sfs = NULL;
        HRESULT hr = g_api.RoGetActivationFactory(cls, &kIID_IStorageFolderStatics, (void **)&sfs);
        g_api.WindowsDeleteString(cls);
        CHECK(hr == S_OK && sfs != NULL, "reg1 StorageFolder RoGetActivationFactory hr=0x%08lx", (unsigned long)hr);
        if (sfs) {
            HSTRING_C hp = NULL;
            g_api.WindowsCreateString(g_tmp_root, (uint32_t)wcslen(g_tmp_root), &hp);
            void *op_raw = NULL;
            hr = sfs->v->GetFolderFromPathAsync(sfs, hp, &op_raw);
            g_api.WindowsDeleteString(hp);
            CHECK(hr == S_OK && op_raw != NULL, "reg1 GetFolderFromPathAsync valid hr=0x%08lx", (unsigned long)hr);
            if (op_raw) {
                IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_raw;
                wait_async_op(op, 2000);
                void *res = NULL;
                hr = op->v->GetResults(op, &res);
                CHECK(hr == S_OK && res != NULL, "reg1 GetFolderFromPathAsync GetResults hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && res) {
                    IStorageItemC *si = NULL;
                    IInspC *ri = (IInspC *)res;
                    CHECK(ri->v->QueryInterface(ri, &kIID_IStorageItem, (void **)&si) == S_OK && si != NULL, "reg1 QI IStorageItem");
                    if (si) {
                        HSTRING_C p = NULL;
                        CHECK(si->v->get_Path(si, &p) == S_OK && p != NULL, "reg1 get_Path");
                        if (p) g_api.WindowsDeleteString(p);
                        si->v->base.Release(si);
                    }
                    ri->v->Release(ri);
                }
                op->v->base.Release(op);
            }
            /* Missing path must fail (either async error status or failed HR; never S_OK + NULL op) */
            HSTRING_C badp = NULL;
            g_api.WindowsCreateString(L"C:\\definitely_missing_dir_1440", 29, &badp);
            void *op_bad = NULL;
            hr = sfs->v->GetFolderFromPathAsync(sfs, badp, &op_bad);
            g_api.WindowsDeleteString(badp);
            CHECK(FAILED(hr) || op_bad != NULL, "reg1 missing path returned S_OK with NULL op");
            if (SUCCEEDED(hr) && op_bad) {
                IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_bad;
                wait_async_op(op, 2000);
                void *res = (void *)(ULONG_PTR)0x1;
                HRESULT gr = op->v->GetResults(op, &res);
                CHECK(FAILED(gr), "reg1 missing path GetResults must fail (got 0x%08lx)", (unsigned long)gr);
                op->v->base.Release(op);
            }
            /* Passing a file path to GetFolderFromPathAsync must fail */
            WCHAR rfpath[MAX_PATH];
            swprintf(rfpath, MAX_PATH, L"%ls\\reg1_file.txt", g_tmp_root);
            write_bytes_w(rfpath, "abc", 3);
            HSTRING_C fp = NULL;
            g_api.WindowsCreateString(rfpath, (uint32_t)wcslen(rfpath), &fp);
            void *op_wrong = NULL;
            hr = sfs->v->GetFolderFromPathAsync(sfs, fp, &op_wrong);
            CHECK(FAILED(hr) || op_wrong != NULL, "reg1 file-to-folder returned S_OK with NULL op");
            if (SUCCEEDED(hr) && op_wrong) {
                IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_wrong;
                wait_async_op(op, 2000);
                void *res = NULL;
                CHECK(FAILED(op->v->GetResults(op, &res)), "reg1 file path to GetFolderFromPathAsync must fail");
                op->v->base.Release(op);
            }
            /* Review follow-ups: ActivateInstance(NULL)->E_POINTER, ActivateInstance(&inst)->E_NOTIMPL,
             * GetFolderFromPathAsync NULL op->E_POINTER, and NULL/empty/relative/slash/embedded-NUL->E_INVALIDARG */
            IActFactC *sf_af = NULL;
            CHECK(sfs->v->base.QueryInterface(sfs, &kIID_IActivationFactory, (void **)&sf_af) == S_OK && sf_af,
                  "reg1 StorageFolder QI IActivationFactory");
            if (sf_af) {
                CHECK(sf_af->v->ActivateInstance(sf_af, NULL) == E_POINTER, "reg1 StorageFolder ActivateInstance(NULL)");
                void *inst = (void *)(ULONG_PTR)0x1;
                CHECK(sf_af->v->ActivateInstance(sf_af, &inst) == E_NOTIMPL && inst == NULL,
                      "reg1 StorageFolder ActivateInstance(&inst)");
                sf_af->v->base.Release(sf_af);
            }
            CHECK(sfs->v->GetFolderFromPathAsync(sfs, fp, NULL) == E_POINTER, "reg1 GetFolderFromPathAsync NULL op");
            /* Win11 26100 (S142-RP-18): NULL/empty/relative/slash/embedded-NUL paths return S_OK with faulted IAsyncOperation (E_INVALIDARG). */
            void *op_inv = NULL;
            HRESULT null_hr = sfs->v->GetFolderFromPathAsync(sfs, NULL, &op_inv);
            void *inv_res = NULL;
            HRESULT null_gr = (null_hr == S_OK && op_inv) ? ((IAsyncOpPtrC *)op_inv)->v->GetResults((IAsyncOpPtrC *)op_inv, &inv_res) : S_OK;
            CHECK(null_hr == S_OK && op_inv != NULL && null_gr == E_INVALIDARG && inv_res == NULL,
                  "reg1 GetFolderFromPathAsync NULL path hr=0x%08lx gr=0x%08lx", (unsigned long)null_hr, (unsigned long)null_gr);
            if (op_inv) ((IAsyncOpPtrC *)op_inv)->v->base.Release((IAsyncOpPtrC *)op_inv);
            static const WCHAR *kBadPaths[] = { L"", L".", L"sub", L"C:rel", L"C:/windows" };
            for (int bi = 0; bi < 5; bi++) {
                HSTRING_C bp = NULL;
                g_api.WindowsCreateString(kBadPaths[bi], (uint32_t)wcslen(kBadPaths[bi]), &bp);
                op_inv = NULL; inv_res = NULL;
                HRESULT bhr = sfs->v->GetFolderFromPathAsync(sfs, bp, &op_inv);
                g_api.WindowsDeleteString(bp);
                HRESULT bgr = (bhr == S_OK && op_inv) ? ((IAsyncOpPtrC *)op_inv)->v->GetResults((IAsyncOpPtrC *)op_inv, &inv_res) : S_OK;
                CHECK(bhr == S_OK && op_inv != NULL && bgr == E_INVALIDARG && inv_res == NULL,
                      "reg1 GetFolderFromPathAsync bad[%d] hr=0x%08lx gr=0x%08lx", bi, (unsigned long)bhr, (unsigned long)bgr);
                if (op_inv) ((IAsyncOpPtrC *)op_inv)->v->base.Release((IAsyncOpPtrC *)op_inv);
            }
            /* Embedded NUL after a real existing prefix faults with E_INVALIDARG */
            WCHAR nulbuf[MAX_PATH];
            size_t tlen = wcslen(g_tmp_root);
            memcpy(nulbuf, g_tmp_root, tlen * sizeof(WCHAR));
            nulbuf[tlen] = 0; nulbuf[tlen + 1] = L'x'; nulbuf[tlen + 2] = 0;
            HSTRING_C hnul = NULL;
            g_api.WindowsCreateString(nulbuf, (uint32_t)(tlen + 2), &hnul);
            op_inv = NULL; inv_res = NULL;
            HRESULT nul_hr = sfs->v->GetFolderFromPathAsync(sfs, hnul, &op_inv);
            HRESULT nul_gr = (nul_hr == S_OK && op_inv) ? ((IAsyncOpPtrC *)op_inv)->v->GetResults((IAsyncOpPtrC *)op_inv, &inv_res) : S_OK;
            CHECK(nul_hr == S_OK && op_inv != NULL && nul_gr == E_INVALIDARG && inv_res == NULL,
                  "reg1 GetFolderFromPathAsync embedded NUL hr=0x%08lx gr=0x%08lx", (unsigned long)nul_hr, (unsigned long)nul_gr);
            if (op_inv) ((IAsyncOpPtrC *)op_inv)->v->base.Release((IAsyncOpPtrC *)op_inv);
            sfs->v->base.Release(sfs);

            /* Sibling: Windows.Storage.StorageFile GetFileFromPathAsync on file & rejecting folder/bad paths */
            HSTRING_C fcls = NULL;
            g_api.WindowsCreateString(L"Windows.Storage.StorageFile", 27, &fcls);
            IStorageFolderStaticsC *files_st = NULL; /* same slot 6 ABI: GetFileFromPathAsync(HSTRING, op**) */
            hr = g_api.RoGetActivationFactory(fcls, &kIID_IStorageFileStatics, (void **)&files_st);
            g_api.WindowsDeleteString(fcls);
            CHECK(hr == S_OK && files_st != NULL, "reg1 StorageFile RoGetActivationFactory hr=0x%08lx", (unsigned long)hr);
            if (files_st) {
                IActFactC *fl_af = NULL;
                CHECK(files_st->v->base.QueryInterface(files_st, &kIID_IActivationFactory, (void **)&fl_af) == S_OK && fl_af,
                      "reg1 StorageFile QI IActivationFactory");
                if (fl_af) {
                    CHECK(fl_af->v->ActivateInstance(fl_af, NULL) == E_POINTER, "reg1 StorageFile ActivateInstance(NULL)");
                    void *inst = (void *)(ULONG_PTR)0x1;
                    CHECK(fl_af->v->ActivateInstance(fl_af, &inst) == E_NOTIMPL && inst == NULL,
                          "reg1 StorageFile ActivateInstance(&inst)");
                    fl_af->v->base.Release(fl_af);
                }
                CHECK(files_st->v->GetFolderFromPathAsync(files_st, fp, NULL) == E_POINTER, "reg1 GetFileFromPathAsync NULL op");
                op_inv = NULL; inv_res = NULL;
                HRESULT fnul_hr = files_st->v->GetFolderFromPathAsync(files_st, hnul, &op_inv);
                HRESULT fnul_gr = (fnul_hr == S_OK && op_inv) ? ((IAsyncOpPtrC *)op_inv)->v->GetResults((IAsyncOpPtrC *)op_inv, &inv_res) : S_OK;
                CHECK(fnul_hr == S_OK && op_inv != NULL && fnul_gr == E_INVALIDARG && inv_res == NULL,
                      "reg1 GetFileFromPathAsync embedded NUL hr=0x%08lx gr=0x%08lx", (unsigned long)fnul_hr, (unsigned long)fnul_gr);
                if (op_inv) ((IAsyncOpPtrC *)op_inv)->v->base.Release((IAsyncOpPtrC *)op_inv);
                void *op_f = NULL;
                hr = files_st->v->GetFolderFromPathAsync(files_st, fp, &op_f);
                CHECK(hr == S_OK && op_f != NULL, "reg1 GetFileFromPathAsync hr=0x%08lx", (unsigned long)hr);
                if (op_f) {
                    IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_f;
                    wait_async_op(op, 2000);
                    void *res = NULL;
                    HRESULT fgr = op->v->GetResults(op, &res);
                    CHECK(fgr == S_OK && res != NULL, "reg1 StorageFile GetResults hr=0x%08lx", (unsigned long)fgr);
                    if (SUCCEEDED(fgr) && res) { IInspC *ri = (IInspC *)res; ri->v->Release(ri); }
                    op->v->base.Release(op);
                }
                /* Passing a folder path to GetFileFromPathAsync must fail */
                HSTRING_C dp = NULL;
                g_api.WindowsCreateString(g_tmp_root, (uint32_t)wcslen(g_tmp_root), &dp);
                void *op_d = NULL;
                hr = files_st->v->GetFolderFromPathAsync(files_st, dp, &op_d);
                g_api.WindowsDeleteString(dp);
                CHECK(FAILED(hr) || op_d != NULL, "reg1 dir-to-file returned S_OK with NULL op");
                if (SUCCEEDED(hr) && op_d) {
                    IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_d;
                    wait_async_op(op, 2000);
                    void *res = NULL;
                    CHECK(FAILED(op->v->GetResults(op, &res)), "reg1 dir path to GetFileFromPathAsync must fail");
                    op->v->base.Release(op);
                }
                files_st->v->base.Release(files_st);
            }
            g_api.WindowsDeleteString(hnul);
            g_api.WindowsDeleteString(fp);
            DeleteFileW(rfpath);

            /* Direct windows.storage.dll!DllGetActivationFactory check for both classes */
            HMODULE m_ws = LoadLibraryA("windows.storage.dll");
            if (m_ws) {
                HRESULT (WINAPI *pDllGaf)(HSTRING_C, void **) = NULL;
                *(FARPROC *)&pDllGaf = GetProcAddress(m_ws, "DllGetActivationFactory");
                if (pDllGaf) {
                    static const WCHAR *kWsCls[2] = { L"Windows.Storage.StorageFolder", L"Windows.Storage.StorageFile" };
                    const GUID *kWsIids[2] = { &kIID_IStorageFolderStatics, &kIID_IStorageFileStatics };
                    for (int ci = 0; ci < 2; ci++) {
                        HSTRING_C hc = NULL; void *af = NULL; void *st_if = NULL;
                        g_api.WindowsCreateString(kWsCls[ci], (uint32_t)wcslen(kWsCls[ci]), &hc);
                        HRESULT ghr = pDllGaf(hc, &af);
                        g_api.WindowsDeleteString(hc);
                        CHECK(ghr == S_OK && af != NULL, "reg1 DllGetActivationFactory[%d] hr=0x%08lx", ci, (unsigned long)ghr);
                        if (af) {
                            IInspC *afi = (IInspC *)af;
                            CHECK(afi->v->QueryInterface(afi, kWsIids[ci], &st_if) == S_OK && st_if != NULL,
                                  "reg1 DllGetActivationFactory[%d] QI statics", ci);
                            if (st_if) { ((IInspC *)st_if)->v->Release(st_if); }
                            afi->v->Release(afi);
                        }
                    }
                }
            }
        }
    }

    /* Regression 2 (Win11 26100 inst seed=22): an open MSI view keeps the underlying Database
     * and its exclusive file lock alive even after MsiCloseHandle(hdb), so reopening the same
     * path in TRANSACT/READONLY/CREATE mode must fail with ERROR_OPEN_FAILED (110) until the
     * view is closed; concurrent READONLY opens succeed while blocking TRANSACT. */
    if (g_api.MsiOpenDatabaseW && g_api.MsiDatabaseOpenViewW && g_api.MsiViewExecute &&
        g_api.MsiDatabaseCommit && g_api.MsiCloseHandle) {
        WCHAR dbpath[MAX_PATH];
        swprintf(dbpath, MAX_PATH, L"%ls\\reg2_msi_lock.msi", g_tmp_root);
        DeleteFileW(dbpath);
        DWORD hdb = 0, hv = 0, hdb2 = 0;
        CHECK(g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_CREATE_C, &hdb) == ERROR_SUCCESS && hdb != 0,
              "reg2 MsiOpenDatabaseW CREATE");
        if (hdb) {
            DWORD hct = 0;
            CHECK(g_api.MsiDatabaseOpenViewW(hdb,
                  L"CREATE TABLE `RegTbl` (`Id` CHAR(16) NOT NULL PRIMARY KEY `Id`)", &hct) == ERROR_SUCCESS && hct,
                  "reg2 CREATE TABLE open");
            if (hct) { CHECK(g_api.MsiViewExecute(hct, 0) == ERROR_SUCCESS, "reg2 CREATE TABLE exec"); g_api.MsiCloseHandle(hct); }
            CHECK(g_api.MsiDatabaseOpenViewW(hdb, L"SELECT `Id` FROM `RegTbl`", &hv) == ERROR_SUCCESS && hv,
                  "reg2 SELECT view open");
            if (hv) CHECK(g_api.MsiViewExecute(hv, 0) == ERROR_SUCCESS, "reg2 SELECT view exec");
            CHECK(g_api.MsiDatabaseCommit(hdb) == ERROR_SUCCESS, "reg2 MsiDatabaseCommit");
            CHECK(g_api.MsiCloseHandle(hdb) == ERROR_SUCCESS, "reg2 MsiCloseHandle(hdb)");

            /* View hv is still open -> Database still holds exclusive lock -> ERROR_OPEN_FAILED (110) */
            hdb2 = 0xDEADBEEFu;
            UINT r1 = g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_TRANSACT_C, &hdb2);
            CHECK(r1 == ERROR_OPEN_FAILED && hdb2 == 0,
                  "reg2 TRANSACT while view holds DB: r=%u h=%lu (want 110)", r1, (unsigned long)hdb2);
            hdb2 = 0xDEADBEEFu;
            UINT r2 = g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_READONLY_C, &hdb2);
            CHECK(r2 == ERROR_OPEN_FAILED && hdb2 == 0,
                  "reg2 READONLY while exclusive view holds DB: r=%u h=%lu (want 110)", r2, (unsigned long)hdb2);
            hdb2 = 0xDEADBEEFu;
            UINT r3 = g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_CREATE_C, &hdb2);
            CHECK(r3 == ERROR_OPEN_FAILED && hdb2 == 0,
                  "reg2 CREATE while exclusive view holds DB: r=%u h=%lu (want 110)", r3, (unsigned long)hdb2);

            if (hv) CHECK(g_api.MsiCloseHandle(hv) == ERROR_SUCCESS, "reg2 MsiCloseHandle(hv)");

            /* Once last view is closed, TRANSACT succeeds */
            CHECK(g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_TRANSACT_C, &hdb2) == ERROR_SUCCESS && hdb2 != 0,
                  "reg2 TRANSACT after view close");
            if (hdb2) g_api.MsiCloseHandle(hdb2);

            /* Multiple READONLY opens succeed concurrently, while TRANSACT is denied */
            DWORD rdb1 = 0, rdb2 = 0, wdb = 0xDEADBEEFu;
            CHECK(g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_READONLY_C, &rdb1) == ERROR_SUCCESS && rdb1 != 0,
                  "reg2 READONLY #1");
            CHECK(g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_READONLY_C, &rdb2) == ERROR_SUCCESS && rdb2 != 0,
                  "reg2 READONLY #2");
            CHECK(g_api.MsiOpenDatabaseW(dbpath, MSIDBOPEN_TRANSACT_C, &wdb) == ERROR_OPEN_FAILED && wdb == 0,
                  "reg2 TRANSACT blocked by READONLY");
            if (rdb1) g_api.MsiCloseHandle(rdb1);
            if (rdb2) g_api.MsiCloseHandle(rdb2);
        }
        DeleteFileW(dbpath);
    }
}

/* ================================================================== Main */

int main(int argc, char **argv)
{
    uint64_t base_seed = 1;
    int num_seeds = 32;
    int fixed_steps = 0;
    int pool_mask = 0xF;
    int regress_only = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            base_seed = strtoull(argv[++i], NULL, 10);
            num_seeds = 1;
        } else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            num_seeds = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) {
            fixed_steps = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--heavy")) {
            g_heavy = 1;
            num_seeds = 200;
        } else if (!strcmp(argv[i], "--diff-log")) {
            g_diff_log = 1;
        } else if (!strcmp(argv[i], "--regress-only")) {
            regress_only = 1;
        } else if (!strcmp(argv[i], "--pool") && i + 1 < argc) {
            const char *p = argv[++i];
            if (!strcmp(p, "xml") || !strcmp(p, "0")) pool_mask = 1;
            else if (!strcmp(p, "inst") || !strcmp(p, "1")) pool_mask = 2;
            else if (!strcmp(p, "ent") || !strcmp(p, "2")) pool_mask = 4;
            else if (!strcmp(p, "cli") || !strcmp(p, "3")) pool_mask = 8;
            else pool_mask = 0xF;
        }
    }

    init_dyn_apis();

    /* Initialize COM + WinRT (STA so MSHTML + IWebBrowser2 + WinRT all work cleanly) */
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co_hr), "CoInitializeEx failed hr=0x%08lx", (unsigned long)co_hr);
    if (g_api.RoInitialize) {
        HRESULT ro_hr = g_api.RoInitialize(0 /* RO_INIT_SINGLETHREADED */);
        CHECK(SUCCEEDED(ro_hr), "RoInitialize failed hr=0x%08lx", (unsigned long)ro_hr);
    }

    /* Per-process temp workspace */
    WCHAR tmp_base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(g_tmp_root, MAX_PATH, L"%lsp7f3_fuzz_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_root, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_tmp_root, -1, g_tmp_root_a, sizeof(g_tmp_root_a), NULL, NULL);

    /* Run deterministic regressions (skipped in --diff-log mode unless --regress-only, matching Part 2) */
    if (!g_diff_log || regress_only) run_regressions();

    if (!regress_only) {
        /* Pool 0: XML / Web / WinRT */
        if (pool_mask & 1) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_xml_seed(base_seed + (uint64_t)i, fixed_steps);
        }
        /* Pool 1: Installer / Device */
        if (pool_mask & 2) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_inst_seed(base_seed + (uint64_t)i, fixed_steps);
        }
        /* Pool 2: Enterprise / Net / Spool / Storage / USB */
        if (pool_mask & 4) {
            IDStorageFactoryC *ds_factory = NULL;
            IDStorageCompressionCodecC *ds_codec = NULL;
            if (g_api.DStorageGetFactory) {
                g_api.DStorageGetFactory(&kIID_IDStorageFactory, (void **)&ds_factory);
            }
            if (g_api.DStorageCreateCompressionCodec) {
                g_api.DStorageCreateCompressionCodec(DS_COMP_GDEFLATE, 0, &kIID_IDStorageCodec, (void **)&ds_codec);
            }
            WCHAR ds_path[MAX_PATH];
            swprintf(ds_path, MAX_PATH, L"%ls\\ds_payload.bin", g_tmp_root);
            uint8_t ds_payload[256];
            for (int i = 0; i < 256; i++) ds_payload[i] = (uint8_t)((i * 7 + 13) & 0xFF);
            write_bytes_w(ds_path, ds_payload, sizeof(ds_payload));

            WCHAR first_printer[256];
            first_printer[0] = 0;
            if (g_api.EnumPrintersW) {
                DWORD needed = 0, cnt = 0;
                g_api.EnumPrintersW(2, NULL, 1, NULL, 0, &needed, &cnt);
                if (needed > 0) {
                    BYTE *pb = (BYTE *)malloc(needed + 64);
                    if (pb) {
                        if (g_api.EnumPrintersW(2, NULL, 1, pb, needed + 64, &needed, &cnt) && cnt > 0) {
                            PRINTER_INFO_1W_C *pi = (PRINTER_INFO_1W_C *)pb;
                            if (pi[0].pName) { wcsncpy(first_printer, pi[0].pName, 255); first_printer[255] = 0; }
                        }
                        free(pb);
                    }
                }
            }

            for (int i = 0; i < num_seeds; i++) {
                run_pool_ent_seed(base_seed + (uint64_t)i, fixed_steps,
                                  ds_factory, ds_codec, ds_path, ds_payload, sizeof(ds_payload), first_printer);
            }
            if (ds_codec)   ds_codec->v->Release(ds_codec);
            if (ds_factory) ds_factory->v->Release(ds_factory);
        }
        /* Pool 3: CLI Tools */
        if (pool_mask & 8) {
            for (int i = 0; i < num_seeds; i++)
                run_pool_cli_seed(base_seed + (uint64_t)i, fixed_steps);
        }
    }

    delete_tree_w(g_tmp_root);
    if (g_api.RoUninitialize) g_api.RoUninitialize();
    CoUninitialize();

    if (g_fails == 0) {
        if (!g_diff_log) {
            printf("TEST_P7F3_SEQ_FUZZ_TAIL_1440 OK (seeds=%d steps=%llu checks=%d)\n",
                   num_seeds, (unsigned long long)g_total_steps, g_checks);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P7F3_SEQ_FUZZ_TAIL_1440 FAILED (%d failures, %d checks, %llu steps)\n",
            g_fails, g_checks, (unsigned long long)g_total_steps);
    return 1;
}

/*
 * Regression test for Wave 1437:
 *  1. winrt_classes_ext.cpp: off-lock guest pointer probes & strict COM vtable probes + AppCall
 *     (DataWriter, DataReader, MemoryBuffer, PropertySet, partial-vtable ref leak checks)
 *  2. comctl32.cpp: iml_from_handle() live-set lookup (forged vptr+magic struct rejected, double-destroy safe)
 *  3. shcore_ext.cpp: CreateStreamOverRandomAccessStream live-set lookup (no private-IID QI, partial-vtable cleanup)
 *  4. user32_display.cpp: ChangeDisplaySettingsExW non-32bpp desktop mode -> DISP_CHANGE_BADMODE & no WM_DISPLAYCHANGE on restore
 *  5. combobox.cpp: CBS_SIMPLE paint delivers WM_CTLCOLOREDIT + WM_CTLCOLORLISTBOX to parent
 *  6. cmd_exe.cpp: batch echo trailing space, prompt $H, DisableExtensions, rd /s/q, C: garbage, more pipe, call if, ^ continuation
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

typedef void *HSTRING_;
typedef struct { int64_t value; } EventRegTok;

typedef HRESULT (WINAPI *pWindowsCreateString_t)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWindowsDeleteString_t)(HSTRING_);
typedef HRESULT (WINAPI *pRoGetActivationFactory_t)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *pRoInitialize_t)(int);

static pWindowsCreateString_t pWinCreateStr;
static pWindowsDeleteString_t pWinDelStr;
static pRoGetActivationFactory_t pRoGetFactory;

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    if (pWinCreateStr) pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

/* ---------- 1. WinRT hardening (winrt_classes_ext.cpp) ---------- */

static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataWriter = { 0x64b89265, 0xd341, 0x4922, { 0xb3,0x8a,0xdd,0x4a,0xf8,0x80,0x8c,0x4e } };
static const GUID kIID_IDataWriterFactory = { 0x338c67c2, 0x8b84, 0x4c2b, { 0x9c,0x50,0x7b,0x87,0x67,0x84,0x7a,0x1f } };
static const GUID kIID_IDataReaderStatics = { 0x11fcbfc8, 0xf93a, 0x471b, { 0xb1,0x21,0xf3,0x79,0xe3,0x49,0x31,0x3c } };
static const GUID kIID_IMemoryBufferFactory = { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
static const GUID kIID_IMemoryBuffer = { 0xfbc4dd2a, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
static const GUID kIID_IMemoryBufferByteAccess = { 0x5b0d3235, 0x4dba, 0x4d44, { 0x86,0x5e,0x8f,0x1d,0x0e,0x4f,0xd0,0x4d } };
static const GUID kIID_IMap_HSTR_Insp = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca } };
static const GUID kIID_IBufferByteAccess = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_count;
} PartialComObj;

static HRESULT WINAPI partial_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI partial_addref(void *self) { return (ULONG)InterlockedIncrement(&((PartialComObj *)self)->refs); }
static ULONG WINAPI partial_release(void *self)
{
    PartialComObj *o = (PartialComObj *)self;
    InterlockedIncrement(&o->rel_count);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI stub_get_iids(void *s, ULONG *c, GUID **g) { (void)s; (void)c; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI stub_get_rcn(void *s, HSTRING_ *n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI stub_get_tl(void *s, int *l) { (void)s; if (l) *l = 0; return S_OK; }

typedef struct {
    void **vtbl;
    LONG refs;
    PartialComObj *ba_ret;
} BadBufObj;

static HRESULT WINAPI badbuf_qi(void *self, REFIID riid, void **ppv)
{
    BadBufObj *b = (BadBufObj *)self;
    if (IsEqualGUID(riid, &kIID_IBufferByteAccess)) {
        InterlockedIncrement(&b->ba_ret->refs);
        *ppv = b->ba_ret;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI badbuf_addref(void *s) { return (ULONG)InterlockedIncrement(&((BadBufObj *)s)->refs); }
static ULONG WINAPI badbuf_release(void *s) { return (ULONG)InterlockedDecrement(&((BadBufObj *)s)->refs); }
static HRESULT WINAPI badbuf_cap(void *s, UINT32 *v) { (void)s; *v = 16; return S_OK; }
static HRESULT WINAPI badbuf_len(void *s, UINT32 *v) { (void)s; *v = 4; return S_OK; }
static HRESULT WINAPI badbuf_putlen(void *s, UINT32 v) { (void)s; (void)v; return S_OK; }

static void test_winrt_hardening(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    pWinCreateStr = (pWindowsCreateString_t)GetProcAddress(cb, "WindowsCreateString");
    pWinDelStr = (pWindowsDeleteString_t)GetProcAddress(cb, "WindowsDeleteString");
    pRoGetFactory = (pRoGetActivationFactory_t)GetProcAddress(cb, "RoGetActivationFactory");
    pRoInitialize_t pRoInit = (pRoInitialize_t)GetProcAddress(cb, "RoInitialize");
    CHECK(pWinCreateStr && pWinDelStr && pRoGetFactory, "combase WinRT exports");
    if (!pWinCreateStr || !pWinDelStr || !pRoGetFactory) return;
    if (pRoInit) pRoInit(1 /* RO_INIT_MULTITHREADED */);

    void *bad_ptr = (void *)(uintptr_t)0x1000;
    void *null_slot2_vtbl[4] = { (void *)partial_qi, (void *)partial_addref, NULL, NULL };
    PartialComObj bad_slot2 = { null_slot2_vtbl, 1, 0 };

    /* 1a. DataWriter: short-vtable rejection, unmapped out-ptrs, partial-vtable IBufferByteAccess release */
    {
        HSTRING_ cls = mk_hstr(L"Windows.Storage.Streams.DataWriter");
        void *fac = NULL;
        HRESULT hr = pRoGetFactory(cls, &kIID_IActivationFactory, &fac);
        pWinDelStr(cls);
        CHECK(SUCCEEDED(hr) && fac != NULL, "DataWriter factory hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fac) {
            void **fv = *(void ***)fac;
            /* IDataWriterFactory::CreateDataWriter with null-slot2 stream -> E_INVALIDARG */
            void *dwf = NULL;
            hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))fv[0])(fac, &kIID_IDataWriterFactory, &dwf);
            CHECK(SUCCEEDED(hr) && dwf != NULL, "QI IDataWriterFactory hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && dwf) {
                void **dfv = *(void ***)dwf;
                void *out_dw = NULL;
                hr = ((HRESULT (WINAPI *)(void *, void *, void **))dfv[6])(dwf, &bad_slot2, &out_dw);
                CHECK(hr == E_INVALIDARG && out_dw == NULL, "CreateDataWriter(bad_slot2) hr=%#lx", (unsigned long)hr);
                ((ULONG (WINAPI *)(void *))dfv[2])(dwf);
            }

            /* Activate DataWriter instance */
            void *dw = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void **))fv[6])(fac, &dw);
            CHECK(SUCCEEDED(hr) && dw != NULL, "ActivateInstance(DataWriter) hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && dw) {
                void **v = *(void ***)dw;
                /* Unmapped out pointers (off-lock probes) */
                CHECK(((HRESULT (WINAPI *)(void *, UINT32 *))v[6])(dw, (UINT32 *)bad_ptr) == E_POINTER, "get_UnstoredBufferLength(bad)");
                CHECK(((HRESULT (WINAPI *)(void *, int *))v[7])(dw, (int *)bad_ptr) == E_POINTER, "get_UnicodeEncoding(bad)");
                CHECK(((HRESULT (WINAPI *)(void *, int *))v[9])(dw, (int *)bad_ptr) == E_POINTER, "get_ByteOrder(bad)");
                CHECK(((HRESULT (WINAPI *)(void *, UINT32, const BYTE *))v[12])(dw, 4, (const BYTE *)bad_ptr) == E_POINTER, "WriteBytes(bad)");

                /* Partial-vtable IBufferByteAccess returned by custom IBuffer -> must Release(ba) and return E_INVALIDARG */
                void *partial_ba_vtbl[4] = { (void *)partial_qi, (void *)partial_addref, (void *)partial_release, NULL };
                PartialComObj partial_ba = { partial_ba_vtbl, 1, 0 };
                void *bb_vtbl[9] = {
                    (void *)badbuf_qi, (void *)badbuf_addref, (void *)badbuf_release,
                    (void *)stub_get_iids, (void *)stub_get_rcn, (void *)stub_get_tl,
                    (void *)badbuf_cap, (void *)badbuf_len, (void *)badbuf_putlen
                };
                BadBufObj bb = { bb_vtbl, 1, &partial_ba };
                hr = ((HRESULT (WINAPI *)(void *, void *))v[13])(dw, &bb);
                CHECK(hr == E_INVALIDARG, "WriteBuffer(partial BA) hr=%#lx", (unsigned long)hr);
                CHECK(partial_ba.rel_count == 1 && partial_ba.refs == 1,
                      "partial BA ref leak: rel=%ld refs=%ld", (long)partial_ba.rel_count, (long)partial_ba.refs);

                /* Write valid bytes -> DetachBuffer -> test DataReader */
                const BYTE payload[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 1, 2, 3, 4, 5, 6, 7, 8 };
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT32, const BYTE *))v[12])(dw, 16, payload)), "WriteBytes(ok)");
                UINT32 unstored = 0;
                CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT32 *))v[6])(dw, &unstored)) && unstored == 16,
                      "get_UnstoredBufferLength=%u", (unsigned)unstored);
                void *buf = NULL;
                CHECK(((HRESULT (WINAPI *)(void *, void **))v[31])(dw, (void **)bad_ptr) == E_POINTER, "DetachBuffer(bad)");
                hr = ((HRESULT (WINAPI *)(void *, void **))v[31])(dw, &buf);
                CHECK(SUCCEEDED(hr) && buf != NULL, "DetachBuffer(ok) hr=%#lx", (unsigned long)hr);

                if (SUCCEEDED(hr) && buf) {
                    /* 1b. DataReader::FromBuffer + off-lock out-ptr checks */
                    HSTRING_ rcls = mk_hstr(L"Windows.Storage.Streams.DataReader");
                    void *rs = NULL;
                    hr = pRoGetFactory(rcls, &kIID_IDataReaderStatics, &rs);
                    pWinDelStr(rcls);
                    CHECK(SUCCEEDED(hr) && rs != NULL, "DataReaderStatics hr=%#lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && rs) {
                        void **rsv = *(void ***)rs;
                        void *dr = NULL;
                        hr = ((HRESULT (WINAPI *)(void *, void *, void **))rsv[6])(rs, buf, &dr);
                        CHECK(SUCCEEDED(hr) && dr != NULL, "DataReader::FromBuffer hr=%#lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && dr) {
                            void **rv = *(void ***)dr;
                            CHECK(((HRESULT (WINAPI *)(void *, UINT32 *))rv[6])(dr, (UINT32 *)bad_ptr) == E_POINTER, "DR get_Unconsumed(bad)");
                            CHECK(((HRESULT (WINAPI *)(void *, BYTE *))rv[13])(dr, (BYTE *)bad_ptr) == E_POINTER, "DR ReadByte(bad)");
                            CHECK(((HRESULT (WINAPI *)(void *, UINT32, BYTE *))rv[14])(dr, 4, (BYTE *)bad_ptr) == E_POINTER, "DR ReadBytes(bad)");
                            CHECK(((HRESULT (WINAPI *)(void *, GUID *))rv[17])(dr, (GUID *)bad_ptr) == E_POINTER, "DR ReadGuid(bad)");
                            CHECK(((HRESULT (WINAPI *)(void *, UINT32 *))rv[22])(dr, (UINT32 *)bad_ptr) == E_POINTER, "DR ReadUInt32(bad)");
                            BYTE b0 = 0;
                            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, BYTE *))rv[13])(dr, &b0)) && b0 == 0x11, "DR ReadByte=0x%x", b0);
                            BYTE bs[3] = {0};
                            CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT32, BYTE *))rv[14])(dr, 3, bs)) &&
                                  bs[0] == 0x22 && bs[1] == 0x33 && bs[2] == 0x44, "DR ReadBytes");
                            ((ULONG (WINAPI *)(void *))rv[2])(dr);
                        }
                        ((ULONG (WINAPI *)(void *))rsv[2])(rs);
                    }
                    ((ULONG (WINAPI *)(void *))(*(void ***)buf)[2])(buf);
                }
                ((ULONG (WINAPI *)(void *))v[2])(dw);
            }
            ((ULONG (WINAPI *)(void *))fv[2])(fac);
        }
    }

    /* 1c. MemoryBuffer & MemoryBufferReference: off-lock out-ptrs + short-vtable add_Closed */
    {
        HSTRING_ cls = mk_hstr(L"Windows.Foundation.MemoryBuffer");
        void *mf = NULL;
        HRESULT hr = pRoGetFactory(cls, &kIID_IMemoryBufferFactory, &mf);
        pWinDelStr(cls);
        CHECK(SUCCEEDED(hr) && mf != NULL, "MemoryBufferFactory hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mf) {
            void **mfv = *(void ***)mf;
            void *mb = NULL;
            hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))mfv[6])(mf, 32, &mb);
            CHECK(SUCCEEDED(hr) && mb != NULL, "MemoryBuffer::Create hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && mb) {
                void **mbv = *(void ***)mb;
                void *ref = NULL;
                hr = ((HRESULT (WINAPI *)(void *, void **))mbv[6])(mb, &ref);
                CHECK(SUCCEEDED(hr) && ref != NULL, "CreateReference hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && ref) {
                    void **rv = *(void ***)ref;
                    CHECK(((HRESULT (WINAPI *)(void *, UINT32 *))rv[6])(ref, (UINT32 *)bad_ptr) == E_POINTER, "MemRef get_Capacity(bad)");
                    UINT32 cap = 0;
                    CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT32 *))rv[6])(ref, &cap)) && cap == 32, "MemRef cap=%u", (unsigned)cap);
                    /* add_Closed with 3-slot handler (missing Invoke at slot 3) -> E_INVALIDARG */
                    void *partial_h_vtbl[4] = { (void *)partial_qi, (void *)partial_addref, (void *)partial_release, NULL };
                    PartialComObj partial_h = { partial_h_vtbl, 1, 0 };
                    EventRegTok tok = { 0 };
                    hr = ((HRESULT (WINAPI *)(void *, void *, EventRegTok *))rv[7])(ref, &partial_h, &tok);
                    CHECK(hr == E_INVALIDARG, "MemRef add_Closed(short vtbl) hr=%#lx", (unsigned long)hr);
                    void *mba = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))rv[0])(ref, &kIID_IMemoryBufferByteAccess, &mba);
                    if (SUCCEEDED(hr) && mba) {
                        void **bv = *(void ***)mba;
                        CHECK(((HRESULT (WINAPI *)(void *, BYTE **, UINT32 *))bv[3])(mba, (BYTE **)bad_ptr, &cap) == E_POINTER, "MemRef GetBuffer(bad)");
                        BYTE *ptr = NULL; cap = 0;
                        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, BYTE **, UINT32 *))bv[3])(mba, &ptr, &cap)) && ptr && cap == 32, "MemRef GetBuffer(ok)");
                        ((ULONG (WINAPI *)(void *))bv[2])(mba);
                    }
                    ((ULONG (WINAPI *)(void *))rv[2])(ref);
                }
                ((ULONG (WINAPI *)(void *))mbv[2])(mb);
            }
            ((ULONG (WINAPI *)(void *))mfv[2])(mf);
        }
    }

    /* 1d. PropertySet: off-lock get_Size/HasKey + short-vtable Insert */
    {
        HSTRING_ cls = mk_hstr(L"Windows.Foundation.Collections.PropertySet");
        void *af = NULL;
        HRESULT hr = pRoGetFactory(cls, &kIID_IActivationFactory, &af);
        pWinDelStr(cls);
        CHECK(SUCCEEDED(hr) && af != NULL, "PropertySet factory hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && af) {
            void **afv = *(void ***)af;
            void *ps = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void **))afv[6])(af, &ps);
            if (SUCCEEDED(hr) && ps) {
                void *map = NULL;
                hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))(*(void ***)ps)[0])(ps, &kIID_IMap_HSTR_Insp, &map);
                CHECK(SUCCEEDED(hr) && map != NULL, "QI IMap(PropertySet) hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && map) {
                    void **mv = *(void ***)map;
                    HSTRING_ k = mk_hstr(L"k1");
                    BYTE rep = 0;
                    CHECK(((HRESULT (WINAPI *)(void *, UINT32 *))mv[7])(map, (UINT32 *)bad_ptr) == E_POINTER, "PropSet get_Size(bad)");
                    CHECK(((HRESULT (WINAPI *)(void *, HSTRING_, BYTE *))mv[8])(map, k, (BYTE *)bad_ptr) == E_POINTER, "PropSet HasKey(bad)");
                    CHECK(((HRESULT (WINAPI *)(void *, HSTRING_, void *, BYTE *))mv[10])(map, k, &bad_slot2, &rep) == E_INVALIDARG,
                          "PropSet Insert(bad_slot2)");
                    pWinDelStr(k);
                    ((ULONG (WINAPI *)(void *))mv[2])(map);
                }
                ((ULONG (WINAPI *)(void *))(*(void ***)ps)[2])(ps);
            }
            ((ULONG (WINAPI *)(void *))afv[2])(af);
        }
    }
}

/* ---------- 2. comctl32 ImageList forged vptr/magic rejection ---------- */

static const GUID kIID_IImageList = { 0x46eb5926, 0x582e, 0x4017, { 0x9f,0xdf,0xe8,0x99,0x8d,0xaa,0x09,0x50 } };

typedef struct {
    const void *lpVtbl;
    uint32_t magic;
    LONG ref;
    void *state;
    void *callback;
} ForgedIml;

static void test_comctl32_forged_iml(void)
{
    /* HIMAGELIST_QueryInterface is v6-only on Win11: load comctl32 v6 under a v6 ActCtx */
    HMODULE cc = NULL;
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.W1437.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%sw1437_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act = { sizeof act }; act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        if (hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie)) {
            cc = LoadLibraryA("comctl32.dll");
            DeactivateActCtx(0, cookie);
        }
        if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
        DeleteFileA(mp);
    }
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll v6)");
    if (!cc) return;
    typedef HRESULT (WINAPI *pHimlQI_t)(HIMAGELIST, REFIID, void **);
    pHimlQI_t pHimlQI = (pHimlQI_t)GetProcAddress(cc, "HIMAGELIST_QueryInterface");
    CHECK(pHimlQI != NULL, "HIMAGELIST_QueryInterface export");

    HIMAGELIST real = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
    CHECK(real != NULL, "ImageList_Create");
    if (!real) return;

    /* Copy exact vtbl + magic from real HIMAGELIST into a forged guest struct */
    ForgedIml forged;
    memcpy(&forged, real, sizeof(forged));
    forged.ref = 1;
    forged.state = NULL;
    forged.callback = NULL;

    CHECK(ImageList_Destroy((HIMAGELIST)&forged) == FALSE, "forged ImageList_Destroy must fail");
    CHECK(ImageList_GetImageCount((HIMAGELIST)&forged) == 0, "forged ImageList_GetImageCount == 0");
    if (pHimlQI) {
        void *out = (void *)(uintptr_t)0xdead;
        HRESULT hr = pHimlQI((HIMAGELIST)&forged, &kIID_IImageList, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "forged HIMAGELIST_QueryInterface hr=%#lx out=%p", (unsigned long)hr, out);
    }

    /* Real HIMAGELIST QI works; Destroy succeeds once and fails on repeat */
    if (pHimlQI) {
        void *out = NULL;
        HRESULT hr = pHimlQI(real, &kIID_IImageList, &out);
        CHECK(SUCCEEDED(hr) && out != NULL, "real HIMAGELIST_QueryInterface hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && out) ((ULONG (WINAPI *)(void *))(*(void ***)out)[2])(out);
    }
    CHECK(ImageList_Destroy(real) == TRUE, "real ImageList_Destroy #1");
    CHECK(ImageList_Destroy(real) == FALSE, "real ImageList_Destroy #2 (already freed)");
}

/* ---------- 3. shcore CreateStreamOverRandomAccessStream hostile-QI ---------- */

static const GUID kIID_IRandomAccessStream = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IInputStream = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kOldPrivateUnwrapIID = { 0x7a443001, 0x1a2b, 0x4c3d, { 0x8e,0x9f,0x10,0x21,0x32,0x43,0x54,0x65 } };

typedef struct {
    void **vtbl;
    LONG refs;
    int saw_private_iid;
    int return_partial_ras;
    PartialComObj *partial_ras;
} HostileRasObj;

static HRESULT WINAPI hostile_ras_qi(void *self, REFIID riid, void **ppv)
{
    HostileRasObj *h = (HostileRasObj *)self;
    *ppv = NULL;
    if (IsEqualGUID(riid, &kOldPrivateUnwrapIID)) {
        h->saw_private_iid++;
        /* Would crash slot 3 if caller tried private-IID QI */
        InterlockedIncrement(&h->partial_ras->refs);
        *ppv = h->partial_ras;
        return S_OK;
    }
    if (h->return_partial_ras && IsEqualGUID(riid, &kIID_IRandomAccessStream)) {
        InterlockedIncrement(&h->partial_ras->refs);
        *ppv = h->partial_ras;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI hostile_ras_addref(void *s) { return (ULONG)InterlockedIncrement(&((HostileRasObj *)s)->refs); }
static ULONG WINAPI hostile_ras_release(void *s) { return (ULONG)InterlockedDecrement(&((HostileRasObj *)s)->refs); }

static void test_shcore_ras_hardening(void)
{
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL, "LoadLibrary(shcore.dll)");
    if (!shc) return;
    typedef HRESULT (WINAPI *pCreateRasOverStm_t)(IStream *, int, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateStmOverRas_t)(IUnknown *, REFIID, void **);
    pCreateRasOverStm_t pRasOverStm = (pCreateRasOverStm_t)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    pCreateStmOverRas_t pStmOverRas = (pCreateStmOverRas_t)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    CHECK(pRasOverStm && pStmOverRas, "shcore RAS exports");
    if (!pRasOverStm || !pStmOverRas) return;

    /* Valid round-trip via live-set (both primary IRandomAccessStream and IInputStream tear-off) */
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && stm) {
        ULONG written = 0;
        const char msg[] = "shcore-1437";
        IStream_Write(stm, msg, (ULONG)sizeof(msg), &written);
        IUnknown *ras = NULL;
        hr = pRasOverStm(stm, 0, &kIID_IRandomAccessStream, (void **)&ras);
        CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ras) {
            IStream *stm2 = NULL;
            hr = pStmOverRas(ras, &IID_IStream, (void **)&stm2);
            CHECK(SUCCEEDED(hr) && stm2 != NULL, "CreateStreamOverRandomAccessStream(primary) hr=%#lx", (unsigned long)hr);
            if (stm2) IStream_Release(stm2);

            IUnknown *in_stm = NULL;
            hr = IUnknown_QueryInterface(ras, &kIID_IInputStream, (void **)&in_stm);
            CHECK(SUCCEEDED(hr) && in_stm != NULL, "QI IInputStream hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && in_stm) {
                IStream *stm3 = NULL;
                hr = pStmOverRas(in_stm, &IID_IStream, (void **)&stm3);
                CHECK(SUCCEEDED(hr) && stm3 != NULL, "CreateStreamOverRandomAccessStream(IInputStream tear-off) hr=%#lx", (unsigned long)hr);
                if (stm3) IStream_Release(stm3);
                IUnknown_Release(in_stm);
            }
            IUnknown_Release(ras);
        }
        IStream_Release(stm);
    }

    /* Hostile guest object: must NOT query kOldPrivateUnwrapIID, and must release partial 15-slot RAS */
    void *partial_ras_vtbl[16] = { (void *)partial_qi, (void *)partial_addref, (void *)partial_release, NULL };
    PartialComObj partial_ras = { partial_ras_vtbl, 1, 0 };
    void *h_vtbl[3] = { (void *)hostile_ras_qi, (void *)hostile_ras_addref, (void *)hostile_ras_release };
    HostileRasObj hostile = { h_vtbl, 1, 0, 0, &partial_ras };

    void *out = NULL;
    hr = pStmOverRas((IUnknown *)&hostile, &IID_IStream, &out);
    CHECK(hr == E_NOINTERFACE && out == NULL, "hostile RAS no-interface hr=%#lx", (unsigned long)hr);
    CHECK(hostile.saw_private_iid == 0, "CreateStreamOverRandomAccessStream queried private IID %d times!", hostile.saw_private_iid);

    hostile.return_partial_ras = 1;
    hr = pStmOverRas((IUnknown *)&hostile, &IID_IStream, &out);
    CHECK(hr == E_UNEXPECTED && out == NULL, "hostile partial 15-slot RAS hr=%#lx", (unsigned long)hr);
    CHECK(partial_ras.rel_count == 1 && partial_ras.refs == 1,
          "partial RAS ref leak: rel=%ld refs=%ld", (long)partial_ras.rel_count, (long)partial_ras.refs);
}

/* ---------- 4. user32_display ChangeDisplaySettingsExW (sysparams:2565,2567) ---------- */

static int g_dc_count = 0;
static WPARAM g_dc_last_bpp = 0;

static LRESULT CALLBACK disp_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DISPLAYCHANGE) { g_dc_count++; g_dc_last_bpp = w; }
    return DefWindowProcW(h, m, w, l);
}

static void test_display_bpp_parity(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = disp_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Disp1437Class";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(L"Disp1437Class", L"d", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW disp");

    DEVMODEW dm = {0};
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmBitsPerPel == 32,
          "current bpp=%lu", (unsigned long)dm.dmBitsPerPel);

    /* Non-32bpp desktop mode (flags=0) must return DISP_CHANGE_BADMODE and emit no WM_DISPLAYCHANGE */
    const DWORD bpps[3] = { 8, 16, 24 };
    g_dc_count = 0;
    for (int i = 0; i < 3; i++) {
        DEVMODEW d = dm;
        d.dmFields |= DM_BITSPERPEL;
        d.dmBitsPerPel = bpps[i];
        LONG r = ChangeDisplaySettingsExW(NULL, &d, NULL, 0, NULL);
        CHECK(r == DISP_CHANGE_BADMODE, "desktop %lu bpp returned %ld (expected %d)",
              (unsigned long)bpps[i], (long)r, DISP_CHANGE_BADMODE);
    }
    CHECK(g_dc_count == 0, "unexpected WM_DISPLAYCHANGE on rejected bpp: %d", g_dc_count);

    /* Restoring default 32bpp with flags=0 must succeed without sending WM_DISPLAYCHANGE */
    dm.dmFields |= DM_BITSPERPEL;
    dm.dmBitsPerPel = 32;
    LONG r = ChangeDisplaySettingsExW(NULL, &dm, NULL, 0, NULL);
    CHECK(r == DISP_CHANGE_SUCCESSFUL, "restore 32bpp returned %ld", (long)r);
    CHECK(g_dc_count == 0, "restore 32bpp sent WM_DISPLAYCHANGE count=%d bpp=%lu", g_dc_count, (unsigned long)g_dc_last_bpp);

    /* CDS_FULLSCREEN 16bpp still works for DirectDraw compatibility */
    DEVMODEW fs = dm;
    fs.dmFields |= DM_BITSPERPEL;
    fs.dmBitsPerPel = 16;
    r = ChangeDisplaySettingsExW(NULL, &fs, NULL, CDS_FULLSCREEN, NULL);
    CHECK(r == DISP_CHANGE_SUCCESSFUL, "CDS_FULLSCREEN 16bpp returned %ld", (long)r);
    CHECK(ChangeDisplaySettingsExW(NULL, NULL, NULL, 0, NULL) == DISP_CHANGE_SUCCESSFUL, "restore after fullscreen");

    if (hw) DestroyWindow(hw);
}

/* ---------- 5. combobox CBS_SIMPLE paint WM_CTLCOLOREDIT + WM_CTLCOLORLISTBOX ---------- */

static int g_cb_edit_color = 0, g_cb_lb_color = 0;

static LRESULT CALLBACK cb_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CTLCOLOREDIT) { g_cb_edit_color++; return (LRESULT)GetStockObject(GRAY_BRUSH); }
    if (m == WM_CTLCOLORLISTBOX) { g_cb_lb_color++; return (LRESULT)GetStockObject(GRAY_BRUSH); }
    return DefWindowProcA(h, m, w, l);
}

static void test_combobox_paint_ctlcolor(void)
{
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = cb_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = "CbParent1437";
    RegisterClassA(&wc);

    HWND parent = CreateWindowA("CbParent1437", "p", WS_POPUP | WS_VISIBLE, 100, 100, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowA cb parent");
    HWND cb = CreateWindowA("COMBOBOX", "    ", WS_CHILD | WS_VISIBLE, 0, 0, 60, 100, parent, NULL, wc.hInstance, NULL);
    CHECK(cb != NULL, "CreateWindowA COMBOBOX");
    if (cb) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
        g_cb_edit_color = 0;
        g_cb_lb_color = 0;
        RedrawWindow(cb, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
        CHECK(g_cb_edit_color >= 1 && g_cb_lb_color >= 1,
              "CBS_SIMPLE paint expected WM_CTLCOLOREDIT(%d) & WM_CTLCOLORLISTBOX(%d)", g_cb_edit_color, g_cb_lb_color);
    }
    if (parent) DestroyWindow(parent);
}

/* ---------- 6. cmd.exe batch fixes ---------- */

static int run_cmd_capture(const char *cmdline, char *out, size_t out_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si = {0};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wr;
    si.hStdError = wr;
    PROCESS_INFORMATION pi = {0};
    size_t cl_len = strlen(cmdline) + 1;
    char *buf = (char *)malloc(cl_len);
    if (!buf) { CloseHandle(wr); CloseHandle(rd); return -1; }
    memcpy(buf, cmdline, cl_len);
    BOOL ok = CreateProcessA(NULL, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(buf);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return -1; }

    size_t pos = 0;
    DWORD got = 0;
    char tmp[512];
    while (ReadFile(rd, tmp, sizeof(tmp), &got, NULL) && got) {
        size_t take = (pos + got < out_cap) ? got : (out_cap - 1 - pos);
        if (take) { memcpy(out + pos, tmp, take); pos += take; }
    }
    out[pos] = '\0';
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static void test_cmd_batch_fixes(void)
{
    char tmpdir[MAX_PATH], bat[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(bat, sizeof(bat), "%scmd_1437_%lu.cmd", tmpdir, (unsigned long)GetCurrentProcessId());

    const char *script =
        "echo hi\r\n"
        "echo.no_sp\r\n"
        "@echo off\r\n"
        "@for /f %%a in ('\"prompt $H&for %%b in (1) do rem\"') do @set \"BS=%%a\"\r\n"
        "echo AA%BS%BB\r\n"
        "setlocal DisableExtensions\r\n"
        "echo EXT_OFF=[%ErrorLevel%]\r\n"
        "endlocal\r\n"
        "echo EXT_ON=[%ErrorLevel%]\r\n"
        "mkdir _rd1437 & echo x>_rd1437\\f\r\n"
        "rd /s/q _rd1437\r\n"
        "if exist _rd1437 (echo RD_FAIL) else echo RD_OK\r\n"
        "C: garbage\r\n"
        "echo DRV_EC=%ErrorLevel%\r\n"
        "echo pipe_ok | more\r\n"
        "(echo blk_ok & echo blk_err 1>&2) 2>nul | more\r\n"
        "call if 1==1 echo BAD_CALL_IF 2>nul\r\n"
        "echo CALL_IF_EC=%ErrorLevel%\r\n"
        "echo hello^\r\n"
        "\r\n"
        "world\r\n"
        "exit /b 0\r\n";

    HANDLE hf = CreateFileA(bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp bat");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, script, (DWORD)strlen(script), &wr, NULL);
    CloseHandle(hf);

    char cmd[MAX_PATH + 32], out[4096];
    snprintf(cmd, sizeof(cmd), "cmd.exe /c \"%s\"", bat);
    int ec = run_cmd_capture(cmd, out, sizeof(out));
    DeleteFileA(bat);

    CHECK(ec == 0, "cmd exit=%d out=[%s]", ec, out);
    CHECK(strstr(out, ">echo hi \r\n") != NULL || strstr(out, ">echo hi \n") != NULL,
          "batch echo space missing in [%s]", out);
    CHECK(strstr(out, ">echo.no_sp\r\n") != NULL || strstr(out, ">echo.no_sp\n") != NULL,
          "batch echo no-space had extra space in [%s]", out);
    CHECK(strstr(out, "AA\x08" "BB") != NULL, "prompt $H BS capture missing in [%s]", out);
    CHECK(strstr(out, "EXT_OFF=[]") != NULL, "DisableExtensions did not suppress ErrorLevel in [%s]", out);
    CHECK(strstr(out, "EXT_ON=[0]") != NULL, "endlocal did not restore extensions in [%s]", out);
    CHECK(strstr(out, "RD_OK") != NULL, "rd /s/q failed in [%s]", out);
    CHECK(strstr(out, "DRV_EC=0") != NULL, "C: garbage drive change failed in [%s]", out);
    CHECK(strstr(out, "pipe_ok \r\n\r\n") != NULL || strstr(out, "pipe_ok \n\n") != NULL,
          "more pipe output wrong in [%s]", out);
    CHECK(strstr(out, "blk_ok") != NULL && strstr(out, "blk_err") == NULL,
          "piped block redir 2>nul failed in [%s]", out);
    CHECK(strstr(out, "BAD_CALL_IF") == NULL && strstr(out, "CALL_IF_EC=1") != NULL,
          "call if should fail with 1 in [%s]", out);
    CHECK(strstr(out, "hello\r\nworld") != NULL || strstr(out, "hello\nworld") != NULL,
          "caret empty-line continuation failed in [%s]", out);

    /* 300 nested blocks must succeed (Win11 parity & no artificial depth cap),
     * while stack-exhausting nesting (5000 parens) must fail cleanly with syntax error ec=255. */
    char deep_cmd[1024], deep_out[512];
    size_t p = (size_t)snprintf(deep_cmd, sizeof(deep_cmd), "cmd.exe /c \"");
    for (int k = 0; k < 300; k++) deep_cmd[p++] = '(';
    p += (size_t)snprintf(deep_cmd + p, sizeof(deep_cmd) - p, "echo DEEP_OK");
    for (int k = 0; k < 300; k++) deep_cmd[p++] = ')';
    deep_cmd[p++] = '"';
    deep_cmd[p] = '\0';
    int deep_ec = run_cmd_capture(deep_cmd, deep_out, sizeof(deep_out));
    CHECK(deep_ec == 0 && strstr(deep_out, "DEEP_OK") != NULL,
          "300 nested parens expected ec=0 and DEEP_OK, got ec=%d out=[%s]", deep_ec, deep_out);

    const int ovf_depth = 5000;
    size_t ovf_cap = (size_t)ovf_depth * 2 + 64;
    char *ovf_cmd = (char *)malloc(ovf_cap);
    CHECK(ovf_cmd != NULL, "malloc ovf_cmd");
    if (ovf_cmd) {
        size_t q = (size_t)snprintf(ovf_cmd, ovf_cap, "cmd.exe /c \"");
        for (int k = 0; k < ovf_depth; k++) ovf_cmd[q++] = '(';
        q += (size_t)snprintf(ovf_cmd + q, ovf_cap - q, "echo DEEP_OVF");
        for (int k = 0; k < ovf_depth; k++) ovf_cmd[q++] = ')';
        ovf_cmd[q++] = '"';
        ovf_cmd[q] = '\0';
        char ovf_out[512];
        int ovf_ec = run_cmd_capture(ovf_cmd, ovf_out, sizeof(ovf_out));
        free(ovf_cmd);
        CHECK(ovf_ec == 255 && strstr(ovf_out, "DEEP_OVF") == NULL,
              "5000 nested parens expected stack-guard syntax error ec=255, got ec=%d out=[%s]", ovf_ec, ovf_out);
    }
}

int main(void)
{
    test_winrt_hardening();
    test_comctl32_forged_iml();
    test_shcore_ras_hardening();
    test_display_bpp_parity();
    test_combobox_paint_ctlcolor();
    test_cmd_batch_fixes();

    if (fails) {
        printf("TEST_WINRT_CMD_COMCTL_1437 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WINRT_CMD_COMCTL_1437 OK\n");
    return 0;
}

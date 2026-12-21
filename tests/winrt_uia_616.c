/*
 * Regression tests for Wave 616: 15 WinRT & UI Automation Wine conformance crashes.
 * Covers: wintypes (Buffer, PropertyValue IReference<T>, IsNumericScalar), cryptowinrt,
 * windows.ui (UISettings/AccessibilitySettings IWeakReferenceSource), geolocation,
 * windows.applicationmodel (PackageManager2), windows.devices.bluetooth (SignalStrengthFilter),
 * windows.media.mediacontrol (Interop/DisplayUpdater/MusicDisplayProperties),
 * windows.media.playback.mediaplayer (IMediaPlayer2), windows.media.speech (VoiceInfo/Recognizer2),
 * windows.security.authentication.onlineid (AuthenticatorForUser), windows.web (JSON parser),
 * dataexchange (IDragDropManagerInterop), wpnapps + CLSID_ShellLink IPropertyStore,
 * rometadata (IMetaDataTables/IMetaDataImport2 + ECMA-335 parser), uiautomationcore (IMarshal).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <propsys.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

typedef void *HSTRING;
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING);
typedef LPCWSTR (WINAPI *pfn_WindowsGetStringRawBuffer)(HSTRING, UINT32 *);

static pfn_RoInitialize pRoInitialize;
static pfn_RoUninitialize pRoUninitialize;
static pfn_RoGetActivationFactory pRoGetActivationFactory;
static pfn_RoActivateInstance pRoActivateInstance;
static pfn_WindowsCreateString pWindowsCreateString;
static pfn_WindowsDeleteString pWindowsDeleteString;
static pfn_WindowsGetStringRawBuffer pWindowsGetStringRawBuffer;

static HSTRING mk_hstr(const WCHAR *s)
{
    HSTRING h = NULL;
    pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

typedef struct { void **v; } ComObj;
static HRESULT com_qi(void *o, REFIID iid, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, REFIID, void **);
    return ((fn_t)((ComObj *)o)->v[0])(o, iid, out);
}
static ULONG com_addref(void *o)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return ((fn_t)((ComObj *)o)->v[1])(o);
}
static ULONG com_rel(void *o)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return ((fn_t)((ComObj *)o)->v[2])(o);
}

static const GUID kIID_IUnknown           = { 0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IMarshal           = { 0x00000003,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IInspectable       = { 0xAF86E2E0,0xB12D,0x4C6A,{0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90} };
static const GUID kIID_IActivationFactory = { 0x00000035,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IAsyncInfo         = { 0x00000036,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IWeakReference     = { 0x00000037,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IWeakRefSource     = { 0x00000038,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IAgileObject       = { 0x94EA2B94,0xE9CC,0x49E0,{0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90} };

static const GUID kIID_IBufferFactory     = { 0x71AF914D,0xC10F,0x484B,{0xBC,0x50,0x14,0xBC,0x62,0x3B,0x3A,0x27} };
static const GUID kIID_IBufferByteAccess  = { 0x905A0FEF,0xBC53,0x11DF,{0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA} };
static const GUID kIID_IPropValStatics    = { 0x629BDBC8,0xD932,0x4FF4,{0x96,0xB9,0x8D,0x96,0xC5,0xC1,0xE8,0x58} };
static const GUID kIID_IRef_BYTE          = { 0xE5198CC8,0x2873,0x55F5,{0xB0,0xA1,0x84,0xFF,0x9E,0x4A,0xAD,0x62} };
static const GUID kIID_IRef_INT32         = { 0x548CEFBD,0xBC8A,0x5FA0,{0x8D,0xF2,0x95,0x74,0x40,0xFC,0x8B,0xF4} };
static const GUID kIID_IRef_HSTRING       = { 0xFD416DFB,0x2A07,0x52EB,{0xAA,0xE3,0xDF,0xCE,0x14,0x11,0x6C,0x05} };
static const GUID kIID_ICryptoBufStatics  = { 0x320B7E22,0x3CB0,0x4CDF,{0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB} };
static const GUID kIID_IKeyCredStatics    = { 0x6AAC468B,0x0EF1,0x4CE0,{0x82,0x90,0x41,0x06,0xDA,0x6A,0x63,0xB5} };
static const GUID kIID_IUISettings        = { 0x85361600,0x1C63,0x4627,{0xBC,0xB1,0x3A,0x89,0xE0,0xBC,0x9C,0x55} };
static const GUID kIID_IGeolocator        = { 0xA9C3BF62,0x4524,0x4989,{0x8A,0xA9,0xDE,0x01,0x9D,0x2E,0x55,0x1F} };
static const GUID kIID_IPackageManager    = { 0x9A7D4B65,0x5E8F,0x4FC7,{0xA2,0xE5,0x7F,0x69,0x25,0xCB,0x8B,0x53} };
static const GUID kIID_IPackageManager2   = { 0xF7AAD08D,0x0840,0x46F2,{0xB5,0xD8,0xCA,0xD4,0x76,0x93,0xA0,0x95} };
static const GUID kIID_IBtLEWatcher       = { 0xA6AC336F,0xF3D3,0x4297,{0x8D,0x6C,0xC8,0x1E,0xA6,0x62,0x3F,0x40} };
static const GUID kIID_IBtSigFilter       = { 0xDF7B7391,0x6BB5,0x4CFE,{0x90,0xB1,0x5D,0x73,0x24,0xED,0xCF,0x7F} };
static const GUID kIID_ISmtcInterop       = { 0xDDB0472D,0xC911,0x4A1F,{0x86,0xD9,0xDC,0x3D,0x71,0xA9,0x5F,0x5A} };
static const GUID kIID_ISmtc              = { 0x99FA3FF4,0x1742,0x42A6,{0x90,0x2E,0x08,0x7D,0x41,0xF9,0x65,0xEC} };
static const GUID kIID_IMusicProps2       = { 0x00368462,0x97D3,0x44B9,{0xB0,0x0F,0x00,0x8A,0xFC,0xEF,0xAF,0x18} };
static const GUID kIID_IMediaPlayer2      = { 0x3C841218,0x2123,0x4FC5,{0x90,0x82,0x2F,0x88,0x3F,0x77,0xBD,0xF5} };
static const GUID kIID_IInstalledVoices   = { 0x7D526ECC,0x7533,0x4C3F,{0x85,0xBE,0x88,0x8C,0x2B,0xAE,0xEB,0xDC} };
static const GUID kIID_ISpeechRec         = { 0x0BC3C9CB,0xC26A,0x40F2,{0xAE,0xB5,0x80,0x96,0xB2,0xE4,0x80,0x73} };
static const GUID kIID_ISpeechRec2        = { 0x63C9BAF1,0x91E3,0x4EA4,{0x86,0xA1,0x7C,0x38,0x67,0xD0,0x84,0xA6} };
static const GUID kIID_IOnlineIdStatics   = { 0x85047792,0xF634,0x41E3,{0x96,0xA4,0x51,0x64,0xE9,0x02,0xC7,0x40} };
static const GUID kIID_IOnlineIdForUser   = { 0x5798BEFB,0x1DE4,0x4186,{0xA2,0xE6,0xB5,0x63,0xF8,0x6A,0xAF,0x44} };
static const GUID kIID_IJsonValueStatics  = { 0x5F6B544A,0x2F53,0x48E1,{0x91,0xA3,0xF7,0x8B,0x50,0xA6,0x34,0x5C} };
static const GUID kIID_IJsonArray         = { 0x08C1DDB6,0x0CBD,0x4A9A,{0xB5,0xD3,0x2F,0x85,0x2D,0xC3,0x7E,0x81} };
static const GUID kIID_IDragDropInterop   = { 0x5AD8CBA7,0x4C01,0x4DAC,{0x90,0x74,0x82,0x78,0x94,0x29,0x2D,0x63} };
static const GUID kIID_ICoreDragDropMgr   = { 0x7D56D344,0x8464,0x4FAF,{0xAA,0x49,0x37,0xEA,0x6E,0x2D,0x7B,0xD1} };
static const GUID kIID_IToastMgrStatics   = { 0x50AC103F,0xD235,0x4598,{0xBB,0xEF,0x98,0xFE,0x4D,0x1A,0x3A,0xD4} };
static const GUID kIID_IXmlNodeSerializer = { 0x5CC5B382,0xE6DD,0x4991,{0xAB,0xEF,0x06,0xD8,0xD2,0xE7,0xBD,0x0C} };
static const GUID kCLSID_CorMDDispenser   = { 0xE5CB7A31,0x7512,0x11D2,{0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8} };
static const GUID kIID_IMetaDataDispenser = { 0x809C652E,0x7396,0x11D2,{0x97,0x71,0x00,0xA0,0xC9,0xB4,0xD5,0x0C} };
static const GUID kIID_IMetaDataImport2   = { 0xFCE5EFA0,0x8BBA,0x4F8E,{0xA0,0x36,0x8F,0x20,0x22,0xB0,0x84,0x66} };
static const GUID kIID_IMetaDataTables    = { 0xD8F579AB,0x402D,0x4B8E,{0x82,0xD9,0x5D,0x63,0xB1,0x06,0x5C,0x68} };

static void test_wintypes_and_crypto(void)
{
    /* 1. Windows.Storage.Streams.Buffer */
    HSTRING cls = mk_hstr(L"Windows.Storage.Streams.Buffer");
    void *af = NULL, *bf = NULL, *buf = NULL, *bba = NULL;
    CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "Buffer RoGetActivationFactory");
    pWindowsDeleteString(cls);
    CHECK(com_qi(af, &kIID_IBufferFactory, &bf) == S_OK && bf, "Buffer QI IBufferFactory");
    {
        typedef HRESULT (STDMETHODCALLTYPE *create_t)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_u32_t)(void *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *put_u32_t)(void *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *bufptr_t)(void *, BYTE **);
        CHECK(((create_t)((ComObj *)bf)->v[6])(bf, 0x80000000u, &buf) == E_INVALIDARG && !buf, "Buffer Create huge -> E_INVALIDARG");
        CHECK(((create_t)((ComObj *)bf)->v[6])(bf, 16, &buf) == S_OK && buf, "Buffer Create(16)");
        UINT32 cap = 0, len = 99;
        CHECK(((get_u32_t)((ComObj *)buf)->v[6])(buf, &cap) == S_OK && cap == 16, "Buffer get_Capacity");
        CHECK(((get_u32_t)((ComObj *)buf)->v[7])(buf, &len) == S_OK && len == 0, "Buffer get_Length initial");
        CHECK(((put_u32_t)((ComObj *)buf)->v[8])(buf, 17) == E_INVALIDARG, "Buffer put_Length > cap -> E_INVALIDARG");
        CHECK(((put_u32_t)((ComObj *)buf)->v[8])(buf, 4) == S_OK, "Buffer put_Length(4)");
        CHECK(com_qi(buf, &kIID_IBufferByteAccess, &bba) == S_OK && bba, "Buffer QI IBufferByteAccess");
        BYTE *ptr = NULL;
        CHECK(((bufptr_t)((ComObj *)bba)->v[3])(bba, &ptr) == S_OK && ptr != NULL, "IBufferByteAccess::Buffer");
        ptr[0] = 'T'; ptr[1] = 'e'; ptr[2] = 's'; ptr[3] = 't';
        com_rel(bba);
    }

    /* 2. CryptographicBuffer NULL buffer & Buffer encoding + KeyCredentialManager Close */
    HSTRING ccls = mk_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
    void *cb = NULL;
    CHECK(pRoGetActivationFactory(ccls, &kIID_ICryptoBufStatics, &cb) == S_OK && cb, "CryptographicBuffer factory");
    pWindowsDeleteString(ccls);
    {
        typedef HRESULT (STDMETHODCALLTYPE *enc_t)(void *, void *, HSTRING *);
        HSTRING s = (HSTRING)(uintptr_t)0xdead;
        CHECK(((enc_t)((ComObj *)cb)->v[14])(cb, NULL, &s) == S_OK, "EncodeToBase64String(NULL) == S_OK");
        UINT32 l = 99;
        const WCHAR *raw = pWindowsGetStringRawBuffer(s, &l);
        CHECK(raw && l == 0 && raw[0] == 0, "EncodeToBase64String(NULL) empty string");
        pWindowsDeleteString(s);

        CHECK(((enc_t)((ComObj *)cb)->v[14])(cb, buf, &s) == S_OK && s != NULL, "EncodeToBase64String('Test')");
        raw = pWindowsGetStringRawBuffer(s, &l);
        CHECK(raw && l == 8 && wcscmp(raw, L"VGVzdA==") == 0, "EncodeToBase64String('Test') == VGVzdA==");
        pWindowsDeleteString(s);
    }
    com_rel(cb);
    com_rel(buf);
    com_rel(bf);
    com_rel(af);

    /* KeyCredentialManager AsyncInfo::Close */
    HSTRING kcls = mk_hstr(L"Windows.Security.Credentials.KeyCredentialManager");
    void *kc = NULL, *op = NULL, *ai = NULL;
    CHECK(pRoGetActivationFactory(kcls, &kIID_IKeyCredStatics, &kc) == S_OK && kc, "KeyCredentialManager factory");
    pWindowsDeleteString(kcls);
    {
        typedef HRESULT (STDMETHODCALLTYPE *issup_t)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_st_t)(void *, INT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *close_t)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *put_c_t)(void *, void *);
        CHECK(((issup_t)((ComObj *)kc)->v[6])(kc, &op) == S_OK && op, "IsSupportedAsync");
        CHECK(com_qi(op, &kIID_IAsyncInfo, &ai) == S_OK && ai, "AsyncOp QI IAsyncInfo");
        CHECK(((close_t)((ComObj *)ai)->v[10])(ai) == S_OK, "AsyncInfo Close");
        INT32 st = 0;
        CHECK(((get_st_t)((ComObj *)ai)->v[7])(ai, &st) == (HRESULT)0x8000000Eu && st == 4, "AsyncInfo status == Closed(4)");
        CHECK(((put_c_t)((ComObj *)op)->v[6])(op, NULL) == (HRESULT)0x8000000Eu, "put_Completed after Close -> E_ILLEGAL_METHOD_CALL");
        com_rel(ai);
        com_rel(op);
    }
    com_rel(kc);

    /* 3. PropertyValue IReference<T> + get_IsNumericScalar + HSTRING identity */
    HSTRING pcls = mk_hstr(L"Windows.Foundation.PropertyValue");
    void *pvs = NULL;
    CHECK(pRoGetActivationFactory(pcls, &kIID_IPropValStatics, &pvs) == S_OK && pvs, "PropertyValue factory");
    pWindowsDeleteString(pcls);
    {
        typedef HRESULT (STDMETHODCALLTYPE *create_u8_t)(void *, BYTE, void **);
        typedef HRESULT (STDMETHODCALLTYPE *create_i32_t)(void *, INT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *create_str_t)(void *, HSTRING, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_u8_t)(void *, BYTE *);
        typedef HRESULT (STDMETHODCALLTYPE *get_i32_t)(void *, INT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *get_str_t)(void *, HSTRING *);
        void *pv = NULL, *iref = NULL, *wrong = NULL;

        CHECK(((create_u8_t)((ComObj *)pvs)->v[7])(pvs, 0x5A, &pv) == S_OK && pv, "CreateUInt8");
        BYTE num = 1;
        CHECK(((get_u8_t)((ComObj *)pv)->v[7])(pv, &num) == S_OK && num == 0, "get_IsNumericScalar == FALSE");
        CHECK(com_qi(pv, &kIID_IRef_INT32, &wrong) == E_NOINTERFACE && !wrong, "UInt8 QI IReference<INT32> -> E_NOINTERFACE");
        CHECK(com_qi(pv, &kIID_IRef_BYTE, &iref) == S_OK && iref, "UInt8 QI IReference<BYTE>");
        BYTE bval = 0;
        CHECK(((get_u8_t)((ComObj *)iref)->v[6])(iref, &bval) == S_OK && bval == 0x5A, "IReference<BYTE>::get_Value");
        com_rel(iref); com_rel(pv);

        CHECK(((create_i32_t)((ComObj *)pvs)->v[10])(pvs, -12345, &pv) == S_OK && pv, "CreateInt32");
        CHECK(com_qi(pv, &kIID_IRef_INT32, &iref) == S_OK && iref, "Int32 QI IReference<INT32>");
        INT32 iv = 0;
        CHECK(((get_i32_t)((ComObj *)iref)->v[6])(iref, &iv) == S_OK && iv == -12345, "IReference<INT32>::get_Value");
        com_rel(iref); com_rel(pv);

        HSTRING hs = mk_hstr(L"WinRTPropStr");
        CHECK(((create_str_t)((ComObj *)pvs)->v[18])(pvs, hs, &pv) == S_OK && pv, "CreateString");
        CHECK(com_qi(pv, &kIID_IRef_HSTRING, &iref) == S_OK && iref, "String QI IReference<HSTRING>");
        HSTRING out_hs = NULL;
        CHECK(((get_str_t)((ComObj *)iref)->v[6])(iref, &out_hs) == S_OK && out_hs == hs, "IReference<HSTRING> preserves handle");
        pWindowsDeleteString(out_hs);
        pWindowsDeleteString(hs);
        com_rel(iref); com_rel(pv);
    }
    com_rel(pvs);
}

static void test_weak_ref_class(const WCHAR *cls_name, REFIID iface_iid, BOOL factory_agile)
{
    HSTRING cls = mk_hstr(cls_name);
    void *af = NULL, *inst = NULL, *wrs = NULL, *wr = NULL, *res = NULL, *tmp = NULL;
    CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "WeakRef class RoGetActivationFactory");
    HRESULT hr_ag = com_qi(af, &kIID_IAgileObject, &tmp);
    if (factory_agile) { CHECK(hr_ag == S_OK && tmp, "factory agile"); if (tmp) com_rel(tmp); }
    else { CHECK(hr_ag == E_NOINTERFACE && !tmp, "factory non-agile"); }
    CHECK(pRoActivateInstance(cls, &inst) == S_OK && inst, "WeakRef class RoActivateInstance");
    pWindowsDeleteString(cls);

    CHECK(com_qi(inst, &kIID_IWeakRefSource, &wrs) == S_OK && wrs, "QI IWeakReferenceSource");
    typedef HRESULT (STDMETHODCALLTYPE *get_wr_t)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *resolve_t)(void *, REFIID, void **);
    CHECK(((get_wr_t)((ComObj *)wrs)->v[3])(wrs, NULL) == E_POINTER, "GetWeakReference(NULL) -> E_POINTER");
    CHECK(((get_wr_t)((ComObj *)wrs)->v[3])(wrs, &wr) == S_OK && wr, "GetWeakReference");
    com_rel(wrs);

    CHECK(com_qi(wr, &kIID_IWeakReference, &tmp) == S_OK && tmp, "WeakRef QI IWeakReference");
    if (tmp) com_rel(tmp);
    CHECK(com_qi(wr, &kIID_IInspectable, &tmp) == E_NOINTERFACE && !tmp, "WeakRef QI IInspectable -> E_NOINTERFACE");
    CHECK(com_qi(wr, &kIID_IAgileObject, &tmp) == E_NOINTERFACE && !tmp, "WeakRef QI IAgileObject -> E_NOINTERFACE");

    CHECK(((resolve_t)((ComObj *)wr)->v[3])(wr, iface_iid, &res) == S_OK && res == inst, "WeakRef Resolve alive");
    if (res) com_rel(res);
    res = (void *)(uintptr_t)0xdead;
    CHECK(((resolve_t)((ComObj *)wr)->v[3])(wr, &kIID_IWeakReference, &res) == E_NOINTERFACE && !res, "WeakRef Resolve bad IID -> E_NOINTERFACE");

    com_rel(inst);
    res = (void *)(uintptr_t)0xdead;
    CHECK(((resolve_t)((ComObj *)wr)->v[3])(wr, &kIID_IInspectable, &res) == S_OK && res == NULL, "WeakRef Resolve dead -> S_OK + NULL");
    com_rel(wr);
    com_rel(af);
}

static void test_winrt_units_commit2(void)
{
    /* 4. PackageManager2 + FindPackagesByNamePublisher validation */
    {
        HSTRING cls = mk_hstr(L"Windows.Management.Deployment.PackageManager");
        void *inst = NULL, *pm = NULL, *pm2 = NULL, *pkgs = NULL;
        CHECK(pRoActivateInstance(cls, &inst) == S_OK && inst, "PackageManager activate");
        pWindowsDeleteString(cls);
        CHECK(com_qi(inst, &kIID_IPackageManager, &pm) == S_OK && pm, "QI IPackageManager");
        typedef HRESULT (STDMETHODCALLTYPE *find_np_t)(void *, HSTRING, HSTRING, void **);
        typedef HRESULT (STDMETHODCALLTYPE *find_pt_t)(void *, UINT32, void **);
        HSTRING s1 = mk_hstr(L"Pkg"), s2 = mk_hstr(L"Pub");
        CHECK(((find_np_t)((ComObj *)pm)->v[13])(pm, NULL, NULL, &pkgs) == E_INVALIDARG, "FindPackagesByNamePublisher(NULL,NULL)");
        CHECK(((find_np_t)((ComObj *)pm)->v[13])(pm, s1, NULL, &pkgs) == E_INVALIDARG, "FindPackagesByNamePublisher(s1,NULL)");
        CHECK(((find_np_t)((ComObj *)pm)->v[13])(pm, NULL, s2, &pkgs) == E_INVALIDARG, "FindPackagesByNamePublisher(NULL,s2)");
        CHECK(((find_np_t)((ComObj *)pm)->v[13])(pm, s1, s2, &pkgs) == S_OK && pkgs, "FindPackagesByNamePublisher(s1,s2)");
        if (pkgs) com_rel(pkgs);
        pWindowsDeleteString(s1); pWindowsDeleteString(s2);
        CHECK(com_qi(pm, &kIID_IPackageManager2, &pm2) == S_OK && pm2, "QI IPackageManager2");
        pkgs = NULL;
        CHECK(((find_pt_t)((ComObj *)pm2)->v[9])(pm2, 1, &pkgs) == S_OK && pkgs, "IPackageManager2::FindPackagesWithPackageTypes");
        if (pkgs) com_rel(pkgs);
        com_rel(pm2); com_rel(pm); com_rel(inst);
    }

    /* 5. BluetoothLEAdvertisementWatcher SignalStrengthFilter */
    {
        HSTRING cls = mk_hstr(L"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher");
        void *inst = NULL, *w = NULL, *sf = NULL, *ag = NULL, *ref = (void *)(uintptr_t)0xdead;
        CHECK(pRoActivateInstance(cls, &inst) == S_OK && inst, "BtLEWatcher activate");
        pWindowsDeleteString(cls);
        CHECK(com_qi(inst, &kIID_IBtLEWatcher, &w) == S_OK && w, "QI IBtLEWatcher");
        typedef HRESULT (STDMETHODCALLTYPE *get_obj_t)(void *, void **);
        CHECK(((get_obj_t)((ComObj *)w)->v[13])(w, &sf) == S_OK && sf != NULL, "get_SignalStrengthFilter non-NULL");
        CHECK(com_qi(sf, &kIID_IAgileObject, &ag) == S_OK && ag, "SignalStrengthFilter agile");
        if (ag) com_rel(ag);
        void *sf2 = NULL;
        CHECK(com_qi(sf, &kIID_IBtSigFilter, &sf2) == S_OK && sf2 == sf, "SignalStrengthFilter QI self");
        if (sf2) com_rel(sf2);
        CHECK(((get_obj_t)((ComObj *)sf)->v[6])(sf, &ref) == S_OK && ref == NULL, "get_InRangeThresholdInDBm == NULL");
        com_rel(sf); com_rel(w); com_rel(inst);
    }

    /* 6. SystemMediaTransportControls Interop + DisplayUpdater + MusicDisplayProperties */
    {
        HWND hwnd = CreateWindowExA(0, "STATIC", "t", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HSTRING cls = mk_hstr(L"Windows.Media.SystemMediaTransportControls");
        void *af = NULL, *interop = NULL, *smtc = NULL, *du = NULL, *mp = NULL, *mp2 = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "SMTC factory");
        pWindowsDeleteString(cls);
        CHECK(com_qi(af, &kIID_ISmtcInterop, &interop) == S_OK && interop, "SMTC QI Interop");
        typedef HRESULT (STDMETHODCALLTYPE *gfw_t)(void *, HWND, REFIID, void **);
        typedef HRESULT (STDMETHODCALLTYPE *put_i32_t)(void *, INT32);
        typedef HRESULT (STDMETHODCALLTYPE *get_obj_t)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *put_h_t)(void *, HSTRING);
        typedef HRESULT (STDMETHODCALLTYPE *get_h_t)(void *, HSTRING *);
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, NULL, &kIID_ISmtc, &smtc) == E_POINTER, "SMTC GetForWindow(NULL) -> E_POINTER");
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, hwnd, &kIID_ISmtcInterop, &smtc) == E_NOINTERFACE, "SMTC GetForWindow bad IID");
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, hwnd, &kIID_ISmtc, &smtc) == S_OK && smtc, "SMTC GetForWindow");
        CHECK(((put_i32_t)((ComObj *)smtc)->v[7])(smtc, -1) == E_INVALIDARG, "put_PlaybackStatus(-1)");
        CHECK(((put_i32_t)((ComObj *)smtc)->v[7])(smtc, 5) == E_INVALIDARG, "put_PlaybackStatus(5)");
        CHECK(((put_i32_t)((ComObj *)smtc)->v[7])(smtc, 0) == S_OK, "put_PlaybackStatus(0)");
        CHECK(((get_obj_t)((ComObj *)smtc)->v[8])(smtc, &du) == S_OK && du, "get_DisplayUpdater");
        CHECK(((put_i32_t)((ComObj *)du)->v[7])(du, 4) == E_INVALIDARG, "DisplayUpdater put_Type(4)");
        CHECK(((put_i32_t)((ComObj *)du)->v[7])(du, 1) == S_OK, "DisplayUpdater put_Type(Music)");
        CHECK(((get_obj_t)((ComObj *)du)->v[12])(du, &mp) == S_OK && mp, "get_MusicProperties");
        HSTRING t_in = mk_hstr(L"Song"), t_out = NULL;
        CHECK(((put_h_t)((ComObj *)mp)->v[7])(mp, t_in) == S_OK, "Music put_Title");
        CHECK(((get_h_t)((ComObj *)mp)->v[6])(mp, &t_out) == S_OK && t_out != NULL, "Music get_Title");
        CHECK(wcscmp(pWindowsGetStringRawBuffer(t_out, NULL), L"Song") == 0, "Music Title roundtrip");
        pWindowsDeleteString(t_in); pWindowsDeleteString(t_out);
        CHECK(com_qi(mp, &kIID_IMusicProps2, &mp2) == S_OK && mp2, "QI IMusicDisplayProperties2");
        com_rel(mp2); com_rel(mp); com_rel(du); com_rel(smtc); com_rel(interop); com_rel(af);
        DestroyWindow(hwnd);
    }

    /* 7. MediaPlayer2::get_SystemMediaTransportControls */
    {
        HSTRING cls = mk_hstr(L"Windows.Media.Playback.MediaPlayer");
        void *af = NULL, *tmp = NULL, *inst = NULL, *mp2 = NULL, *c1 = NULL, *c2 = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "MediaPlayer factory");
        CHECK(com_qi(af, &kIID_IAgileObject, &tmp) == E_NOINTERFACE && !tmp, "MediaPlayer factory non-agile");
        CHECK(pRoActivateInstance(cls, &inst) == S_OK && inst, "MediaPlayer activate");
        pWindowsDeleteString(cls);
        CHECK(com_qi(inst, &kIID_IMediaPlayer2, &mp2) == S_OK && mp2, "QI IMediaPlayer2");
        typedef HRESULT (STDMETHODCALLTYPE *get_obj_t)(void *, void **);
        CHECK(((get_obj_t)((ComObj *)mp2)->v[6])(mp2, &c1) == S_OK && c1, "MP2 get_SMTC #1");
        CHECK(((get_obj_t)((ComObj *)mp2)->v[6])(mp2, &c2) == S_OK && c2 == c1, "MP2 get_SMTC #2 same ptr");
        com_rel(c2); com_rel(c1); com_rel(mp2); com_rel(inst); com_rel(af);
    }

    /* 8. SpeechSynthesizer (Voices) + SpeechRecognizer2 */
    {
        HSTRING cls = mk_hstr(L"Windows.Media.SpeechSynthesis.SpeechSynthesizer");
        void *vs = NULL, *vv = NULL, *v0 = NULL, *v1 = NULL, *dv = NULL, *ag = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IInstalledVoices, &vs) == S_OK && vs, "SpeechSynth IInstalledVoicesStatic");
        pWindowsDeleteString(cls);
        typedef HRESULT (STDMETHODCALLTYPE *get_obj_t)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_u32_t)(void *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *get_at_t)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *idx_of_t)(void *, void *, UINT32 *, BYTE *);
        typedef HRESULT (STDMETHODCALLTYPE *get_h_t)(void *, HSTRING *);
        CHECK(((get_obj_t)((ComObj *)vs)->v[6])(vs, &vv) == S_OK && vv, "get_AllVoices");
        CHECK(com_qi(vv, &kIID_IAgileObject, &ag) == E_NOINTERFACE && !ag, "AllVoices non-agile");
        UINT32 sz = 0;
        CHECK(((get_u32_t)((ComObj *)vv)->v[7])(vv, &sz) == S_OK && sz >= 1, "AllVoices size >= 1");
        CHECK(((get_at_t)((ComObj *)vv)->v[6])(vv, 0, &v0) == S_OK && v0, "AllVoices GetAt(0)");
        CHECK(((get_at_t)((ComObj *)vv)->v[6])(vv, 0, &v1) == S_OK && v1 == v0, "AllVoices GetAt(0) stable");
        com_rel(v1); com_rel(v0);
        v0 = (void *)(uintptr_t)0xdead;
        CHECK(((get_at_t)((ComObj *)vv)->v[6])(vv, sz, &v0) == E_BOUNDS && v0 == NULL, "AllVoices GetAt(sz) -> E_BOUNDS");
        CHECK(((get_obj_t)((ComObj *)vs)->v[7])(vs, &dv) == S_OK && dv != NULL, "get_DefaultVoice non-NULL");
        UINT32 idx = 99; BYTE found = 1;
        CHECK(((idx_of_t)((ComObj *)vv)->v[8])(vv, dv, &idx, &found) == S_OK && found == 0, "DefaultVoice distinct instance");
        HSTRING desc = NULL;
        CHECK(((get_h_t)((ComObj *)dv)->v[9])(dv, &desc) == S_OK && desc != NULL, "VoiceInformation get_Description");
        pWindowsDeleteString(desc);
        com_rel(dv); com_rel(vv); com_rel(vs);

        HSTRING rcls = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
        void *ri = NULL, *sr = NULL, *sr2 = NULL, *sess = NULL, *cons = NULL, *comp = NULL, *act = NULL, *act2 = NULL;
        CHECK(pRoActivateInstance(rcls, &ri) == S_OK && ri, "SpeechRecognizer activate");
        pWindowsDeleteString(rcls);
        CHECK(com_qi(ri, &kIID_ISpeechRec, &sr) == S_OK && sr, "QI ISpeechRecognizer");
        CHECK(com_qi(ri, &kIID_ISpeechRec2, &sr2) == S_OK && sr2, "QI ISpeechRecognizer2");
        CHECK(((get_obj_t)((ComObj *)sr2)->v[6])(sr2, &sess) == S_OK && sess, "get_ContinuousRecognitionSession");
        typedef HRESULT (STDMETHODCALLTYPE *add_ev_t)(void *, void *, INT64 *);
        INT64 tok = 0;
        CHECK(((add_ev_t)((ComObj *)sess)->v[14])(sess, NULL, &tok) == E_INVALIDARG, "Session add_Completed(NULL) -> E_INVALIDARG");
        CHECK(((get_obj_t)((ComObj *)sess)->v[8])(sess, &act) == S_OK && act, "Session StartAsync #1");
        CHECK(((get_obj_t)((ComObj *)sess)->v[8])(sess, &act2) == (HRESULT)0x80131509u && !act2, "Session StartAsync #2 -> COR_E_INVALIDOPERATION");
        com_rel(act);
        CHECK(((get_obj_t)((ComObj *)sr)->v[7])(sr, &cons) == S_OK && cons, "get_Constraints");
        CHECK(((get_obj_t)((ComObj *)sr)->v[10])(sr, &comp) == S_OK && comp, "CompileConstraintsAsync");
        com_rel(comp); com_rel(cons); com_rel(sess); com_rel(sr2); com_rel(sr); com_rel(ri);
    }

    /* 9. OnlineIdSystemAuthenticator::get_Default */
    {
        HSTRING cls = mk_hstr(L"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticator");
        void *st = NULL, *u = NULL, *ag = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IOnlineIdStatics, &st) == S_OK && st, "OnlineId factory");
        pWindowsDeleteString(cls);
        typedef HRESULT (STDMETHODCALLTYPE *get_obj_t)(void *, void **);
        CHECK(((get_obj_t)((ComObj *)st)->v[6])(st, NULL) == E_POINTER, "OnlineId get_Default(NULL) -> E_POINTER");
        CHECK(((get_obj_t)((ComObj *)st)->v[6])(st, &u) == S_OK && u != NULL, "OnlineId get_Default non-NULL");
        CHECK(com_qi(u, &kIID_IAgileObject, &ag) == S_OK && ag, "OnlineIdForUser agile");
        if (ag) com_rel(ag);
        void *fu = NULL;
        CHECK(com_qi(u, &kIID_IOnlineIdForUser, &fu) == S_OK && fu, "QI IOnlineIdSystemAuthenticatorForUser");
        if (fu) com_rel(fu);
        com_rel(u); com_rel(st);
    }

    /* 10. Windows.Data.Json recursive parser & JsonArray NULL out-ptr E_INVALIDARG */
    {
        HSTRING acls = mk_hstr(L"Windows.Data.Json.JsonArray");
        HSTRING vcls = mk_hstr(L"Windows.Data.Json.JsonValue");
        void *ai = NULL, *ja = NULL, *jvs = NULL, *jv = NULL, *child = NULL;
        CHECK(pRoActivateInstance(acls, &ai) == S_OK && ai, "JsonArray activate");
        CHECK(com_qi(ai, &kIID_IJsonArray, &ja) == S_OK && ja, "QI IJsonArray");
        typedef HRESULT (STDMETHODCALLTYPE *get_at_t)(void *, UINT32, void *);
        CHECK(((get_at_t)((ComObj *)ja)->v[6])(ja, 0, NULL) == E_INVALIDARG, "JsonArray GetObjectAt NULL -> E_INVALIDARG");
        CHECK(((get_at_t)((ComObj *)ja)->v[6])(ja, 0, &child) == E_BOUNDS, "JsonArray GetObjectAt empty -> E_BOUNDS");
        com_rel(ja); com_rel(ai);

        CHECK(pRoGetActivationFactory(vcls, &kIID_IJsonValueStatics, &jvs) == S_OK && jvs, "JsonValue factory");
        typedef HRESULT (STDMETHODCALLTYPE *parse_t)(void *, HSTRING, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_arr_t)(void *, void **);
        CHECK(((parse_t)((ComObj *)jvs)->v[6])(jvs, NULL, &jv) == (HRESULT)0x83750007u, "Json Parse(NULL) -> WEB_E_INVALID_JSON_STRING");
        HSTRING j1 = mk_hstr(L"[{}]");
        CHECK(((parse_t)((ComObj *)jvs)->v[6])(jvs, j1, NULL) == E_POINTER, "Json Parse(..., NULL) -> E_POINTER");
        CHECK(((parse_t)((ComObj *)jvs)->v[6])(jvs, j1, &jv) == S_OK && jv, "Json Parse('[{}]')");
        pWindowsDeleteString(j1);
        CHECK(((get_arr_t)((ComObj *)jv)->v[11])(jv, &ja) == S_OK && ja, "JsonValue GetArray");
        CHECK(((get_at_t)((ComObj *)ja)->v[6])(ja, 0, &child) == S_OK && child, "JsonArray GetObjectAt(0)");
        void *bad = NULL;
        CHECK(((get_at_t)((ComObj *)ja)->v[7])(ja, 0, &bad) == (HRESULT)0x8000000Eu, "JsonArray GetArrayAt wrong type -> E_ILLEGAL_METHOD_CALL");
        com_rel(child); com_rel(ja); com_rel(jv);
        com_rel(jvs);
        pWindowsDeleteString(acls); pWindowsDeleteString(vcls);
    }

    /* 11. CoreDragDropManager IDragDropManagerInterop */
    {
        HWND hwnd = CreateWindowExA(0, "STATIC", "dd", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HSTRING cls = mk_hstr(L"Windows.ApplicationModel.DataTransfer.DragDrop.Core.CoreDragDropManager");
        void *af = NULL, *interop = NULL, *mgr = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af, "CoreDragDropManager factory");
        pWindowsDeleteString(cls);
        CHECK(com_qi(af, &kIID_IDragDropInterop, &interop) == S_OK && interop, "QI IDragDropManagerInterop");
        typedef HRESULT (STDMETHODCALLTYPE *gfw_t)(void *, HWND, REFIID, void **);
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, NULL, &kIID_IUnknown, &mgr) == (HRESULT)0x80070578u, "DragDrop GetForWindow(NULL)");
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, GetDesktopWindow(), &kIID_IUnknown, &mgr) == E_ACCESSDENIED, "DragDrop GetForWindow(Desktop)");
        CHECK(((gfw_t)((ComObj *)interop)->v[6])(interop, hwnd, &kIID_ICoreDragDropMgr, &mgr) == S_OK && mgr, "DragDrop GetForWindow(hwnd)");
        com_rel(mgr); com_rel(interop); com_rel(af);
        DestroyWindow(hwnd);
    }

    /* 12. CLSID_ShellLink IPropertyStore + wpnapps ToastNotificationManager XML */
    {
        IShellLinkW *link = NULL;
        IPropertyStore *ps = NULL;
        IPersistFile *pf = NULL;
        CHECK(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link) == S_OK && link, "CLSID_ShellLink create");
        CHECK(IShellLinkW_QueryInterface(link, &IID_IPropertyStore, (void **)&ps) == S_OK && ps, "ShellLink QI IPropertyStore");
        PROPERTYKEY pkey = { { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8,0xD0,0xE1,0xD4,0x2D,0xE1,0xD5,0xF3 } }, 5 };
        PROPVARIANT pv, pv2;
        memset(&pv, 0, sizeof(pv)); memset(&pv2, 0, sizeof(pv2));
        pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)L"Titania.Test.Aumid";
        CHECK(IPropertyStore_SetValue(ps, &pkey, &pv) == S_OK, "ShellLink IPropertyStore::SetValue");
        CHECK(IPropertyStore_GetValue(ps, &pkey, &pv2) == S_OK && pv2.vt == VT_LPWSTR && pv2.pwszVal && wcscmp(pv2.pwszVal, L"Titania.Test.Aumid") == 0, "ShellLink IPropertyStore::GetValue");
        PropVariantClear(&pv2);
        CHECK(IPropertyStore_QueryInterface(ps, &IID_IPersistFile, (void **)&pf) == S_OK && pf, "ShellLink IPropertyStore QI IPersistFile");
        IPersistFile_Release(pf); IPropertyStore_Release(ps); IShellLinkW_Release(link);

        HSTRING tcls = mk_hstr(L"Windows.UI.Notifications.ToastNotificationManager");
        void *tm = NULL, *doc = NULL, *nodes = NULL, *node = NULL, *ser = NULL;
        CHECK(pRoGetActivationFactory(tcls, &kIID_IToastMgrStatics, &tm) == S_OK && tm, "ToastMgr factory");
        pWindowsDeleteString(tcls);
        typedef HRESULT (STDMETHODCALLTYPE *gtpl_t)(void *, INT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_tag_t)(void *, HSTRING, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_len_t)(void *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *item_t)(void *, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *get_h_t)(void *, HSTRING *);
        typedef HRESULT (STDMETHODCALLTYPE *put_h_t)(void *, HSTRING);
        CHECK(((gtpl_t)((ComObj *)tm)->v[8])(tm, 4, &doc) == S_OK && doc, "GetTemplateContent");
        HSTRING tag = mk_hstr(L"text");
        CHECK(((get_tag_t)((ComObj *)doc)->v[16])(doc, tag, &nodes) == S_OK && nodes, "XmlDoc GetElementsByTagName('text')");
        pWindowsDeleteString(tag);
        UINT32 nlen = 0;
        CHECK(((get_len_t)((ComObj *)nodes)->v[6])(nodes, &nlen) == S_OK && nlen == 1, "XmlNodeList length == 1");
        CHECK(((item_t)((ComObj *)nodes)->v[7])(nodes, 0, &node) == S_OK && node, "XmlNodeList Item(0)");
        HSTRING nn = NULL;
        CHECK(((get_h_t)((ComObj *)node)->v[9])(node, &nn) == S_OK && nn && wcscmp(pWindowsGetStringRawBuffer(nn, NULL), L"text") == 0, "XmlNode name == text");
        pWindowsDeleteString(nn);
        CHECK(com_qi(node, &kIID_IXmlNodeSerializer, &ser) == S_OK && ser, "XmlNode QI IXmlNodeSerializer");
        HSTRING txt = mk_hstr(L"HelloToast"), txt2 = NULL;
        CHECK(((put_h_t)((ComObj *)ser)->v[8])(ser, txt) == S_OK, "XmlNodeSerializer put_InnerText");
        CHECK(((get_h_t)((ComObj *)ser)->v[7])(ser, &txt2) == S_OK && txt2 && wcscmp(pWindowsGetStringRawBuffer(txt2, NULL), L"HelloToast") == 0, "XmlNodeSerializer get_InnerText");
        pWindowsDeleteString(txt); pWindowsDeleteString(txt2);
        com_rel(ser); com_rel(node); com_rel(nodes); com_rel(doc); com_rel(tm);
    }
}

static void test_rometadata(void)
{
    HMODULE h = LoadLibraryA("rometadata.dll");
    CHECK(h != NULL, "LoadLibrary(rometadata.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *mdgd_t)(REFCLSID, REFIID, void **);
    mdgd_t pMDGD = (mdgd_t)(void *)GetProcAddress(h, "MetaDataGetDispenser");
    void *disp = NULL, *tbl = NULL, *imp2 = NULL;
    CHECK(pMDGD && pMDGD(&kCLSID_CorMDDispenser, &kIID_IMetaDataDispenser, &disp) == S_OK && disp, "MetaDataGetDispenser");

    typedef HRESULT (STDMETHODCALLTYPE *os_mem_t)(void *, const void *, ULONG, DWORD, REFIID, void **);
    os_mem_t pOpenMem = (os_mem_t)((ComObj *)disp)->v[5];
    BYTE junk[32] = { 'M', 'Z' };
    CHECK(pOpenMem(disp, NULL, 0, 0, &kIID_IMetaDataTables, &tbl) == E_FAIL && !tbl, "OpenScopeOnMemory(NULL,0) -> E_FAIL");
    CHECK(pOpenMem(disp, junk, 0, 0, &kIID_IMetaDataTables, &tbl) == (HRESULT)0x8013110Bu && !tbl, "OpenScopeOnMemory(buf,0) -> CLDB_E_NO_DATA");
    CHECK(pOpenMem(disp, junk, sizeof(junk), 0, &kIID_IMetaDataTables, &tbl) == (HRESULT)0x8013110Eu && !tbl, "OpenScopeOnMemory(corrupt) -> CLDB_E_FILE_CORRUPT");

    /* Build a minimal valid raw BSJB metadata image with #~, #Strings, #GUID, #Blob, #US */
    BYTE img[256];
    memset(img, 0, sizeof(img));
    /* Header: BSJB, major=1, minor=1, res=0, verlen=4, "v4\0\0", flags=0, nstreams=5 */
    img[0]='B'; img[1]='S'; img[2]='J'; img[3]='B';
    img[4]=1; img[6]=1; img[12]=4; img[16]='v'; img[17]='4';
    img[22]=5; /* 5 streams */
    size_t p = 24;
    /* Stream headers: #~ (128, 38), #Strings (168, 16), #GUID (184, 16), #Blob (200, 8), #US (208, 8) */
    struct { uint32_t off, sz; const char *name; } sh[5] = {
        { 128, 38, "#~" }, { 168, 16, "#Strings" }, { 184, 16, "#GUID" }, { 200, 8, "#Blob" }, { 208, 8, "#US" }
    };
    for (int i = 0; i < 5; ++i) {
        memcpy(img + p, &sh[i].off, 4); memcpy(img + p + 4, &sh[i].sz, 4); p += 8;
        size_t nl = strlen(sh[i].name) + 1;
        memcpy(img + p, sh[i].name, nl); p += (nl + 3) & ~3u;
    }
    /* #~ at 128: reserved(4), maj=2, min=0, heap=0, res=1, valid=1 (Module), sorted=0, rows[0]=1, row0={gen=0,name=1,mvid=1,enc=0,encb=0} */
    img[128+4]=2; img[128+7]=1; img[128+8]=1;
    uint32_t rc = 1; memcpy(img + 128 + 24, &rc, 4);
    uint16_t mod_row[5] = { 0, 1, 1, 0, 0 }; memcpy(img + 128 + 28, mod_row, 10);
    /* #Strings at 168: "\0test.winmd\0" */
    memcpy(img + 168 + 1, "test.winmd", 11);
    /* #GUID at 184: 16-byte GUID */
    for (int i = 0; i < 16; ++i) img[184 + i] = (BYTE)(0x10 + i);
    /* #Blob at 200: [0]=0, [1]=4, [2..5]=0xAA..0xDD */
    img[201] = 4; img[202] = 0xAA; img[203] = 0xBB; img[204] = 0xCC; img[205] = 0xDD;
    /* #US at 208: [0]=0, [1]=3, [2]='A', [3]=0, [4]=0 */
    img[209] = 3; img[210] = 'A';

    CHECK(pOpenMem(disp, img, 224, 0, &kIID_IMetaDataTables, &tbl) == S_OK && tbl, "OpenScopeOnMemory(BSJB) -> IMetaDataTables");
    if (tbl) {
        typedef HRESULT (STDMETHODCALLTYPE *get_u_t)(void *, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *get_ti_t)(void *, ULONG, ULONG *, ULONG *, ULONG *, ULONG *, const char **);
        typedef HRESULT (STDMETHODCALLTYPE *get_row_t)(void *, ULONG, ULONG, const BYTE **);
        typedef HRESULT (STDMETHODCALLTYPE *get_col_t)(void *, ULONG, ULONG, ULONG, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *get_str_t)(void *, ULONG, const char **);
        typedef HRESULT (STDMETHODCALLTYPE *get_blob_t)(void *, ULONG, ULONG *, const BYTE **);
        typedef HRESULT (STDMETHODCALLTYPE *get_guid_t)(void *, ULONG, const GUID **);
        ULONG v = 0, rsz = 0, nrows = 0, ncols = 0, key = 0;
        const char *tname = NULL, *sname = NULL;
        const BYTE *row = NULL, *blob = NULL;
        const GUID *g = NULL;
        /* Win11 10.0.26100 rometadata trims trailing 4-byte stream padding NULs ("\0test.winmd\0" -> 12) */
        CHECK(((get_u_t)((ComObj *)tbl)->v[3])(tbl, &v) == S_OK && v == 12, "GetStringHeapSize == 12");
        CHECK(((get_u_t)((ComObj *)tbl)->v[4])(tbl, &v) == S_OK && v == 8, "GetBlobHeapSize == 8");
        CHECK(((get_u_t)((ComObj *)tbl)->v[5])(tbl, &v) == S_OK && v == 16, "GetGuidHeapSize == 16");
        CHECK(((get_u_t)((ComObj *)tbl)->v[6])(tbl, &v) == S_OK && v == 8, "GetUserStringHeapSize == 8");
        CHECK(((get_u_t)((ComObj *)tbl)->v[7])(tbl, &v) == S_OK && v == 45, "GetNumTables == 45");
        CHECK(((get_ti_t)((ComObj *)tbl)->v[9])(tbl, 0, &rsz, &nrows, &ncols, &key, &tname) == S_OK && rsz == 10 && nrows == 1 && ncols == 5 && strcmp(tname, "Module") == 0, "GetTableInfo(Module)");
        CHECK(((get_row_t)((ComObj *)tbl)->v[12])(tbl, 0, 1, &row) == S_OK && row != NULL, "GetRow(Module,1)");
        CHECK(((get_col_t)((ComObj *)tbl)->v[13])(tbl, 0, 1, 1, &v) == S_OK && v == 1, "GetColumn(Module.Name)");
        CHECK(((get_str_t)((ComObj *)tbl)->v[14])(tbl, 1, &sname) == S_OK && sname && strcmp(sname, "test.winmd") == 0, "GetString(1)");
        CHECK(((get_blob_t)((ComObj *)tbl)->v[15])(tbl, 1, &v, &blob) == S_OK && v == 4 && blob && blob[0] == 0xAA, "GetBlob(1)");
        CHECK(((get_guid_t)((ComObj *)tbl)->v[16])(tbl, 1, &g) == S_OK && g && ((const BYTE *)g)[0] == 0x10, "GetGuid(1)");
        typedef HRESULT (STDMETHODCALLTYPE *next_t)(void *, ULONG, ULONG *);
        next_t pNextGuid = (next_t)((ComObj *)tbl)->v[20];
        CHECK(pNextGuid(tbl, 0, &v) == S_OK && v == 1, "M2 GetNextGuid(0) -> 1");
        CHECK(pNextGuid(tbl, 1, &v) == S_FALSE, "M2 GetNextGuid(last) -> S_FALSE");
        CHECK(pNextGuid(tbl, 0x10000000u, &v) == S_FALSE, "M2 GetNextGuid(0x10000000) -> S_FALSE (no i386 wrap)");
        CHECK(pNextGuid(tbl, 0xFFFFFFFFu, &v) == S_FALSE, "M2 GetNextGuid(0xFFFFFFFF) -> S_FALSE");
        CHECK(com_qi(tbl, &kIID_IMetaDataImport2, &imp2) == S_OK && imp2, "IMetaDataTables QI IMetaDataImport2");
        if (imp2) {
            typedef HRESULT (STDMETHODCALLTYPE *ver_t)(void *, WCHAR *, DWORD, DWORD *);
            WCHAR vb[16];
            DWORD need = 0;
            CHECK(((ver_t)((ComObj *)imp2)->v[71])(imp2, vb, 16, &need) == S_OK && need == 3 && wcscmp(vb, L"v4") == 0, "GetVersionString -> the BSJB version 'v4'");
            CHECK(((ver_t)((ComObj *)imp2)->v[71])(imp2, vb, 0x80000001u, &need) == E_POINTER, "R2-M1 GetVersionString(ccBufSize 0x80000001) -> E_POINTER (no i386 wrap)");
            com_rel(imp2);
        }
        com_rel(tbl);
    }
    /* H4: a version length that wraps 16 + len + 3 on i386 is corrupt, not offset 0 */
    {
        void *bad = NULL;
        uint32_t huge = 0xFFFFFFEDu;
        memcpy(img + 12, &huge, 4);
        CHECK(pOpenMem(disp, img, 224, 0, &kIID_IMetaDataTables, &bad) == (HRESULT)0x8013110Eu && !bad, "H4 BSJB ver_len 0xFFFFFFED -> CLDB_E_FILE_CORRUPT");
        if (bad) com_rel(bad);
    }
    com_rel(disp);
}

static void test_uia_reserved_marshal(void)
{
    HMODULE h = LoadLibraryA("uiautomationcore.dll");
    CHECK(h != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *get_res_t)(IUnknown **);
    get_res_t pNS = (get_res_t)(void *)GetProcAddress(h, "UiaGetReservedNotSupportedValue");
    get_res_t pMA = (get_res_t)(void *)GetProcAddress(h, "UiaGetReservedMixedAttributeValue");
    CHECK(pNS && pMA, "UiaGetReserved* exports");
    if (!pNS || !pMA) return;

    CHECK(pNS(NULL) == E_INVALIDARG, "UiaGetReservedNotSupportedValue(NULL) -> E_INVALIDARG");
    CHECK(pMA(NULL) == E_INVALIDARG, "UiaGetReservedMixedAttributeValue(NULL) -> E_INVALIDARG");

    IUnknown *ns = NULL, *ma = NULL;
    CHECK(pNS(&ns) == S_OK && ns, "UiaGetReservedNotSupportedValue");
    CHECK(pMA(&ma) == S_OK && ma && ma != ns, "UiaGetReservedMixedAttributeValue");

    void *m = NULL;
    CHECK(com_qi(ns, &kIID_IMarshal, &m) == S_OK && m, "NotSupported QI IMarshal");
    if (m) {
        CHECK(com_addref(m) == 2, "NotSupported IMarshal AddRef == 2");
        CHECK(com_rel(m) == 1, "NotSupported IMarshal Release == 1");
        CHECK(com_rel(m) == 0, "NotSupported IMarshal Release == 0");
    }
    m = NULL;
    CHECK(com_qi(ma, &kIID_IMarshal, &m) == S_OK && m, "MixedAttribute QI IMarshal");
    if (m) {
        CHECK(com_addref(m) == 2, "MixedAttribute IMarshal AddRef == 2");
        CHECK(com_rel(m) == 1, "MixedAttribute IMarshal Release == 1");
        CHECK(com_rel(m) == 0, "MixedAttribute IMarshal Release == 0");
    }

    IStream *st = NULL;
    IUnknown *unmarshaled = NULL;
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, ns, &st) == S_OK && st, "CoMarshalInterThreadInterfaceInStream(NotSupported)");
    CHECK(CoGetInterfaceAndReleaseStream(st, &IID_IUnknown, (void **)&unmarshaled) == S_OK && unmarshaled == ns, "CoGetInterfaceAndReleaseStream == NotSupported");
}

/* ---- rev-616 regression checks (H1-H4, M1-M3) ---- */
static const GUID kIID_IIterableConstraint = { 0x88E6436C,0x3253,0x520B,{0x9E,0xD8,0xA6,0x3B,0x17,0x8C,0x44,0xA2} };
static const GUID kIID_IIterableVoiceInfo  = { 0x3C33BB52,0xBD98,0x5C8C,{0xAD,0xEE,0xEE,0x8D,0xA0,0x62,0x8E,0xFC} };

/* a refcounted COM object usable as a completion handler (slot 3: Invoke) or a vector element */
typedef struct { void **v; LONG refs; LONG invoked; } TestObj;
static HRESULT STDMETHODCALLTYPE to_qi(void *t, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&((TestObj *)t)->refs); *out = t; return S_OK; }
static ULONG STDMETHODCALLTYPE to_addref(void *t) { return (ULONG)InterlockedIncrement(&((TestObj *)t)->refs); }
static ULONG STDMETHODCALLTYPE to_release(void *t) { return (ULONG)InterlockedDecrement(&((TestObj *)t)->refs); }
static HRESULT STDMETHODCALLTYPE to_invoke(void *t, void *op, INT32 st) { (void)op; (void)st; InterlockedIncrement(&((TestObj *)t)->invoked); return S_OK; }
static void *to_vtbl[6] = { (void *)to_qi, (void *)to_addref, (void *)to_release, (void *)to_invoke, (void *)to_invoke, (void *)to_invoke };

typedef HRESULT (STDMETHODCALLTYPE *obj_out_t)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *obj_in_t)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *u32_out_t)(void *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *byte_out_t)(void *, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *at_t)(void *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *getmany_t)(void *, UINT32, UINT32, void **, UINT32 *);

static volatile LONG g_stop;
static void *g_race_vec;
static DWORD WINAPI vec_reader(void *arg)
{
    (void)arg;
    while (!g_stop) {
        void *it = NULL, *many[2] = { NULL, NULL };
        UINT32 n = 0;
        if (((at_t)((ComObj *)g_race_vec)->v[6])(g_race_vec, 0, &it) == S_OK && it) com_rel(it);
        if (((getmany_t)((ComObj *)g_race_vec)->v[16])(g_race_vec, 0, 2, many, &n) == S_OK)
            for (UINT32 i = 0; i < n; ++i) if (many[i]) com_rel(many[i]);
    }
    return 0;
}

static void test_rev616_fixes(void)
{
    /* H1: CompletedAsyncOp get_Completed/put_Completed vs Close */
    {
        HSTRING kcls = mk_hstr(L"Windows.Security.Credentials.KeyCredentialManager");
        void *kc = NULL, *op = NULL, *ai = NULL, *got = NULL;
        CHECK(pRoGetActivationFactory(kcls, &kIID_IKeyCredStatics, &kc) == S_OK && kc, "H1 KeyCredentialManager factory");
        pWindowsDeleteString(kcls);
        TestObj h = { to_vtbl, 1, 0 };
        if (kc && ((obj_out_t)((ComObj *)kc)->v[6])(kc, &op) == S_OK && op) {
            CHECK(((obj_in_t)((ComObj *)op)->v[6])(op, &h) == S_OK && h.invoked == 1, "H1 put_Completed invokes the completed op's handler");
            CHECK(h.refs == 2, "H1 handler stored (one ref)");
            CHECK(((obj_out_t)((ComObj *)op)->v[7])(op, &got) == S_OK && got == &h && h.refs == 3, "H1 get_Completed returns the handler AddRef'd");
            if (got) com_rel(got);
            CHECK(com_qi(op, &kIID_IAsyncInfo, &ai) == S_OK && ai, "H1 QI IAsyncInfo");
            if (ai) {
                CHECK(((HRESULT (STDMETHODCALLTYPE *)(void *))((ComObj *)ai)->v[10])(ai) == S_OK && h.refs == 1, "H1 Close releases the stored handler");
                got = (void *)(uintptr_t)1;
                CHECK(((obj_out_t)((ComObj *)op)->v[7])(op, &got) == (HRESULT)0x8000000Eu, "H1 get_Completed after Close -> E_ILLEGAL_METHOD_CALL");
                com_rel(ai);
            }
            com_rel(op);
        }
        if (kc) com_rel(kc);
    }

    /* H2 + M3: SpeechRecognizer constraints vector */
    {
        HSTRING rcls = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
        void *ri = NULL, *sr = NULL, *cons = NULL, *iter = NULL, *it = NULL, *cur = NULL, *many[2] = { NULL, NULL };
        CHECK(pRoActivateInstance(rcls, &ri) == S_OK && ri, "H2 SpeechRecognizer activate");
        pWindowsDeleteString(rcls);
        if (ri && com_qi(ri, &kIID_ISpeechRec, &sr) == S_OK && sr && ((obj_out_t)((ComObj *)sr)->v[7])(sr, &cons) == S_OK && cons) {
            TestObj a = { to_vtbl, 1, 0 }, b = { to_vtbl, 1, 0 };
            CHECK(((obj_in_t)((ComObj *)cons)->v[13])(cons, &a) == S_OK && a.refs == 2, "H2 Append");
            UINT32 n = 99;
            CHECK(((getmany_t)((ComObj *)cons)->v[16])(cons, 0xFFFFFFFFu, 2, many, &n) == S_OK && n == 0, "H2 GetMany(start=0xFFFFFFFF) does not wrap to item 0");
            BYTE has = 0;
            CHECK(com_qi(cons, &kIID_IIterableConstraint, &iter) == S_OK && iter, "M3 constraints QI IIterable");
            if (iter) {
                CHECK(((obj_out_t)((ComObj *)iter)->v[6])(iter, &it) == S_OK && it, "M3 constraints First");
                if (it) {
                    CHECK(((byte_out_t)((ComObj *)it)->v[7])(it, &has) == S_OK && has == 1, "M3 constraints iterator HasCurrent");
                    CHECK(((obj_out_t)((ComObj *)it)->v[6])(it, &cur) == S_OK && cur == &a, "M3 constraints iterator Current");
                    if (cur) com_rel(cur);
                    CHECK(((byte_out_t)((ComObj *)it)->v[8])(it, &has) == S_OK && has == 0, "M3 constraints iterator MoveNext -> end");
                    com_rel(it);
                }
                com_rel(iter);
            }
            /* readers racing mutators: removed items must outlive any in-flight GetAt/GetMany */
            g_race_vec = cons; g_stop = 0;
            HANDLE th = CreateThread(NULL, 0, vec_reader, NULL, 0, NULL);
            for (int i = 0; i < 20000; ++i) {
                ((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32, void *))((ComObj *)cons)->v[10])(cons, 0, (i & 1) ? (void *)&a : (void *)&b);
                if (!(i % 64)) { ((HRESULT (STDMETHODCALLTYPE *)(void *))((ComObj *)cons)->v[15])(cons); ((obj_in_t)((ComObj *)cons)->v[13])(cons, &a); }
            }
            g_stop = 1;
            if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
            ((HRESULT (STDMETHODCALLTYPE *)(void *))((ComObj *)cons)->v[15])(cons);
            CHECK(a.refs == 1 && b.refs == 1, "H2 no reference lost or leaked across racing readers");
            com_rel(cons);
        }
        if (sr) com_rel(sr);
        if (ri) com_rel(ri);
    }

    /* M3: AllVoices IIterable */
    {
        HSTRING cls = mk_hstr(L"Windows.Media.SpeechSynthesis.SpeechSynthesizer");
        void *vs = NULL, *vv = NULL, *iter = NULL, *it = NULL, *cur = NULL, *v0 = NULL;
        CHECK(pRoGetActivationFactory(cls, &kIID_IInstalledVoices, &vs) == S_OK && vs, "M3 IInstalledVoicesStatic");
        pWindowsDeleteString(cls);
        if (vs && ((obj_out_t)((ComObj *)vs)->v[6])(vs, &vv) == S_OK && vv) {
            BYTE has = 0;
            CHECK(com_qi(vv, &kIID_IIterableVoiceInfo, &iter) == S_OK && iter, "M3 AllVoices QI IIterable");
            if (iter && ((obj_out_t)((ComObj *)iter)->v[6])(iter, &it) == S_OK && it) {
                CHECK(((byte_out_t)((ComObj *)it)->v[7])(it, &has) == S_OK && has == 1, "M3 AllVoices iterator HasCurrent");
                CHECK(((at_t)((ComObj *)vv)->v[6])(vv, 0, &v0) == S_OK && v0, "M3 AllVoices GetAt(0)");
                CHECK(((obj_out_t)((ComObj *)it)->v[6])(it, &cur) == S_OK && cur && cur == v0, "M3 AllVoices iterator Current == GetAt(0)");
                if (cur) com_rel(cur);
                if (v0) com_rel(v0);
                com_rel(it);
            }
            if (iter) com_rel(iter);
            com_rel(vv);
        }
        if (vs) com_rel(vs);
    }

    /* H3: a huge Buffer is E_OUTOFMEMORY or a real buffer, never an abort */
    {
        HSTRING cls = mk_hstr(L"Windows.Storage.Streams.Buffer");
        void *af = NULL, *bf = NULL, *buf = NULL;
        if (pRoGetActivationFactory(cls, &kIID_IActivationFactory, &af) == S_OK && af && com_qi(af, &kIID_IBufferFactory, &bf) == S_OK && bf) {
            HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(void *, UINT32, void **))((ComObj *)bf)->v[6])(bf, 0x7FFFFFFFu, &buf);
            UINT32 cap = 0;
            CHECK((hr == E_OUTOFMEMORY && !buf) || (hr == S_OK && buf && ((u32_out_t)((ComObj *)buf)->v[6])(buf, &cap) == S_OK && cap == 0x7FFFFFFFu),
                  "H3 Buffer Create(0x7FFFFFFF) -> S_OK or E_OUTOFMEMORY");
            if (buf) com_rel(buf);
        }
        pWindowsDeleteString(cls);
        if (bf) com_rel(bf);
        if (af) com_rel(af);
    }
}

int main(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary(combase.dll)");
    if (!hcb) return 1;
    pRoInitialize            = (pfn_RoInitialize)(void *)GetProcAddress(hcb, "RoInitialize");
    pRoUninitialize          = (pfn_RoUninitialize)(void *)GetProcAddress(hcb, "RoUninitialize");
    pRoGetActivationFactory  = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    pRoActivateInstance      = (pfn_RoActivateInstance)(void *)GetProcAddress(hcb, "RoActivateInstance");
    pWindowsCreateString     = (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString");
    pWindowsDeleteString     = (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    pWindowsGetStringRawBuffer = (pfn_WindowsGetStringRawBuffer)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    CHECK(pRoInitialize && pRoGetActivationFactory && pRoActivateInstance && pWindowsCreateString, "combase WinRT procs");

    CHECK(pRoInitialize(2) == E_INVALIDARG, "RoInitialize(bad type)");   /* nothing initialised */
    CHECK(pRoInitialize(1 /* RO_INIT_MULTITHREADED */) == S_OK, "RoInitialize(MTA)");

    test_wintypes_and_crypto();
    test_weak_ref_class(L"Windows.UI.ViewManagement.UISettings", &kIID_IUISettings, FALSE);
    test_weak_ref_class(L"Windows.Devices.Geolocation.Geolocator", &kIID_IGeolocator, TRUE);
    test_winrt_units_commit2();
    test_rometadata();
    test_uia_reserved_marshal();
    test_rev616_fixes();

    pRoUninitialize();

    if (g_fail == 0) {
        printf("WINRT_UIA_616 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WINRT_UIA_616 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

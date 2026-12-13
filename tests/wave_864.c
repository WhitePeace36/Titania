/*
 * wave_864: Win11 26100 COM surface parity regression test:
 *   - FTM IMarshal / IAgileObject tear-off & canonical IUnknown identity
 *   - CoMarshalInterface / CoUnmarshalInterface / CoReleaseMarshalData roundtrips
 *   - CLSID_StdMarshal REGDB_E_CLASSNOTREG + DfMarshal (0x085) + Picture_Dib/Metafile (0x0c9)
 *   - Cross-apartment STA-in-MTA activation (CoCreateInstance & CoCreateInstanceEx)
 *   - Exact QI parity across DSound FX, DirectShow, OleAut, MSXML, PropSys, Shell, MSHTML, HHCtrl, P4
 */

#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do {                                                      \
    if (!(cond)) {                                                                      \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__);  \
        g_failures++;                                                                   \
    }                                                                                   \
} while (0)

static const GUID W_IID_IAgileObject    = { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0,0xff,0xee,0x64,0xca,0x8f,0x5b,0x90 } };
static const GUID W_IID_IMarshal2       = { 0x000001cf, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_IID_Bogus           = { 0xdeadbeef, 0x8640, 0x4123, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x86 } };

static const GUID W_CLSID_StdMarshal            = { 0x00000017, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_RecordInfo            = { 0x0000002f, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_InProcFreeMarshaler   = { 0x0000033a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_DfMarshal             = { 0x0000030b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_Picture_Metafile      = { 0x00000315, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_Picture_Dib           = { 0x00000316, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_StdFont               = { 0x0be35203, 0x8f91, 0x11ce, { 0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID W_CLSID_StdPicture            = { 0x0be35204, 0x8f91, 0x11ce, { 0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID W_CLSID_StdURLMoniker         = { 0x79eac9e0, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID W_CLSID_StdHlinkBrowseCtx     = { 0x79eac9d1, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID W_CLSID_XMLView               = { 0x48123bc4, 0x99d9, 0x11d1, { 0xa6,0xb3,0x00,0xc0,0x4f,0xd9,0x15,0x55 } };
static const GUID W_CLSID_ShellLink             = { 0x00021401, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID W_CLSID_AutoComplete          = { 0x00bb2763, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID W_CLSID_FolderShortcut        = { 0x0afaced1, 0xe828, 0x11d1, { 0x91,0x87,0xb5,0x32,0xf1,0xe9,0x57,0x5d } };
static const GUID W_CLSID_Printers              = { 0x2227a280, 0x3aea, 0x1069, { 0xa2,0xde,0x08,0x00,0x2b,0x30,0x30,0x9d } };
static const GUID W_CLSID_ShellFolderViewOC     = { 0x9ba05971, 0xf6a8, 0x11cf, { 0xa4,0x42,0x00,0xa0,0xc9,0x0a,0x8f,0x39 } };
static const GUID W_CLSID_ShellItem             = { 0x9ac9fbe1, 0xe0a2, 0x4ad6, { 0xb4,0xee,0xe2,0x12,0x01,0x3e,0xa9,0x17 } };
static const GUID W_CLSID_ExplorerBrowser       = { 0x71f96385, 0xddd6, 0x48d3, { 0xa0,0xc1,0xae,0x06,0xe8,0xb0,0x55,0xfb } };
static const GUID W_CLSID_FileOpenDialog        = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5,0xa1,0x60,0xf8,0x2a,0x20,0xae,0xf7 } };
static const GUID W_CLSID_Shell                 = { 0x13709620, 0xc279, 0x11ce, { 0xa4,0x9e,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID W_CLSID_WshShell              = { 0x72c24dd5, 0xd70a, 0x438b, { 0x8a,0x42,0x98,0x42,0x4b,0x88,0xaf,0xb8 } };
static const GUID W_CLSID_MMDeviceEnumerator    = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e } };
static const GUID W_CLSID_PropertySystem        = { 0xb8967f85, 0x58ae, 0x4f46, { 0x9f,0xb2,0x5d,0x79,0x04,0x79,0x8f,0x4b } };
static const GUID W_CLSID_InMemoryPropertyStore = { 0x9a02e012, 0x6303, 0x4e1e, { 0xb9,0xa1,0x63,0x0f,0x80,0x25,0x92,0xc5 } };
static const GUID W_CLSID_VirtualDesktopManager = { 0xaa509086, 0x5ca9, 0x4c25, { 0x8f,0x95,0x58,0x9d,0x3c,0x07,0xb4,0x8a } };
static const GUID W_CLSID_DCompManipCompositor  = { 0x79dea627, 0xa08a, 0x43ac, { 0x8e,0xf5,0x69,0x00,0xb9,0x29,0x91,0x26 } };
static const GUID W_CLSID_CUIAutomation         = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const GUID W_CLSID_CUIAutomationReg      = { 0x6e29fabf, 0x9977, 0x42d1, { 0x8d,0x0e,0xca,0x7e,0x61,0xad,0x87,0xe6 } };
static const GUID W_CLSID_SharedBitmap          = { 0x4db26476, 0x6787, 0x4046, { 0xb8,0x36,0xe8,0x41,0x2a,0x9e,0x8a,0x27 } };
static const GUID W_CLSID_WbemContext           = { 0x674b6698, 0xee92, 0x11d0, { 0xad,0x71,0x00,0xc0,0x4f,0xd8,0xfd,0xff } };
static const GUID W_CLSID_MSXML_DOM60           = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID W_CLSID_MSXML_Free60          = { 0x88d96a06, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID W_CLSID_MSXML_XMLHTTP60       = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID W_CLSID_FilterGraph           = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID W_CLSID_SystemClock           = { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID W_CLSID_VideoRenderer         = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID W_CLSID_VMR9                  = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID W_CLSID_DSFX_Echo             = { 0xef3e932c, 0xd40b, 0x4f51, { 0x8c,0xcf,0x3f,0x98,0xf1,0xb2,0x9d,0x5d } };
static const GUID W_CLSID_HTMLDocument          = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
static const GUID W_CLSID_Scriptlet             = { 0xae24fdae, 0x03c6, 0x11d1, { 0x8b,0x76,0x00,0x80,0xc7,0x44,0xf3,0x89 } };
static const GUID W_CLSID_CDocBrowsePP          = { 0x3050f3b4, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID W_CLSID_IntDitherer           = { 0x05f6fe1a, 0xecef, 0x11d0, { 0xaa,0xe7,0x00,0xc0,0x4f,0xc9,0xb3,0x04 } };
static const GUID W_CLSID_CHtmlCompCtor         = { 0x3050f4f8, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID W_CLSID_IEFrame_Internet      = { 0x871c5380, 0x42a0, 0x1069, { 0xa2,0xea,0x08,0x00,0x2b,0x30,0x30,0x9d } };
static const GUID W_CLSID_HHCtrl                = { 0x52a2aaae, 0x085d, 0x4187, { 0x97,0xea,0x8c,0x30,0xdb,0x99,0x04,0x36 } };
static const GUID W_CLSID_ADOConnection         = { 0x00000514, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID W_CLSID_SpVoice               = { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };

static unsigned probe_qi_mask(IUnknown *unk, const char *name, BOOL check_all_identity)
{
    static const IID *const iids[10] = {
        &IID_IUnknown,
        &IID_IDispatch,
        &IID_IClassFactory,
        &IID_IPersist,
        &IID_IPersistStream,
        &IID_IPersistFile,
        &IID_IOleObject,
        &IID_IMarshal,
        &W_IID_IAgileObject,
        &W_IID_Bogus,
    };
    unsigned mask = 0;
    IUnknown *canon = NULL;
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&canon) == S_OK && canon != NULL,
          "%s: canonical QI(IUnknown) failed", name);
    for (int i = 0; i < 10; i++) {
        void *p = (void *)(uintptr_t)0xCAFEBABE;
        HRESULT hr = IUnknown_QueryInterface(unk, iids[i], &p);
        if (hr == S_OK && p != NULL) {
            mask |= (1u << i);
            /* Always verify canonical IUnknown identity on IUnknown/IMarshal/IAgileObject (and all ifaces when not proxy-delegated) */
            if (check_all_identity || i == 0 || i == 7 || i == 8) {
                IUnknown *u2 = NULL;
                HRESULT hr2 = IUnknown_QueryInterface((IUnknown *)p, &IID_IUnknown, (void **)&u2);
                CHECK(hr2 == S_OK && u2 == canon, "%s: bit 0x%x IUnknown identity mismatch (%p vs %p)",
                      name, 1u << i, u2, canon);
                if (u2) IUnknown_Release(u2);
            }
            IUnknown_Release((IUnknown *)p);
        } else {
            CHECK(p == NULL, "%s: failed QI(bit 0x%x) did not zero *ppv", name, 1u << i);
        }
    }
    if (canon) IUnknown_Release(canon);
    return mask;
}

static void check_marshal_roundtrip(IUnknown *unk, const char *name, DWORD flags, BOOL expect_same_identity)
{
    IUnknown *canon = NULL;
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&canon) == S_OK && canon, "%s: canon", name);
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm, "%s: CreateStreamOnHGlobal 0x%08lx", name, (unsigned long)hr);
    if (!stm) { if (canon) IUnknown_Release(canon); return; }

    DWORD sz = 0;
    hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, unk, MSHCTX_INPROC, NULL, flags);
    CHECK(hr == S_OK && sz > 0, "%s: CoGetMarshalSizeMax 0x%08lx sz=%lu", name, (unsigned long)hr, (unsigned long)sz);

    hr = CoMarshalInterface(stm, &IID_IUnknown, unk, MSHCTX_INPROC, NULL, flags);
    CHECK(hr == S_OK, "%s: CoMarshalInterface(flags=%lu) 0x%08lx", name, (unsigned long)flags, (unsigned long)hr);

    LARGE_INTEGER z = {{ 0, 0 }};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    IUnknown *unm = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&unm);
    CHECK(hr == S_OK && unm != NULL, "%s: CoUnmarshalInterface 0x%08lx", name, (unsigned long)hr);
    if (unm) {
        IUnknown *u2 = NULL;
        CHECK(IUnknown_QueryInterface(unm, &IID_IUnknown, (void **)&u2) == S_OK && u2 != NULL,
              "%s: unmarshaled QI(IUnknown) failed", name);
        if (expect_same_identity) {
            CHECK(u2 == canon, "%s: unmarshaled canonical IUnknown mismatch (%p vs %p)", name, u2, canon);
        }
        if (u2) IUnknown_Release(u2);
        IUnknown_Release(unm);
    }
    if (flags == MSHLFLAGS_TABLESTRONG) {
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        hr = CoReleaseMarshalData(stm);
        CHECK(hr == S_OK, "%s: CoReleaseMarshalData(TABLESTRONG) 0x%08lx", name, (unsigned long)hr);
    }
    IStream_Release(stm);
    if (canon) IUnknown_Release(canon);
}

static void test_sta_suite(void)
{
    /* 1. CLSID_StdMarshal must return REGDB_E_CLASSNOTREG on Win26100 (and CLASS_E_CLASSNOTAVAILABLE from ole32!DllGetClassObject) */
    void *p = (void *)(uintptr_t)0x1234;
    HRESULT hr = CoGetClassObject(&W_CLSID_StdMarshal, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &p);
    CHECK(hr == REGDB_E_CLASSNOTREG && p == NULL, "StdMarshal CoGetClassObject expected REGDB_E_CLASSNOTREG, got 0x%08lx", (unsigned long)hr);
    p = (void *)(uintptr_t)0x1234;
    hr = CoCreateInstance(&W_CLSID_StdMarshal, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &p);
    CHECK(hr == REGDB_E_CLASSNOTREG && p == NULL, "StdMarshal CoCreateInstance expected REGDB_E_CLASSNOTREG, got 0x%08lx", (unsigned long)hr);
    {
        HMODULE hole32 = GetModuleHandleW(L"ole32.dll");
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t dgco = hole32 ? (dgco_t)(void *)GetProcAddress(hole32, "DllGetClassObject") : NULL;
        CHECK(dgco != NULL, "ole32!DllGetClassObject lookup");
        if (dgco) {
            p = (void *)(uintptr_t)0x1234;
            hr = dgco(&W_CLSID_StdMarshal, &IID_IClassFactory, &p);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && p == NULL, "ole32!DllGetClassObject(StdMarshal) expected CLASS_E_CLASSNOTAVAILABLE, got 0x%08lx", (unsigned long)hr);
        }
    }

    /* 2. Exact STA QI masks across FTM, Persist, OLE, and STA-only classes */
    static const struct { const char *name; const GUID *clsid; unsigned expected_sta; } cases[] = {
        { "InProcFreeMarshaler",   &W_CLSID_InProcFreeMarshaler,   0x181 },
        { "DfMarshal",             &W_CLSID_DfMarshal,             0x085 },
        { "Picture_Dib",           &W_CLSID_Picture_Dib,           0x0c9 },
        { "Picture_Metafile",      &W_CLSID_Picture_Metafile,      0x0c9 },
        { "RecordInfo",            &W_CLSID_RecordInfo,            0x081 },
        { "StdFont",               &W_CLSID_StdFont,               0x01b },
        { "StdPicture",            &W_CLSID_StdPicture,            0x093 },
        { "StdURLMoniker",         &W_CLSID_StdURLMoniker,         0x099 },
        { "StdHlinkBrowseCtx",     &W_CLSID_StdHlinkBrowseCtx,     0x089 },
        { "XMLView",               &W_CLSID_XMLView,               0x04b },
        { "ShellLink",             &W_CLSID_ShellLink,             0x0b9 },
        { "AutoComplete",          &W_CLSID_AutoComplete,          0x003 },
        { "FolderShortcut",        &W_CLSID_FolderShortcut,        0x039 },
        { "Printers",              &W_CLSID_Printers,              0x001 },
        { "ShellFolderViewOC",     &W_CLSID_ShellFolderViewOC,     0x04b },
        { "ShellItem",             &W_CLSID_ShellItem,             0x099 },
        { "ExplorerBrowser",       &W_CLSID_ExplorerBrowser,       0x009 },
        { "MMDeviceEnumerator",    &W_CLSID_MMDeviceEnumerator,    0x081 },
        { "PropertySystem",        &W_CLSID_PropertySystem,        0x081 },
        { "InMemoryPropertyStore", &W_CLSID_InMemoryPropertyStore, 0x191 },
        { "VirtualDesktopManager", &W_CLSID_VirtualDesktopManager, 0x181 },
        { "DCompManipCompositor",  &W_CLSID_DCompManipCompositor,  0x181 },
        { "CUIAutomation",         &W_CLSID_CUIAutomation,         0x081 },
        { "CUIAutomationReg",      &W_CLSID_CUIAutomationReg,      0x081 },
        { "SharedBitmap",          &W_CLSID_SharedBitmap,          0x081 },
        { "WbemContext",           &W_CLSID_WbemContext,           0x081 },
        { "MSXML_DOM60",           &W_CLSID_MSXML_DOM60,           0x193 },
        { "MSXML_Free60",          &W_CLSID_MSXML_Free60,          0x193 },
        { "MSXML_XMLHTTP60",       &W_CLSID_MSXML_XMLHTTP60,       0x003 },
        { "FilterGraph",           &W_CLSID_FilterGraph,           0x099 },
        { "SystemClock",           &W_CLSID_SystemClock,           0x009 },
        { "VideoRenderer",         &W_CLSID_VideoRenderer,         0x009 },
        { "VMR9",                  &W_CLSID_VMR9,                  0x019 },
        { "DSFX_Echo",             &W_CLSID_DSFX_Echo,             0x019 },
        { "HTMLDocument",          &W_CLSID_HTMLDocument,          0x06b },
        { "Scriptlet",             &W_CLSID_Scriptlet,             0x043 },
        { "CDocBrowsePP",          &W_CLSID_CDocBrowsePP,          0x003 },
        { "IntDitherer",           &W_CLSID_IntDitherer,           0x001 },
        { "CHtmlCompCtor",         &W_CLSID_CHtmlCompCtor,         0x005 },
        { "IEFrame_Internet",      &W_CLSID_IEFrame_Internet,      0x009 },
        { "HHCtrl",                &W_CLSID_HHCtrl,                0x04b },
        { "ADOConnection",         &W_CLSID_ADOConnection,         0x083 },
        { "SpVoice",               &W_CLSID_SpVoice,               0x083 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        IUnknown *unk = NULL;
        hr = CoCreateInstance(cases[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "STA CoCreateInstance(%s) failed: 0x%08lx", cases[i].name, (unsigned long)hr);
        if (!unk) continue;
        unsigned got = probe_qi_mask(unk, cases[i].name, TRUE);
        CHECK(got == cases[i].expected_sta, "STA %s: qi=0x%03x, expected 0x%03x", cases[i].name, got, cases[i].expected_sta);
        IUnknown_Release(unk);
    }

    /* 3. FTM marshal roundtrips + IMarshal2 + NULL/bad-pointer probing */
    static const struct { const char *name; const GUID *clsid; } marshal_cases[] = {
        { "MMDeviceEnumerator",    &W_CLSID_MMDeviceEnumerator },
        { "InMemoryPropertyStore", &W_CLSID_InMemoryPropertyStore },
        { "MSXML_Free60",          &W_CLSID_MSXML_Free60 },
        { "DfMarshal",             &W_CLSID_DfMarshal },
    };
    for (size_t i = 0; i < sizeof(marshal_cases) / sizeof(marshal_cases[0]); i++) {
        IUnknown *unk = NULL;
        hr = CoCreateInstance(marshal_cases[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk, "marshal create %s", marshal_cases[i].name);
        if (!unk) continue;
        check_marshal_roundtrip(unk, marshal_cases[i].name, MSHLFLAGS_NORMAL, TRUE);
        check_marshal_roundtrip(unk, marshal_cases[i].name, MSHLFLAGS_TABLESTRONG, TRUE);
        IMarshal *m = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IMarshal, (void **)&m) == S_OK && m, "%s: QI IMarshal", marshal_cases[i].name);
        if (m) {
            CHECK(IMarshal_QueryInterface(m, &IID_IUnknown, NULL) == E_POINTER, "%s: IMarshal QI(NULL)", marshal_cases[i].name);
            CHECK(IMarshal_QueryInterface(m, &IID_IUnknown, (void **)(uintptr_t)0x1000) == E_POINTER, "%s: IMarshal QI(bad)", marshal_cases[i].name);
            IMarshal_Release(m);
        }
        IUnknown_Release(unk);
    }

    /* 4. Picture_Dib / Picture_Metafile still support CoCreateInstance(..., IID_IPicture) + bad REFIID probe */
    IPicture *pic = NULL;
    hr = CoCreateInstance(&W_CLSID_Picture_Dib, NULL, CLSCTX_INPROC_SERVER, &IID_IPicture, (void **)&pic);
    CHECK(hr == S_OK && pic != NULL, "Picture_Dib CoCreateInstance(IID_IPicture) 0x%08lx", (unsigned long)hr);
    if (pic) IPicture_Release(pic);
    {
        IClassFactory *cf_pic = NULL;
        hr = CoGetClassObject(&W_CLSID_Picture_Dib, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf_pic);
        CHECK(hr == S_OK && cf_pic != NULL, "Picture_Dib CoGetClassObject 0x%08lx", (unsigned long)hr);
        if (cf_pic) {
            void *bad_out = (void *)(uintptr_t)0xCAFE;
            hr = IClassFactory_CreateInstance(cf_pic, NULL, (REFIID)(uintptr_t)0x1000, &bad_out);
            CHECK(FAILED(hr) && bad_out == NULL, "Picture_Dib CF::CreateInstance(bad REFIID) expected failure & NULL, got 0x%08lx/%p",
                  (unsigned long)hr, bad_out);
            IClassFactory_Release(cf_pic);
        }
    }

    /* 5. DSFX_Echo IPersistStream::GetClassID */
    IPersistStream *ps = NULL;
    hr = CoCreateInstance(&W_CLSID_DSFX_Echo, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "DSFX_Echo CoCreateInstance(IPersistStream) 0x%08lx", (unsigned long)hr);
    if (ps) {
        CLSID cid = { 0 };
        CHECK(IPersistStream_GetClassID(ps, &cid) == S_OK && IsEqualGUID(&cid, &W_CLSID_DSFX_Echo), "DSFX_Echo GetClassID");
        CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER, "DSFX_Echo GetClassID(NULL)");
        IPersistStream_Release(ps);
    }
}

static DWORD WINAPI mta_thread_proc(void *param)
{
    (void)param;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "MTA CoInitializeEx failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    /* STA-only classes activated from MTA expose standard-marshaler proxy (+0x080 IMarshal) */
    static const struct { const char *name; const GUID *clsid; unsigned expected_mta; } mta_cases[] = {
        { "FileOpenDialog",    &W_CLSID_FileOpenDialog,    0x081 },
        { "Shell",             &W_CLSID_Shell,             0x083 },
        { "WshShell",          &W_CLSID_WshShell,          0x083 },
        { "MSXML_XMLHTTP60",   &W_CLSID_MSXML_XMLHTTP60,   0x083 },
        { "HTMLDocument",      &W_CLSID_HTMLDocument,      0x0eb },
        { "HHCtrl",            &W_CLSID_HHCtrl,            0x0cb },
        { "AutoComplete",      &W_CLSID_AutoComplete,      0x083 },
        { "ShellFolderViewOC", &W_CLSID_ShellFolderViewOC, 0x0cb },
        { "ExplorerBrowser",   &W_CLSID_ExplorerBrowser,   0x089 },
        { "XMLView",           &W_CLSID_XMLView,           0x0cb },
        { "FolderShortcut",    &W_CLSID_FolderShortcut,    0x0b9 },
        { "Printers",          &W_CLSID_Printers,          0x081 },
        /* Both-threaded / FTM classes keep exact same mask in MTA */
        { "StdFont",               &W_CLSID_StdFont,               0x01b },
        { "StdPicture",            &W_CLSID_StdPicture,            0x093 },
        { "StdURLMoniker",         &W_CLSID_StdURLMoniker,         0x099 },
        { "StdHlinkBrowseCtx",     &W_CLSID_StdHlinkBrowseCtx,     0x089 },
        { "VMR9",                  &W_CLSID_VMR9,                  0x019 },
        { "VideoRenderer",         &W_CLSID_VideoRenderer,         0x009 },
        { "InProcFreeMarshaler",   &W_CLSID_InProcFreeMarshaler,   0x181 },
        { "InMemoryPropertyStore", &W_CLSID_InMemoryPropertyStore, 0x191 },
        { "MSXML_DOM60",           &W_CLSID_MSXML_DOM60,           0x193 },
        { "MMDeviceEnumerator",    &W_CLSID_MMDeviceEnumerator,    0x081 },
        { "FilterGraph",           &W_CLSID_FilterGraph,           0x099 },
        { "DSFX_Echo",             &W_CLSID_DSFX_Echo,             0x019 },
    };

    for (size_t i = 0; i < sizeof(mta_cases) / sizeof(mta_cases[0]); i++) {
        IUnknown *unk = NULL;
        hr = CoCreateInstance(mta_cases[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "MTA CoCreateInstance(%s) failed: 0x%08lx", mta_cases[i].name, (unsigned long)hr);
        if (!unk) continue;
        unsigned got = probe_qi_mask(unk, mta_cases[i].name, FALSE);
        CHECK(got == mta_cases[i].expected_mta, "MTA %s: qi=0x%03x, expected 0x%03x",
              mta_cases[i].name, got, mta_cases[i].expected_mta);
        IUnknown_Release(unk);
    }

    /* STA-in-MTA proxy exposes IClientSecurity + IMultiQI and marshals/unmarshals cleanly (both IUnknown & IDispatch!) */
    IUnknown *html_mta = NULL;
    hr = CoCreateInstance(&W_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&html_mta);
    CHECK(hr == S_OK && html_mta != NULL, "MTA HTMLDocument create");
    if (html_mta) {
        IClientSecurity *cs = NULL;
        CHECK(IUnknown_QueryInterface(html_mta, &IID_IClientSecurity, (void **)&cs) == S_OK && cs, "MTA proxy QI IClientSecurity");
        if (cs) IClientSecurity_Release(cs);
        IMultiQI *mqi = NULL;
        CHECK(IUnknown_QueryInterface(html_mta, &IID_IMultiQI, (void **)&mqi) == S_OK && mqi, "MTA proxy QI IMultiQI");
        if (mqi) IMultiQI_Release(mqi);
        check_marshal_roundtrip(html_mta, "MTA_HTMLDocument", MSHLFLAGS_NORMAL, FALSE);

        /* Re-marshal IID_IDispatch on STA-in-MTA proxy and invoke GetTypeInfoCount on unmarshaled proxy */
        IStream *dstm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &dstm) == S_OK && dstm, "MTA_HTMLDocument IDispatch stream");
        if (dstm) {
            hr = CoMarshalInterface(dstm, &IID_IDispatch, html_mta, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == S_OK, "MTA_HTMLDocument CoMarshalInterface(IDispatch) 0x%08lx", (unsigned long)hr);
            LARGE_INTEGER z = {{ 0, 0 }};
            IStream_Seek(dstm, z, STREAM_SEEK_SET, NULL);
            IDispatch *udisp = NULL;
            hr = CoUnmarshalInterface(dstm, &IID_IDispatch, (void **)&udisp);
            CHECK(hr == S_OK && udisp != NULL, "MTA_HTMLDocument CoUnmarshalInterface(IDispatch) 0x%08lx", (unsigned long)hr);
            if (udisp) {
                UINT tic = 99;
                hr = IDispatch_GetTypeInfoCount(udisp, &tic);
                CHECK(hr == S_OK, "MTA_HTMLDocument unmarshaled IDispatch::GetTypeInfoCount 0x%08lx", (unsigned long)hr);
                IDispatch_Release(udisp);
            }
            IStream_Release(dstm);
        }
        IUnknown_Release(html_mta);
    }

    /* Requesting IID_IDispatch directly on STA-only class from MTA still returns working IDispatch */
    IDispatch *disp = NULL;
    hr = CoCreateInstance(&W_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "MTA CoCreateInstance(HTMLDocument, IDispatch) 0x%08lx", (unsigned long)hr);
    if (disp) {
        UINT tic = 99;
        CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK, "MTA HTMLDocument IDispatch::GetTypeInfoCount");
        IDispatch_Release(disp);
    }

    /* CoCreateInstanceEx from MTA wraps IID_IUnknown / IID_IMarshal */
    MULTI_QI mqi_arr[2];
    memset(mqi_arr, 0, sizeof(mqi_arr));
    mqi_arr[0].pIID = &IID_IUnknown;
    mqi_arr[1].pIID = &IID_IMarshal;
    hr = CoCreateInstanceEx(&W_CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, NULL, 2, mqi_arr);
    CHECK(hr == S_OK && mqi_arr[0].hr == S_OK && mqi_arr[0].pItf &&
          mqi_arr[1].hr == S_OK && mqi_arr[1].pItf,
          "MTA CoCreateInstanceEx(FileOpenDialog) hr=0x%08lx [0]=0x%08lx [1]=0x%08lx",
          (unsigned long)hr, (unsigned long)mqi_arr[0].hr, (unsigned long)mqi_arr[1].hr);
    if (mqi_arr[0].pItf) IUnknown_Release(mqi_arr[0].pItf);
    if (mqi_arr[1].pItf) IUnknown_Release(mqi_arr[1].pItf);

    CoUninitialize();
    return 0;
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "STA CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    test_sta_suite();

    HANDLE th = CreateThread(NULL, 0, mta_thread_proc, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(mta) failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "MTA thread wait failed");
        CloseHandle(th);
    }

    CoUninitialize();

    if (g_failures == 0) {
        printf("WAVE_864 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_864 FAILED (%d failures)\n", g_failures);
    return 1;
}

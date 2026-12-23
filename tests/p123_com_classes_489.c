/*
 * Topic 489 unit test: all 29 remaining non-WinRT P1/P2/P3 COM classes across 11 DLLs:
 *   ddrawex (1), winhttp (1), dpnet (1), msxml (1), msi (4), activeds (3),
 *   adsldp (3), ole32 (5), oleaut32 (6), comsvcs (3), packager (1).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* Bogus GUIDs */
DEF_GUID(IID_Bogus_,    0xDEAD0489, 0xBEEF, 0x4890, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
DEF_GUID(CLSID_Bogus_,  0xDEAD0489, 0xCAFE, 0x4890, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22);

/* All 29 CLSIDs */
DEF_GUID(CLSID_DirectDrawFactory_,          0x4FD2A832, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEF_GUID(CLSID_WinHttpRequest_,             0x2087C2F4, 0x2CEF, 0x4953, 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95);
DEF_GUID(CLSID_DirectPlay8ThreadPool_,      0xFC47060E, 0x6153, 0x4B34, 0xB9, 0x75, 0x8E, 0x41, 0x21, 0xEB, 0x7F, 0x3C);
DEF_GUID(CLSID_XMLDocument_,                0xCFC399AF, 0xD876, 0x11D0, 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
DEF_GUID(CLSID_MsiInstaller_,               0x000C1090, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_MsiServer_,                  0x000C101C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_MsiServerMessage_,           0x000C101D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_MsiServerX3_,                0x000C1094, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_DNWithBinary_,               0x7E99C0A3, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(CLSID_DNWithString_,               0x334857CC, 0xF934, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(CLSID_Pathname_,                   0x080D0D78, 0xF421, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
DEF_GUID(CLSID_ADSystemInfo_,               0x50B6327F, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
DEF_GUID(CLSID_ADs_,                        0x228D9A82, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);
DEF_GUID(CLSID_LDAP_,                       0x228D9A81, 0xC302, 0x11CF, 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91);
DEF_GUID(CLSID_DfMarshal_,                  0x0000030B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_PackagerMoniker_,            0x00000308, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_Picture_Dib_,                0x00000316, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_Picture_Metafile_,           0x00000315, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_StdOleLink_,                 0x00000300, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_RecordInfo_,                 0x0000002F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_OldFont_,                    0x46763EE0, 0xCAB2, 0x11CE, 0x8C, 0x20, 0x00, 0xAA, 0x00, 0x51, 0xE5, 0xD4);
DEF_GUID(CLSID_PSEnumVariant_,              0x00020421, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_PSTypeComp_,                 0x00020425, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_PSTypeInfo_,                 0x00020422, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_PSTypeLib_,                  0x00020423, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_DispenserManager_,           0xECABB0C0, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
DEF_GUID(CLSID_NewMoniker_,                 0xECABAFC6, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);
DEF_GUID(CLSID_SharedPropertyGroupManager_, 0x2A005C11, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(CLSID_Package_,                    0xF20DA720, 0xC02F, 0x11CE, 0x92, 0x7B, 0x08, 0x00, 0x09, 0x5A, 0xE3, 0x40);

/* Interface IIDs */
DEF_GUID(IID_IDirectDrawFactory_,           0x4FD2A833, 0x86C8, 0x11D0, 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D);
DEF_GUID(IID_IWinHttpRequest_,              0x016FE2EC, 0xB2C8, 0x45F8, 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B);
DEF_GUID(IID_IDirectPlay8ThreadPool_,       0x0D22EE73, 0x4A46, 0x4A0D, 0x89, 0xB2, 0x04, 0x5B, 0x4D, 0x66, 0x64, 0x25);
DEF_GUID(IID_IXMLDocument_,                 0xF52E2B61, 0x18A1, 0x11D1, 0xB1, 0x05, 0x00, 0x80, 0x5F, 0x49, 0x91, 0x6B);
DEF_GUID(IID_IXMLElement_,                  0x3F7F31AC, 0xE15F, 0x11D0, 0x9C, 0x25, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E);
DEF_GUID(IID_IPersistStreamInit_,           0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
DEF_GUID(IID_IMsiServer_,                   0x000C101C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IMsiMessage_,                  0x000C101D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(IID_IADsDNWithBinary_,             0x7E99C0A2, 0xF935, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(IID_IADsDNWithString_,             0x370DF02E, 0xF934, 0x11D2, 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1);
DEF_GUID(IID_IADsPathname_,                 0xD592AED4, 0xF420, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
DEF_GUID(IID_IADsADSystemInfo_,             0x5BB11929, 0xAFD1, 0x11D2, 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E);
DEF_GUID(IID_IADsOpenDSObject_,             0xDDF2891E, 0x0F9C, 0x11D0, 0x8A, 0xD4, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03);
DEF_GUID(IID_IFont_,                        0xBEF6E002, 0xA874, 0x101A, 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
DEF_GUID(IID_IPicture_,                     0x7BF80980, 0xBF32, 0x101A, 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
DEF_GUID(IID_IPSFactoryBuffer_,             0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
DEF_GUID(IID_IDispenserManager_,            0x5CB31E10, 0x2B5F, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
DEF_GUID(IID_IHolder_,                      0xBF6A1850, 0x2B45, 0x11CF, 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25);
DEF_GUID(IID_ISharedProperty_,              0x2A005C01, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(IID_ISharedPropertyGroup_,         0x2A005C07, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);
DEF_GUID(IID_ISharedPropertyGroupManager_,  0x2A005C0D, 0xA5DE, 0x11CF, 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64);

/* ---- Minimal C vtables for custom interfaces ---- */

typedef struct IDirectDrawFactory_C IDirectDrawFactory_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectDrawFactory_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectDrawFactory_C *);
    ULONG   (WINAPI *Release)(IDirectDrawFactory_C *);
    HRESULT (WINAPI *CreateDirectDraw)(IDirectDrawFactory_C *, GUID *, HWND, DWORD, DWORD, IUnknown *, void **);
    HRESULT (WINAPI *DirectDrawEnumerate)(IDirectDrawFactory_C *, void *, void *);
} IDirectDrawFactory_Vtbl;
struct IDirectDrawFactory_C { const IDirectDrawFactory_Vtbl *lpVtbl; };

typedef struct IWinHttpRequest_C IWinHttpRequest_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWinHttpRequest_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWinHttpRequest_C *);
    ULONG   (WINAPI *Release)(IWinHttpRequest_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWinHttpRequest_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWinHttpRequest_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWinHttpRequest_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWinHttpRequest_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *SetProxy)(IWinHttpRequest_C *, LONG, VARIANT, VARIANT);
    HRESULT (WINAPI *SetCredentials)(IWinHttpRequest_C *, BSTR, BSTR, LONG);
    HRESULT (WINAPI *Open)(IWinHttpRequest_C *, BSTR, BSTR, VARIANT);
    HRESULT (WINAPI *SetRequestHeader)(IWinHttpRequest_C *, BSTR, BSTR);
    HRESULT (WINAPI *GetResponseHeader)(IWinHttpRequest_C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *Send)(IWinHttpRequest_C *, VARIANT);
    HRESULT (WINAPI *get_Status)(IWinHttpRequest_C *, LONG *);
    HRESULT (WINAPI *get_StatusText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseBody)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_ResponseStream)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_Option)(IWinHttpRequest_C *, LONG, VARIANT *);
    HRESULT (WINAPI *put_Option)(IWinHttpRequest_C *, LONG, VARIANT);
    HRESULT (WINAPI *WaitForResponse)(IWinHttpRequest_C *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *Abort)(IWinHttpRequest_C *);
    HRESULT (WINAPI *SetTimeouts)(IWinHttpRequest_C *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetClientCertificate)(IWinHttpRequest_C *, BSTR);
    HRESULT (WINAPI *SetAutoLogonPolicy)(IWinHttpRequest_C *, LONG);
} IWinHttpRequest_Vtbl;
struct IWinHttpRequest_C { const IWinHttpRequest_Vtbl *lpVtbl; };

typedef struct IDirectPlay8ThreadPool_C IDirectPlay8ThreadPool_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectPlay8ThreadPool_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectPlay8ThreadPool_C *);
    ULONG   (WINAPI *Release)(IDirectPlay8ThreadPool_C *);
    HRESULT (WINAPI *Initialize)(IDirectPlay8ThreadPool_C *, void *, void *, DWORD);
    HRESULT (WINAPI *Close)(IDirectPlay8ThreadPool_C *, DWORD);
    HRESULT (WINAPI *GetThreadCount)(IDirectPlay8ThreadPool_C *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *SetThreadCount)(IDirectPlay8ThreadPool_C *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *DoWork)(IDirectPlay8ThreadPool_C *, DWORD, DWORD);
} IDirectPlay8ThreadPool_Vtbl;
struct IDirectPlay8ThreadPool_C { const IDirectPlay8ThreadPool_Vtbl *lpVtbl; };

typedef struct IXMLElementCollection_C IXMLElementCollection_C;
typedef struct IXMLElement_C IXMLElement_C;
typedef struct IXMLDocument_C IXMLDocument_C;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElementCollection_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElementCollection_C *);
    ULONG   (WINAPI *Release)(IXMLElementCollection_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElementCollection_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElementCollection_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElementCollection_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElementCollection_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_length)(IXMLElementCollection_C *, LONG);
    HRESULT (WINAPI *get_length)(IXMLElementCollection_C *, LONG *);
    HRESULT (WINAPI *get__newEnum)(IXMLElementCollection_C *, IUnknown **);
    HRESULT (WINAPI *item)(IXMLElementCollection_C *, VARIANT, VARIANT, IDispatch **);
} IXMLElementCollection_Vtbl;
struct IXMLElementCollection_C { const IXMLElementCollection_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLElement_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLElement_C *);
    ULONG   (WINAPI *Release)(IXMLElement_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLElement_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLElement_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLElement_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLElement_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXMLElement_C *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *get_parent)(IXMLElement_C *, IXMLElement_C **);
    HRESULT (WINAPI *setAttribute)(IXMLElement_C *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXMLElement_C *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *get_children)(IXMLElement_C *, IXMLElementCollection_C **);
    HRESULT (WINAPI *get_type)(IXMLElement_C *, LONG *);
    HRESULT (WINAPI *get_text)(IXMLElement_C *, BSTR *);
    HRESULT (WINAPI *put_text)(IXMLElement_C *, BSTR);
    HRESULT (WINAPI *addChild)(IXMLElement_C *, IXMLElement_C *, LONG, LONG);
    HRESULT (WINAPI *removeChild)(IXMLElement_C *, IXMLElement_C *);
} IXMLElement_Vtbl;
struct IXMLElement_C { const IXMLElement_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLDocument_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLDocument_C *);
    ULONG   (WINAPI *Release)(IXMLDocument_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLDocument_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLDocument_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLDocument_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLDocument_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXMLDocument_C *, IXMLElement_C **);
    HRESULT (WINAPI *get_fileSize)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_fileModifiedDate)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_fileUpdatedDate)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_URL)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *put_URL)(IXMLDocument_C *, BSTR);
    HRESULT (WINAPI *get_mimeType)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_readyState)(IXMLDocument_C *, LONG *);
    HRESULT (WINAPI *get_charset)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *put_charset)(IXMLDocument_C *, BSTR);
    HRESULT (WINAPI *get_version)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_doctype)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *get_dtdURL)(IXMLDocument_C *, BSTR *);
    HRESULT (WINAPI *createElement)(IXMLDocument_C *, VARIANT, VARIANT, IXMLElement_C **);
} IXMLDocument_Vtbl;
struct IXMLDocument_C { const IXMLDocument_Vtbl *lpVtbl; };

typedef struct IADsDNWithBinary_C IADsDNWithBinary_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsDNWithBinary_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsDNWithBinary_C *);
    ULONG   (WINAPI *Release)(IADsDNWithBinary_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsDNWithBinary_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsDNWithBinary_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsDNWithBinary_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsDNWithBinary_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_BinaryValue)(IADsDNWithBinary_C *, VARIANT *);
    HRESULT (WINAPI *put_BinaryValue)(IADsDNWithBinary_C *, VARIANT);
    HRESULT (WINAPI *get_DNString)(IADsDNWithBinary_C *, BSTR *);
    HRESULT (WINAPI *put_DNString)(IADsDNWithBinary_C *, BSTR);
} IADsDNWithBinary_Vtbl;
struct IADsDNWithBinary_C { const IADsDNWithBinary_Vtbl *lpVtbl; };

typedef struct IADsDNWithString_C IADsDNWithString_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsDNWithString_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsDNWithString_C *);
    ULONG   (WINAPI *Release)(IADsDNWithString_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsDNWithString_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsDNWithString_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsDNWithString_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsDNWithString_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_StringValue)(IADsDNWithString_C *, BSTR *);
    HRESULT (WINAPI *put_StringValue)(IADsDNWithString_C *, BSTR);
    HRESULT (WINAPI *get_DNString)(IADsDNWithString_C *, BSTR *);
    HRESULT (WINAPI *put_DNString)(IADsDNWithString_C *, BSTR);
} IADsDNWithString_Vtbl;
struct IADsDNWithString_C { const IADsDNWithString_Vtbl *lpVtbl; };

typedef struct IADsPathname_C IADsPathname_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsPathname_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsPathname_C *);
    ULONG   (WINAPI *Release)(IADsPathname_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsPathname_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsPathname_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsPathname_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsPathname_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Set)(IADsPathname_C *, BSTR, LONG);
    HRESULT (WINAPI *SetDisplayType)(IADsPathname_C *, LONG);
    HRESULT (WINAPI *Retrieve)(IADsPathname_C *, LONG, BSTR *);
    HRESULT (WINAPI *GetNumElements)(IADsPathname_C *, LONG *);
    HRESULT (WINAPI *GetElement)(IADsPathname_C *, LONG, BSTR *);
    HRESULT (WINAPI *AddLeafElement)(IADsPathname_C *, BSTR);
    HRESULT (WINAPI *RemoveLeafElement)(IADsPathname_C *);
    HRESULT (WINAPI *CopyPath)(IADsPathname_C *, IDispatch **);
    HRESULT (WINAPI *GetEscapedElement)(IADsPathname_C *, LONG, BSTR, BSTR *);
    HRESULT (WINAPI *get_EscapedMode)(IADsPathname_C *, LONG *);
    HRESULT (WINAPI *put_EscapedMode)(IADsPathname_C *, LONG);
} IADsPathname_Vtbl;
struct IADsPathname_C { const IADsPathname_Vtbl *lpVtbl; };

typedef struct IADsADSystemInfo_C IADsADSystemInfo_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsADSystemInfo_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsADSystemInfo_C *);
    ULONG   (WINAPI *Release)(IADsADSystemInfo_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsADSystemInfo_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsADSystemInfo_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsADSystemInfo_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsADSystemInfo_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_SiteName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_DomainShortName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_DomainDNSName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_ForestDNSName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_PDCRoleOwner)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_SchemaRoleOwner)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *get_IsNativeMode)(IADsADSystemInfo_C *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetAnyDCName)(IADsADSystemInfo_C *, BSTR *);
    HRESULT (WINAPI *GetDCSiteName)(IADsADSystemInfo_C *, BSTR, BSTR *);
    HRESULT (WINAPI *RefreshSchemaCache)(IADsADSystemInfo_C *);
    HRESULT (WINAPI *GetTrees)(IADsADSystemInfo_C *, VARIANT *);
} IADsADSystemInfo_Vtbl;
struct IADsADSystemInfo_C { const IADsADSystemInfo_Vtbl *lpVtbl; };

typedef struct ISharedProperty_C ISharedProperty_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedProperty_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedProperty_C *);
    ULONG   (WINAPI *Release)(ISharedProperty_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedProperty_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedProperty_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedProperty_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedProperty_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(ISharedProperty_C *, VARIANT *);
    HRESULT (WINAPI *put_Value)(ISharedProperty_C *, VARIANT);
} ISharedProperty_Vtbl;
struct ISharedProperty_C { const ISharedProperty_Vtbl *lpVtbl; };

typedef struct ISharedPropertyGroup_C ISharedPropertyGroup_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedPropertyGroup_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropertyGroup_C *);
    ULONG   (WINAPI *Release)(ISharedPropertyGroup_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropertyGroup_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropertyGroup_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropertyGroup_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropertyGroup_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyByPosition)(ISharedPropertyGroup_C *, int, VARIANT_BOOL *, ISharedProperty_C **);
    HRESULT (WINAPI *get_PropertyByPosition)(ISharedPropertyGroup_C *, int, ISharedProperty_C **);
    HRESULT (WINAPI *CreateProperty)(ISharedPropertyGroup_C *, BSTR, VARIANT_BOOL *, ISharedProperty_C **);
    HRESULT (WINAPI *get_Property)(ISharedPropertyGroup_C *, BSTR, ISharedProperty_C **);
} ISharedPropertyGroup_Vtbl;
struct ISharedPropertyGroup_C { const ISharedPropertyGroup_Vtbl *lpVtbl; };

typedef struct ISharedPropertyGroupManager_C ISharedPropertyGroupManager_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISharedPropertyGroupManager_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropertyGroupManager_C *);
    ULONG   (WINAPI *Release)(ISharedPropertyGroupManager_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropertyGroupManager_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropertyGroupManager_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropertyGroupManager_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropertyGroupManager_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyGroup)(ISharedPropertyGroupManager_C *, BSTR, LONG *, LONG *, VARIANT_BOOL *, ISharedPropertyGroup_C **);
    HRESULT (WINAPI *get_Group)(ISharedPropertyGroupManager_C *, BSTR, ISharedPropertyGroup_C **);
    HRESULT (WINAPI *get__NewEnum)(ISharedPropertyGroupManager_C *, IUnknown **);
} ISharedPropertyGroupManager_Vtbl;
struct ISharedPropertyGroupManager_C { const ISharedPropertyGroupManager_Vtbl *lpVtbl; };

typedef struct IHolder_C IHolder_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHolder_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IHolder_C *);
    ULONG   (WINAPI *Release)(IHolder_C *);
    HRESULT (WINAPI *AllocResource)(IHolder_C *, DWORD_PTR, DWORD_PTR *);
    HRESULT (WINAPI *FreeResource)(IHolder_C *, DWORD_PTR);
    HRESULT (WINAPI *TrackResource)(IHolder_C *, DWORD_PTR);
    HRESULT (WINAPI *TrackResourceS)(IHolder_C *, LPOLESTR);
    HRESULT (WINAPI *UntrackResource)(IHolder_C *, DWORD_PTR, BOOL);
    HRESULT (WINAPI *UntrackResourceS)(IHolder_C *, LPOLESTR, BOOL);
    HRESULT (WINAPI *Close)(IHolder_C *);
    HRESULT (WINAPI *RequestDestroyResource)(IHolder_C *, DWORD_PTR);
} IHolder_Vtbl;
struct IHolder_C { const IHolder_Vtbl *lpVtbl; };

typedef struct IDispenserDriver_C IDispenserDriver_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispenserDriver_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispenserDriver_C *);
    ULONG   (WINAPI *Release)(IDispenserDriver_C *);
    HRESULT (WINAPI *CreateResource)(IDispenserDriver_C *, DWORD_PTR, DWORD_PTR *, LONG *);
    HRESULT (WINAPI *RateResource)(IDispenserDriver_C *, DWORD_PTR, DWORD_PTR, BOOL, DWORD *);
    HRESULT (WINAPI *EnlistResource)(IDispenserDriver_C *, DWORD_PTR, DWORD_PTR);
    HRESULT (WINAPI *ResetResource)(IDispenserDriver_C *, DWORD_PTR);
    HRESULT (WINAPI *DestroyResource)(IDispenserDriver_C *, DWORD_PTR);
    HRESULT (WINAPI *DestroyResourceS)(IDispenserDriver_C *, LPOLESTR);
} IDispenserDriver_Vtbl;
struct IDispenserDriver_C { const IDispenserDriver_Vtbl *lpVtbl; LONG refs; DWORD_PTR next_id; int destroyed; };

typedef struct IDispenserManager_C IDispenserManager_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispenserManager_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispenserManager_C *);
    ULONG   (WINAPI *Release)(IDispenserManager_C *);
    HRESULT (WINAPI *RegisterDispenser)(IDispenserManager_C *, IDispenserDriver_C *, LPCOLESTR, IHolder_C **);
    HRESULT (WINAPI *GetContext)(IDispenserManager_C *, DWORD_PTR *, DWORD_PTR *);
} IDispenserManager_Vtbl;
struct IDispenserManager_C { const IDispenserManager_Vtbl *lpVtbl; };

/* ---- Mock IDispenserDriver for DispenserManager test ---- */
static HRESULT WINAPI mock_drv_QI(IDispenserDriver_C *s, REFIID riid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { s->refs++; *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_drv_AddRef(IDispenserDriver_C *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mock_drv_Release(IDispenserDriver_C *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mock_drv_Create(IDispenserDriver_C *s, DWORD_PTR t, DWORD_PTR *r, LONG *d) {
    (void)t; *r = ++s->next_id; if (d) *d = 60; return S_OK;
}
static HRESULT WINAPI mock_drv_Rate(IDispenserDriver_C *s, DWORD_PTR t, DWORD_PTR r, BOOL req, DWORD *rat) {
    (void)s; (void)t; (void)r; (void)req; if (rat) *rat = 100; return S_OK;
}
static HRESULT WINAPI mock_drv_Enlist(IDispenserDriver_C *s, DWORD_PTR r, DWORD_PTR tr) { (void)s; (void)r; (void)tr; return S_OK; }
static HRESULT WINAPI mock_drv_Reset(IDispenserDriver_C *s, DWORD_PTR r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI mock_drv_Destroy(IDispenserDriver_C *s, DWORD_PTR r) { (void)r; s->destroyed++; return S_OK; }
static HRESULT WINAPI mock_drv_DestroyS(IDispenserDriver_C *s, LPOLESTR r) { (void)r; s->destroyed++; return S_OK; }
static const IDispenserDriver_Vtbl kMockDrvVtbl = {
    mock_drv_QI, mock_drv_AddRef, mock_drv_Release,
    mock_drv_Create, mock_drv_Rate, mock_drv_Enlist, mock_drv_Reset, mock_drv_Destroy, mock_drv_DestroyS
};

/* ---- Helper: canonical IUnknown identity check ---- */
static void check_canonical_identity(IUnknown *a, IUnknown *b)
{
    IUnknown *ua = NULL, *ub = NULL;
    CHECK(IUnknown_QueryInterface(a, &IID_IUnknown, (void **)&ua) == S_OK);
    CHECK(IUnknown_QueryInterface(b, &IID_IUnknown, (void **)&ub) == S_OK);
    CHECK(ua != NULL && ua == ub);
    if (ua) IUnknown_Release(ua);
    if (ub) IUnknown_Release(ub);
}

/* ---- Local HTTP loopback server for WinHttpRequest end-to-end test ---- */
struct HttpSrvCtx {
    SOCKET listen_sock;
    int port;
    HANDLE ready_ev;
};

static DWORD WINAPI http_server_thread(LPVOID param)
{
    struct HttpSrvCtx *ctx = (struct HttpSrvCtx *)param;
    SetEvent(ctx->ready_ev);
    SOCKET c = accept(ctx->listen_sock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char buf[2048];
        int n = recv(c, buf, (int)sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            const char *resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "X-Test: Titania489\r\n"
                "Content-Length: 11\r\n"
                "Connection: close\r\n\r\n"
                "Hello-489!!";
            send(c, resp, (int)strlen(resp), 0);
        }
        closesocket(c);
    }
    return 0;
}

static void test_all_29_cocreate_and_dlls(void)
{
    struct ClassRow { const char *name; const char *dll; const GUID *clsid; const GUID *iid; };
    static const struct ClassRow rows[] = {
        { "DirectDrawFactory",          "ddrawex.dll",  &CLSID_DirectDrawFactory_,          &IID_IDirectDrawFactory_ },
        { "WinHttpRequest",             "winhttp.dll",  &CLSID_WinHttpRequest_,             &IID_IWinHttpRequest_ },
        { "DirectPlay8ThreadPool",      "dpnet.dll",    &CLSID_DirectPlay8ThreadPool_,      &IID_IDirectPlay8ThreadPool_ },
        { "XMLDocument",                "msxml.dll",    &CLSID_XMLDocument_,                &IID_IXMLDocument_ },
        { "MsiInstaller",               "msi.dll",      &CLSID_MsiInstaller_,               &IID_IDispatch },
        { "MsiServer",                  "msi.dll",      &CLSID_MsiServer_,                  &IID_IMsiServer_ },
        { "MsiServerMessage",           "msi.dll",      &CLSID_MsiServerMessage_,           &IID_IMsiMessage_ },
        { "MsiServerX3",                "msi.dll",      &CLSID_MsiServerX3_,                &IID_IMsiServer_ },
        { "DNWithBinary",               "activeds.dll", &CLSID_DNWithBinary_,               &IID_IADsDNWithBinary_ },
        { "DNWithString",               "activeds.dll", &CLSID_DNWithString_,               &IID_IADsDNWithString_ },
        { "Pathname",                   "activeds.dll", &CLSID_Pathname_,                   &IID_IADsPathname_ },
        { "ADSystemInfo",               "adsldp.dll",   &CLSID_ADSystemInfo_,               &IID_IADsADSystemInfo_ },
        { "ADs",                        "adsldp.dll",   &CLSID_ADs_,                        &IID_IADsOpenDSObject_ },
        { "LDAP",                       "adsldp.dll",   &CLSID_LDAP_,                       &IID_IParseDisplayName },
        { "DfMarshal",                  "ole32.dll",    &CLSID_DfMarshal_,                  &IID_IMarshal },
        { "PackagerMoniker",            "ole32.dll",    &CLSID_PackagerMoniker_,            &IID_IMoniker },
        { "Picture_Dib",                "ole32.dll",    &CLSID_Picture_Dib_,                &IID_IPicture_ },
        { "Picture_Metafile",           "ole32.dll",    &CLSID_Picture_Metafile_,           &IID_IPicture_ },
        { "StdOleLink",                 "ole32.dll",    &CLSID_StdOleLink_,                 &IID_IOleObject },
        { "CLSID_RecordInfo",           "oleaut32.dll", &CLSID_RecordInfo_,                 &IID_IPSFactoryBuffer_ },
        { "OldFont",                    "oleaut32.dll", &CLSID_OldFont_,                    &IID_IFont_ },
        { "PSEnumVariant",              "oleaut32.dll", &CLSID_PSEnumVariant_,              &IID_IPSFactoryBuffer_ },
        { "PSTypeComp",                 "oleaut32.dll", &CLSID_PSTypeComp_,                 &IID_IPSFactoryBuffer_ },
        { "PSTypeInfo",                 "oleaut32.dll", &CLSID_PSTypeInfo_,                 &IID_IPSFactoryBuffer_ },
        { "PSTypeLib",                  "oleaut32.dll", &CLSID_PSTypeLib_,                  &IID_IPSFactoryBuffer_ },
        { "DispenserManager",           "comsvcs.dll",  &CLSID_DispenserManager_,           &IID_IDispenserManager_ },
        { "NewMoniker",                 "comsvcs.dll",  &CLSID_NewMoniker_,                 &IID_IMoniker },
        { "SharedPropertyGroupManager", "comsvcs.dll",  &CLSID_SharedPropertyGroupManager_, &IID_ISharedPropertyGroupManager_ },
        { "Package",                    "packager.dll", &CLSID_Package_,                    &IID_IOleObject },
    };
    CHECK(sizeof(rows) / sizeof(rows[0]) == 29);

    typedef HRESULT (WINAPI *dgco_fn)(REFCLSID, REFIID, void **);
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        void *obj = NULL;
        DWORD ctx = CLSCTX_INPROC_SERVER;
        if (rows[i].clsid == &CLSID_MsiServer_) {   /* a server of its own: sweep209 q1440.classes.MsiServer.* */
            CHECK(CoCreateInstance(rows[i].clsid, NULL, ctx, rows[i].iid, &obj) == REGDB_E_CLASSNOTREG && !obj);
            ctx = CLSCTX_LOCAL_SERVER;
        }
        HRESULT hr = CoCreateInstance(rows[i].clsid, NULL, ctx, rows[i].iid, &obj);
        if (hr != S_OK || !obj) {
            printf("FAIL CoCreateInstance(%s): hr=0x%08lx obj=%p\n", rows[i].name, (unsigned long)hr, obj);
            fails++;
            continue;
        }
        IUnknown *unk = (IUnknown *)obj;
        /* Negative QI checks */
        void *bogus = (void *)(uintptr_t)0x1234;
        CHECK(IUnknown_QueryInterface(unk, &IID_Bogus_, &bogus) == E_NOINTERFACE);
        CHECK(bogus == NULL);
        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER);
        IUnknown_Release(unk);

        /* Per-DLL DllGetClassObject check */
        HMODULE h = LoadLibraryA(rows[i].dll);
        CHECK(h != NULL);
        if (h) {
            dgco_fn gco = (dgco_fn)GetProcAddress(h, "DllGetClassObject");
            CHECK(gco != NULL);
            if (gco) {
                IClassFactory *cf = NULL;
                CHECK(gco(rows[i].clsid, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
                if (cf) IClassFactory_Release(cf);
                /* Filtering: bogus CLSID must be rejected with CLASS_E_CLASSNOTAVAILABLE */
                cf = (IClassFactory *)(uintptr_t)0x5555;
                CHECK(gco(&CLSID_Bogus_, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE);
                CHECK(cf == NULL);
                /* NULL out pointer -> E_POINTER */
                CHECK(gco(rows[i].clsid, &IID_IClassFactory, NULL) == E_POINTER);
            }
        }
    }

    /* ProgID checks */
    GUID g;
    CHECK(CLSIDFromProgID(L"WinHttp.WinHttpRequest.5.1", &g) == S_OK && IsEqualGUID(&g, &CLSID_WinHttpRequest_));
    CHECK(CLSIDFromProgID(L"WindowsInstaller.Installer", &g) == S_OK && IsEqualGUID(&g, &CLSID_MsiInstaller_));
    CHECK(CLSIDFromProgID(L"Pathname", &g) == S_OK && IsEqualGUID(&g, &CLSID_Pathname_));
    CHECK(CLSIDFromProgID(L"ADSystemInfo", &g) == S_OK && IsEqualGUID(&g, &CLSID_ADSystemInfo_));
    CHECK(CLSIDFromProgID(L"MTxSpm.SharedPropertyGroupManager.1", &g) == S_OK && IsEqualGUID(&g, &CLSID_SharedPropertyGroupManager_));
    CHECK(CLSIDFromProgID(L"OldFont", &g) == S_OK && IsEqualGUID(&g, &CLSID_OldFont_));
    CHECK(CLSIDFromProgID(L"Package", &g) == S_OK && IsEqualGUID(&g, &CLSID_Package_));
}

static void test_winhttp_request(void)
{
    IWinHttpRequest_C *req = NULL;
    CHECK(CoCreateInstance(&CLSID_WinHttpRequest_, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_, (void **)&req) == S_OK);
    if (!req) return;

    /* State errors before Send */
    LONG st = -1;
    CHECK(FAILED(req->lpVtbl->get_Status(req, &st)));
    CHECK(req->lpVtbl->get_Status(req, NULL) == E_POINTER);

    /* SetTimeouts */
    CHECK(req->lpVtbl->SetTimeouts(req, 1000, 2000, 3000, 4000) == S_OK);
    CHECK(req->lpVtbl->SetTimeouts(req, -2, 0, 0, 0) == E_INVALIDARG);

    /* Option get/put */
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(L"TitaniaTest/1.0");
    CHECK(req->lpVtbl->put_Option(req, 0 /* UserAgentString */, v) == S_OK);
    VariantClear(&v);
    CHECK(req->lpVtbl->get_Option(req, 0, &v) == S_OK && v.vt == VT_BSTR && wcscmp(v.bstrVal, L"TitaniaTest/1.0") == 0);
    VariantClear(&v);

    /* URL option (1) is read-only */
    v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"http://x");
    CHECK(req->lpVtbl->put_Option(req, 1, v) == E_INVALIDARG);
    VariantClear(&v);

    /* Start local loopback HTTP server */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    int alen = sizeof(addr);
    CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0);
    CHECK(listen(ls, 4) == 0);

    struct HttpSrvCtx ctx;
    ctx.listen_sock = ls;
    ctx.port = ntohs(addr.sin_port);
    ctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, http_server_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 5000);

    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%d/test", ctx.port);
    BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(url);
    VARIANT v_async, v_empty;
    VariantInit(&v_async); v_async.vt = VT_BOOL; v_async.boolVal = VARIANT_FALSE;
    VariantInit(&v_empty);

    CHECK(req->lpVtbl->Open(req, bm, bu, v_async) == S_OK);
    BSTR hk = SysAllocString(L"X-Client"), hv = SysAllocString(L"Topic489");
    CHECK(req->lpVtbl->SetRequestHeader(req, hk, hv) == S_OK);
    SysFreeString(hk); SysFreeString(hv);

    CHECK(req->lpVtbl->Send(req, v_empty) == S_OK);
    CHECK(req->lpVtbl->get_Status(req, &st) == S_OK && st == 200);

    BSTR b = NULL;
    CHECK(req->lpVtbl->get_StatusText(req, &b) == S_OK && b && wcscmp(b, L"OK") == 0);
    SysFreeString(b); b = NULL;

    CHECK(req->lpVtbl->get_ResponseText(req, &b) == S_OK && b && wcscmp(b, L"Hello-489!!") == 0);
    SysFreeString(b); b = NULL;

    BSTR xh = SysAllocString(L"X-Test");
    CHECK(req->lpVtbl->GetResponseHeader(req, xh, &b) == S_OK && b && wcscmp(b, L"Titania489") == 0);
    SysFreeString(xh); SysFreeString(b); b = NULL;

    CHECK(req->lpVtbl->GetAllResponseHeaders(req, &b) == S_OK && b && wcsstr(b, L"Titania489") != NULL);
    /* L2: HTTP status line must be stripped from GetAllResponseHeaders */
    CHECK(b && wcsncmp(b, L"HTTP/", 5) != 0);
    SysFreeString(b); b = NULL;

    /* ResponseBody as SAFEARRAY of bytes */
    VARIANT vbody;
    VariantInit(&vbody);
    CHECK(req->lpVtbl->get_ResponseBody(req, &vbody) == S_OK);
    CHECK(vbody.vt == (VT_ARRAY | VT_UI1) && vbody.parray != NULL);
    if (vbody.vt == (VT_ARRAY | VT_UI1) && vbody.parray) {
        void *pv = NULL;
        CHECK(SafeArrayAccessData(vbody.parray, &pv) == S_OK && pv != NULL);
        if (pv) {
            CHECK(memcmp(pv, "Hello-489!!", 11) == 0);
            SafeArrayUnaccessData(vbody.parray);
        }
    }
    VariantClear(&vbody);

    /* ResponseStream as IStream */
    VARIANT vstm;
    VariantInit(&vstm);
    CHECK(req->lpVtbl->get_ResponseStream(req, &vstm) == S_OK && vstm.vt == VT_UNKNOWN && vstm.punkVal != NULL);
    VariantClear(&vstm);

    /* IDispatch invoke check on Status */
    IDispatch *disp = NULL;
    CHECK(req->lpVtbl->QueryInterface(req, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL);
    if (disp) {
        LPOLESTR nm = (LPOLESTR)L"Status";
        DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm, 1, 0, &did) == S_OK && did == 7);
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT res; VariantInit(&res);
        CHECK(IDispatch_Invoke(disp, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
        CHECK(res.vt == VT_I4 && res.lVal == 200);
        IDispatch_Release(disp);
    }

    CHECK(req->lpVtbl->Abort(req) == S_OK);
    CHECK(FAILED(req->lpVtbl->get_Status(req, &st)));

    SysFreeString(bm); SysFreeString(bu);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    closesocket(ls);
    WSACleanup();
    req->lpVtbl->Release(req);
}

static HRESULT WINAPI dummy_tp_cb_489(PVOID u, DWORD id, PVOID m) { (void)u; (void)id; (void)m; return S_OK; }

static void test_ddrawex_and_dpnet(void)
{
    /* ddrawex!DirectDrawFactory */
    IDirectDrawFactory_C *ddf = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectDrawFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDrawFactory_, (void **)&ddf) == S_OK);
    if (ddf) {
        CHECK(ddf->lpVtbl->CreateDirectDraw(ddf, NULL, NULL, 0, 0, NULL, NULL) == E_POINTER);
        void *dd = NULL;
        CHECK(ddf->lpVtbl->CreateDirectDraw(ddf, NULL, NULL, 0, 1 /* bad reserved */, NULL, &dd) == E_INVALIDARG);
        CHECK(ddf->lpVtbl->CreateDirectDraw(ddf, NULL, NULL, 0x00000008 /* DDSCL_NORMAL */, 0, NULL, &dd) == S_OK && dd != NULL);
        if (dd) IUnknown_Release((IUnknown *)dd);
        ddf->lpVtbl->Release(ddf);
    }

    /* dpnet!DirectPlay8ThreadPool */
    IDirectPlay8ThreadPool_C *tp = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectPlay8ThreadPool_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectPlay8ThreadPool_, (void **)&tp) == S_OK);
    if (tp) {
        DWORD cnt = 99;
        CHECK(tp->lpVtbl->GetThreadCount(tp, 0, &cnt, 0) == (HRESULT)0x80158640); /* DPNERR_UNINITIALIZED */
        CHECK(tp->lpVtbl->Initialize(tp, NULL, NULL, 1) == (HRESULT)0x80158340); /* DPNERR_INVALIDFLAGS */
        CHECK(tp->lpVtbl->Initialize(tp, NULL, NULL, 0) == E_INVALIDARG);
        CHECK(tp->lpVtbl->Initialize(tp, NULL, (void *)(uintptr_t)dummy_tp_cb_489, 0) == S_OK);
        CHECK(tp->lpVtbl->Initialize(tp, NULL, (void *)(uintptr_t)dummy_tp_cb_489, 0) == (HRESULT)0x80158080); /* DPNERR_ALREADYINITIALIZED */
        CHECK(tp->lpVtbl->GetThreadCount(tp, 0, &cnt, 0) == S_OK && cnt == 0);
        CHECK(tp->lpVtbl->DoWork(tp, 10, 0) == S_OK);
        CHECK(tp->lpVtbl->SetThreadCount(tp, 0, 4, 0) == S_OK);
        CHECK(tp->lpVtbl->GetThreadCount(tp, 0, &cnt, 0) == S_OK && cnt == 4);
        CHECK(tp->lpVtbl->SetThreadCount(tp, 0xFFFFFFFFu, 2, 0) == S_OK);
        CHECK(tp->lpVtbl->GetThreadCount(tp, 1, &cnt, 0) == S_OK && cnt == 2);
        CHECK(tp->lpVtbl->DoWork(tp, 10, 0) == (HRESULT)0x80158540); /* DPNERR_NOTREADY */
        CHECK(tp->lpVtbl->GetThreadCount(tp, 0, NULL, 0) == E_POINTER);
        CHECK(tp->lpVtbl->Close(tp, 0) == S_OK);
        CHECK(tp->lpVtbl->Close(tp, 0) == (HRESULT)0x80158640);
        tp->lpVtbl->Release(tp);
    }

    /* DirectPlay8Create(&IID_IDirectPlay8ThreadPool) */
    HMODULE hdp = LoadLibraryA("dpnet.dll");
    CHECK(hdp != NULL);
    if (hdp) {
        typedef HRESULT (WINAPI *dp8c_fn)(const GUID *, void **, void *);
        dp8c_fn fn = (dp8c_fn)GetProcAddress(hdp, "DirectPlay8Create");
        CHECK(fn != NULL);
        if (fn) {
            IDirectPlay8ThreadPool_C *tp2 = NULL;
            CHECK(fn(&IID_IDirectPlay8ThreadPool_, (void **)&tp2, NULL) == S_OK && tp2 != NULL);
            if (tp2) tp2->lpVtbl->Release(tp2);
        }
    }
}

static void test_msxml_old_and_msi(void)
{
    /* msxml!XMLDocument */
    IXMLDocument_C *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDocument_, (void **)&doc) == S_OK);
    if (doc) {
        IPersistStreamInit *psi = NULL;
        CHECK(doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit_, (void **)&psi) == S_OK && psi != NULL);
        if (psi) {
            check_canonical_identity((IUnknown *)doc, (IUnknown *)psi);
            GUID cid;
            CHECK(IPersistStreamInit_GetClassID(psi, &cid) == S_OK && IsEqualGUID(&cid, &CLSID_XMLDocument_));
            const char *xml = "<root id=\"42\"><item>hello</item></root>";
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(xml));
            void *p = GlobalLock(hg);
            memcpy(p, xml, strlen(xml));
            GlobalUnlock(hg);
            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK);
            CHECK(IPersistStreamInit_Load(psi, stm) == S_OK);
            IStream_Release(stm);
            IPersistStreamInit_Release(psi);

            IXMLElement_C *root = NULL;
            CHECK(doc->lpVtbl->get_root(doc, &root) == S_OK && root != NULL);
            if (root) {
                BSTR tag = NULL;
                CHECK(root->lpVtbl->get_tagName(root, &tag) == S_OK && tag && wcscmp(tag, L"ROOT") == 0);
                SysFreeString(tag);
                BSTR aid = SysAllocString(L"id");
                VARIANT av; VariantInit(&av);
                CHECK(root->lpVtbl->getAttribute(root, aid, &av) == S_OK && av.vt == VT_BSTR && wcscmp(av.bstrVal, L"42") == 0);
                SysFreeString(aid); VariantClear(&av);
                IXMLElementCollection_C *kids = NULL;
                CHECK(root->lpVtbl->get_children(root, &kids) == S_OK && kids != NULL);
                if (kids) {
                    LONG len = 0;
                    CHECK(kids->lpVtbl->get_length(kids, &len) == S_OK && len == 1);
                    kids->lpVtbl->Release(kids);
                }
                root->lpVtbl->Release(root);
            }
        }
        doc->lpVtbl->Release(doc);
    }

    /* msi!MsiInstaller IDispatch */
    IDispatch *inst = NULL;
    CHECK(CoCreateInstance(&CLSID_MsiInstaller_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&inst) == S_OK);
    if (inst) {
        LPOLESTR nm = (LPOLESTR)L"Version";
        DISPID did = -1;
        CHECK(IDispatch_GetIDsOfNames(inst, &IID_NULL, &nm, 1, 0, &did) == S_OK);
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT res; VariantInit(&res);
        CHECK(IDispatch_Invoke(inst, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
        CHECK(res.vt == VT_BSTR && wcsncmp(res.bstrVal, L"5.0.", 4) == 0);
        VariantClear(&res);
        IDispatch_Release(inst);
    }
}

static void test_activeds_and_adsldp(void)
{
    /* IADsPathname */
    IADsPathname_C *pn = NULL;
    CHECK(CoCreateInstance(&CLSID_Pathname_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsPathname_, (void **)&pn) == S_OK);
    if (pn) {
        BSTR full = SysAllocString(L"LDAP://dc1.contoso.com/CN=Alice,CN=Users,DC=contoso,DC=com");
        CHECK(pn->lpVtbl->Set(pn, full, 1 /* ADS_SETTYPE_FULL */) == S_OK);
        SysFreeString(full);

        LONG count = 0;
        CHECK(pn->lpVtbl->GetNumElements(pn, &count) == S_OK && count == 4);

        BSTR b = NULL;
        CHECK(pn->lpVtbl->Retrieve(pn, 10 /* PROVIDER */, &b) == S_OK && wcscmp(b, L"LDAP") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->Retrieve(pn, 9  /* SERVER */,   &b) == S_OK && wcscmp(b, L"dc1.contoso.com") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->Retrieve(pn, 11 /* LEAF */,     &b) == S_OK && wcscmp(b, L"CN=Alice") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->Retrieve(pn, 7  /* X500_DN */,  &b) == S_OK && wcscmp(b, L"CN=Alice,CN=Users,DC=contoso,DC=com") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->Retrieve(pn, 8  /* X500_PARENT */, &b) == S_OK && wcscmp(b, L"CN=Users,DC=contoso,DC=com") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->Retrieve(pn, 3  /* WINDOWS_DN */, &b) == S_OK && wcscmp(b, L"DC=com/DC=contoso/CN=Users/CN=Alice") == 0); SysFreeString(b);

        CHECK(pn->lpVtbl->GetElement(pn, 0, &b) == S_OK && wcscmp(b, L"CN=Alice") == 0); SysFreeString(b);
        CHECK(pn->lpVtbl->GetElement(pn, 99, &b) == (HRESULT)0x80070585); /* ERROR_INVALID_INDEX */

        BSTR leaf = SysAllocString(L"CN=Sub");
        CHECK(pn->lpVtbl->AddLeafElement(pn, leaf) == S_OK); SysFreeString(leaf);
        CHECK(pn->lpVtbl->GetNumElements(pn, &count) == S_OK && count == 5);
        CHECK(pn->lpVtbl->RemoveLeafElement(pn) == S_OK);
        CHECK(pn->lpVtbl->GetNumElements(pn, &count) == S_OK && count == 4);

        /* CopyPath */
        IDispatch *cp = NULL;
        CHECK(pn->lpVtbl->CopyPath(pn, &cp) == S_OK && cp != NULL);
        if (cp) IDispatch_Release(cp);

        /* Escaping */
        BSTR raw = SysAllocString(L"CN=Smith, Bob");
        CHECK(pn->lpVtbl->GetEscapedElement(pn, 0, raw, &b) == S_OK && wcscmp(b, L"CN=Smith\\, Bob") == 0);
        SysFreeString(raw); SysFreeString(b);

        CHECK(pn->lpVtbl->put_EscapedMode(pn, 2) == S_OK);
        LONG em = 0;
        CHECK(pn->lpVtbl->get_EscapedMode(pn, &em) == S_OK && em == 2);
        pn->lpVtbl->Release(pn);
    }

    /* IADsDNWithBinary & IADsDNWithString */
    IADsDNWithBinary_C *dwb = NULL;
    CHECK(CoCreateInstance(&CLSID_DNWithBinary_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsDNWithBinary_, (void **)&dwb) == S_OK);
    if (dwb) {
        BSTR dn = SysAllocString(L"CN=Obj,DC=contoso,DC=com");
        CHECK(dwb->lpVtbl->put_DNString(dwb, dn) == S_OK); SysFreeString(dn);
        BSTR out = NULL;
        CHECK(dwb->lpVtbl->get_DNString(dwb, &out) == S_OK && wcscmp(out, L"CN=Obj,DC=contoso,DC=com") == 0);
        SysFreeString(out);

        SAFEARRAYBOUND sab = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sab);
        BYTE *pv = NULL;
        SafeArrayAccessData(sa, (void **)&pv);
        pv[0] = 0xDE; pv[1] = 0xAD; pv[2] = 0xBE; pv[3] = 0xEF;
        SafeArrayUnaccessData(sa);
        VARIANT vin, vout; VariantInit(&vin); VariantInit(&vout);
        vin.vt = VT_ARRAY | VT_UI1; vin.parray = sa;
        CHECK(dwb->lpVtbl->put_BinaryValue(dwb, vin) == S_OK);
        CHECK(dwb->lpVtbl->get_BinaryValue(dwb, &vout) == S_OK && vout.vt == (VT_ARRAY | VT_UI1));
        VariantClear(&vin); VariantClear(&vout);
        dwb->lpVtbl->Release(dwb);
    }

    IADsDNWithString_C *dws = NULL;
    CHECK(CoCreateInstance(&CLSID_DNWithString_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsDNWithString_, (void **)&dws) == S_OK);
    if (dws) {
        BSTR sv = SysAllocString(L"Val489"), dn = SysAllocString(L"CN=X");
        CHECK(dws->lpVtbl->put_StringValue(dws, sv) == S_OK);
        CHECK(dws->lpVtbl->put_DNString(dws, dn) == S_OK);
        SysFreeString(sv); SysFreeString(dn);
        BSTR o1 = NULL, o2 = NULL;
        CHECK(dws->lpVtbl->get_StringValue(dws, &o1) == S_OK && wcscmp(o1, L"Val489") == 0);
        CHECK(dws->lpVtbl->get_DNString(dws, &o2) == S_OK && wcscmp(o2, L"CN=X") == 0);
        SysFreeString(o1); SysFreeString(o2);
        dws->lpVtbl->Release(dws);
    }

    /* IADsADSystemInfo */
    IADsADSystemInfo_C *si = NULL;
    CHECK(CoCreateInstance(&CLSID_ADSystemInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsADSystemInfo_, (void **)&si) == S_OK);
    if (si) {
        BSTR b = NULL;
        CHECK(si->lpVtbl->get_UserName(si, &b) == HRESULT_FROM_WIN32(ERROR_NONE_MAPPED) && b == NULL);
        CHECK(si->lpVtbl->get_ComputerName(si, &b) == HRESULT_FROM_WIN32(ERROR_CANT_ACCESS_DOMAIN_INFO) && b == NULL);
        CHECK(si->lpVtbl->get_SiteName(si, &b) == S_OK && b && wcslen(b) > 0); SysFreeString(b);
        CHECK(si->lpVtbl->get_DomainShortName(si, &b) == S_OK && b && wcslen(b) > 0); SysFreeString(b);
        VARIANT_BOOL nm = VARIANT_FALSE;
        CHECK(si->lpVtbl->get_IsNativeMode(si, &nm) == S_OK && nm == VARIANT_TRUE);
        CHECK(si->lpVtbl->RefreshSchemaCache(si) == S_OK);
        VARIANT trees; VariantInit(&trees);
        CHECK(si->lpVtbl->GetTrees(si, &trees) == S_OK && trees.vt == (VT_ARRAY | VT_VARIANT));
        VariantClear(&trees);
        si->lpVtbl->Release(si);
    }
}

static void test_comsvcs_ole32_packager(void)
{
    /* SharedPropertyGroupManager */
    ISharedPropertyGroupManager_C *m1 = NULL, *m2 = NULL;
    CHECK(CoCreateInstance(&CLSID_SharedPropertyGroupManager_, NULL, CLSCTX_INPROC_SERVER, &IID_ISharedPropertyGroupManager_, (void **)&m1) == S_OK);
    CHECK(CoCreateInstance(&CLSID_SharedPropertyGroupManager_, NULL, CLSCTX_INPROC_SERVER, &IID_ISharedPropertyGroupManager_, (void **)&m2) == S_OK);
    if (m1 && m2) {
        BSTR gn = SysAllocString(L"Group489");
        LONG iso = 0, rel = 0; VARIANT_BOOL ex = VARIANT_TRUE;
        ISharedPropertyGroup_C *g1 = NULL, *g2 = NULL;
        CHECK(m1->lpVtbl->CreatePropertyGroup(m1, gn, &iso, &rel, &ex, &g1) == S_OK && g1 != NULL && ex == VARIANT_FALSE);
        CHECK(m2->lpVtbl->CreatePropertyGroup(m2, gn, &iso, &rel, &ex, &g2) == S_OK && g2 != NULL && ex == VARIANT_TRUE);
        if (g1 && g2) {
            BSTR pn = SysAllocString(L"Counter");
            ISharedProperty_C *p1 = NULL, *p2 = NULL;
            VARIANT_BOOL pex = VARIANT_TRUE;
            CHECK(g1->lpVtbl->CreateProperty(g1, pn, &pex, &p1) == S_OK && p1 != NULL && pex == VARIANT_FALSE);
            VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 489;
            CHECK(p1->lpVtbl->put_Value(p1, v) == S_OK);
            /* Read back via second manager's group reference */
            CHECK(g2->lpVtbl->get_Property(g2, pn, &p2) == S_OK && p2 != NULL);
            VARIANT v2; VariantInit(&v2);
            CHECK(p2->lpVtbl->get_Value(p2, &v2) == S_OK && v2.vt == VT_I4 && v2.lVal == 489);
            p1->lpVtbl->Release(p1); p2->lpVtbl->Release(p2);
            SysFreeString(pn);

            /* Position property */
            ISharedProperty_C *pp = NULL;
            CHECK(g1->lpVtbl->CreatePropertyByPosition(g1, 7, &pex, &pp) == S_OK && pp != NULL && pex == VARIANT_FALSE);
            pp->lpVtbl->Release(pp);
            g1->lpVtbl->Release(g1); g2->lpVtbl->Release(g2);
        }
        /* Enumerator */
        IUnknown *enu = NULL;
        CHECK(m1->lpVtbl->get__NewEnum(m1, &enu) == S_OK && enu != NULL);
        if (enu) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL);
            if (ev) {
                VARIANT item; VariantInit(&item); ULONG got = 0;
                CHECK(IEnumVARIANT_Next(ev, 1, &item, &got) == S_OK && got == 1 && item.vt == VT_BSTR);
                VariantClear(&item);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(enu);
        }
        SysFreeString(gn);
    }
    if (m1) m1->lpVtbl->Release(m1);
    if (m2) m2->lpVtbl->Release(m2);

    /* DispenserManager + IHolder */
    IDispenserManager_C *dm = NULL;
    CHECK(CoCreateInstance(&CLSID_DispenserManager_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispenserManager_, (void **)&dm) == S_OK);
    if (dm) {
        DWORD_PTR id = 0, tr = 99;
        CHECK(dm->lpVtbl->GetContext(dm, &id, &tr) == S_OK && id != 0 && tr == 0);
        IDispenserDriver_C drv = { &kMockDrvVtbl, 1, 100, 0 };
        IHolder_C *h = NULL;
        CHECK(dm->lpVtbl->RegisterDispenser(dm, &drv, L"TestDisp", &h) == S_OK && h != NULL);
        if (h) {
            DWORD_PTR res = 0;
            CHECK(h->lpVtbl->AllocResource(h, 1, &res) == S_OK && res == 101);
            CHECK(h->lpVtbl->FreeResource(h, res) == S_OK);
            DWORD_PTR res2 = 0;
            CHECK(h->lpVtbl->AllocResource(h, 1, &res2) == S_OK && res2 == 101);
            CHECK(h->lpVtbl->FreeResource(h, res2) == S_OK);
            CHECK(h->lpVtbl->Close(h) == S_OK && drv.destroyed == 1);
            h->lpVtbl->Release(h);
        }
        dm->lpVtbl->Release(dm);
    }

    /* NewMoniker: ParseDisplayName("new:Pathname") -> BindToObject */
    IParseDisplayName *nm_pdn = NULL;
    CHECK(CoCreateInstance(&CLSID_NewMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&nm_pdn) == S_OK);
    if (nm_pdn) {
        IMoniker *mk = NULL; ULONG eaten = 0;
        CHECK(IParseDisplayName_ParseDisplayName(nm_pdn, NULL, (LPOLESTR)L"new:Pathname", &eaten, &mk) == S_OK && mk != NULL);
        if (mk) {
            IADsPathname_C *bound = NULL;
            CHECK(IMoniker_BindToObject(mk, NULL, NULL, &IID_IADsPathname_, (void **)&bound) == S_OK && bound != NULL);
            if (bound) bound->lpVtbl->Release(bound);
            IMoniker_Release(mk);
        }
        IParseDisplayName_Release(nm_pdn);
    }

    /* StdOleLink & Package tear-off canonical IUnknown identity */
    IOleObject *lnk = NULL;
    CHECK(CoCreateInstance(&CLSID_StdOleLink_, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&lnk) == S_OK);
    if (lnk) {
        IOleLink *ol = NULL; IPersistStorage *ps = NULL;
        CHECK(IOleObject_QueryInterface(lnk, &IID_IOleLink, (void **)&ol) == S_OK && ol != NULL);
        CHECK(IOleObject_QueryInterface(lnk, &IID_IPersistStorage, (void **)&ps) == S_OK && ps != NULL);
        if (ol) { check_canonical_identity((IUnknown *)lnk, (IUnknown *)ol); IOleLink_Release(ol); }
        if (ps) { check_canonical_identity((IUnknown *)lnk, (IUnknown *)ps); IPersistStorage_Release(ps); }
        IOleObject_Release(lnk);
    }

    IOleObject *pkg = NULL;
    CHECK(CoCreateInstance(&CLSID_Package_, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&pkg) == S_OK);
    if (pkg) {
        IPersistStorage *ps = NULL; IPersistFile *pf = NULL;
        CHECK(IOleObject_QueryInterface(pkg, &IID_IPersistStorage, (void **)&ps) == S_OK && ps != NULL);
        CHECK(IOleObject_QueryInterface(pkg, &IID_IPersistFile, (void **)&pf) == S_OK && pf != NULL);
        if (ps) { check_canonical_identity((IUnknown *)pkg, (IUnknown *)ps); IPersistStorage_Release(ps); }
        if (pf) {
            check_canonical_identity((IUnknown *)pkg, (IUnknown *)pf);
            CHECK(IPersistFile_Load(pf, L"C:\\test.bin", 0) == S_OK);
            LPOLESTR cur = NULL;
            CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && cur && wcscmp(cur, L"C:\\test.bin") == 0);
            CoTaskMemFree(cur);
            IPersistFile_Release(pf);
        }
        IOleObject_Release(pkg);
    }
}

static void test_round1_regressions(void)
{
    /* C1: SharedProperty VT_BYREF|VT_BSTR & VT_BYREF|VT_I4 deep-copy (non-dangling, non-VT_BYREF stored) */
    ISharedPropertyGroupManager_C *mgr = NULL;
    CHECK(CoCreateInstance(&CLSID_SharedPropertyGroupManager_, NULL, CLSCTX_INPROC_SERVER, &IID_ISharedPropertyGroupManager_, (void **)&mgr) == S_OK);
    if (mgr) {
        BSTR gn = SysAllocString(L"Group489_R1");
        LONG iso = 0, rel = 0; VARIANT_BOOL ex = VARIANT_FALSE;
        ISharedPropertyGroup_C *grp = NULL;
        CHECK(mgr->lpVtbl->CreatePropertyGroup(mgr, gn, &iso, &rel, &ex, &grp) == S_OK && grp != NULL);
        if (grp) {
            BSTR pn = SysAllocString(L"ByRefProp");
            ISharedProperty_C *prop = NULL;
            CHECK(grp->lpVtbl->CreateProperty(grp, pn, &ex, &prop) == S_OK && prop != NULL);
            if (prop) {
                BSTR local_bstr = SysAllocString(L"DeepCopied489");
                VARIANT vref; VariantInit(&vref);
                vref.vt = VT_BYREF | VT_BSTR;
                vref.pbstrVal = &local_bstr;
                CHECK(prop->lpVtbl->put_Value(prop, vref) == S_OK);
                /* Free and clobber caller's local BSTR to verify stored copy is independent */
                SysFreeString(local_bstr);
                local_bstr = NULL;

                VARIANT vout; VariantInit(&vout);
                CHECK(prop->lpVtbl->get_Value(prop, &vout) == S_OK);
                CHECK(vout.vt == VT_BSTR && vout.bstrVal && wcscmp(vout.bstrVal, L"DeepCopied489") == 0);
                VariantClear(&vout);

                /* H4: Cyclic VT_BYREF|VT_VARIANT rejected cleanly (no stack overflow) */
                VARIANT cyc; VariantInit(&cyc);
                cyc.vt = VT_BYREF | VT_VARIANT;
                cyc.pvarVal = &cyc;
                CHECK(prop->lpVtbl->put_Value(prop, cyc) == E_INVALIDARG);

                prop->lpVtbl->Release(prop);
            }
            SysFreeString(pn);
            grp->lpVtbl->Release(grp);
        }
        /* M1: VariantEnumObj::Skip(0xFFFFFFFFu) must not wrap on i386 */
        IUnknown *enu = NULL;
        CHECK(mgr->lpVtbl->get__NewEnum(mgr, &enu) == S_OK && enu != NULL);
        if (enu) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL);
            if (ev) {
                VARIANT it; VariantInit(&it); ULONG got = 0;
                CHECK(IEnumVARIANT_Next(ev, 1, &it, &got) == S_OK && got == 1);
                VariantClear(&it);
                CHECK(IEnumVARIANT_Skip(ev, 0xFFFFFFFFu) == S_FALSE);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(enu);
        }
        SysFreeString(gn);
        mgr->lpVtbl->Release(mgr);
    }

    /* C2 & M3: XmlElem get_parent after parent release + get_children snapshot + indirect cycle guard */
    IXMLDocument_C *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDocument_, (void **)&doc) == S_OK);
    if (doc) {
        VARIANT vt, vn1, vn2;
        VariantInit(&vt); vt.vt = VT_I4; vt.lVal = 0;
        VariantInit(&vn1); vn1.vt = VT_BSTR; vn1.bstrVal = SysAllocString(L"parent");
        VariantInit(&vn2); vn2.vt = VT_BSTR; vn2.bstrVal = SysAllocString(L"child");
        IXMLElement_C *p = NULL, *c = NULL;
        CHECK(doc->lpVtbl->createElement(doc, vt, vn1, &p) == S_OK && p != NULL);
        CHECK(doc->lpVtbl->createElement(doc, vt, vn2, &c) == S_OK && c != NULL);
        VariantClear(&vn1); VariantClear(&vn2);
        if (p && c) {
            CHECK(p->lpVtbl->addChild(p, c, -1, 0) == S_OK);
            /* M3: Indirect cycle c -> p must be rejected */
            CHECK(c->lpVtbl->addChild(c, p, -1, 0) == E_INVALIDARG);
            /* C2: live get_children collection reflects removeChild without UAF */
            IXMLElementCollection_C *kids = NULL;
            CHECK(p->lpVtbl->get_children(p, &kids) == S_OK && kids != NULL);
            CHECK(p->lpVtbl->removeChild(p, c) == S_OK);
            if (kids) {
                LONG len = -1;
                CHECK(kids->lpVtbl->get_length(kids, &len) == S_OK && len == 0);
                kids->lpVtbl->Release(kids);
            }
            /* Re-attach, release parent, verify child's get_parent returns S_FALSE cleanly */
            CHECK(p->lpVtbl->addChild(p, c, -1, 0) == S_OK);
            p->lpVtbl->Release(p);
            p = NULL;
            IXMLElement_C *gp = (IXMLElement_C *)(uintptr_t)0x1234;
            CHECK(c->lpVtbl->get_parent(c, &gp) == S_FALSE && gp == NULL);
            c->lpVtbl->Release(c);
        } else {
            if (p) p->lpVtbl->Release(p);
            if (c) c->lpVtbl->Release(c);
        }

        /* H5: XmlDocument Load with invalid stream vtable pointer returns E_INVALIDARG without crashing */
        IPersistStreamInit *psi = NULL;
        CHECK(doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit_, (void **)&psi) == S_OK && psi != NULL);
        if (psi) {
            void *bad_vptr = (void *)(uintptr_t)0x1234;
            CHECK(IPersistStreamInit_Load(psi, (IStream *)&bad_vptr) == E_INVALIDARG);
            IPersistStreamInit_Release(psi);
        }
        doc->lpVtbl->Release(doc);
    }

    /* C3: ADsNamespace::OpenDSObject does not recurse into activeds!ADsOpenObject */
    typedef struct IADsOpenDSObject_C IADsOpenDSObject_C;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(IADsOpenDSObject_C *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IADsOpenDSObject_C *);
        ULONG   (WINAPI *Release)(IADsOpenDSObject_C *);
        HRESULT (WINAPI *GetTypeInfoCount)(IADsOpenDSObject_C *, UINT *);
        HRESULT (WINAPI *GetTypeInfo)(IADsOpenDSObject_C *, UINT, LCID, ITypeInfo **);
        HRESULT (WINAPI *GetIDsOfNames)(IADsOpenDSObject_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
        HRESULT (WINAPI *Invoke)(IADsOpenDSObject_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
        HRESULT (WINAPI *OpenDSObject)(IADsOpenDSObject_C *, BSTR, BSTR, BSTR, LONG, IDispatch **);
    } IADsOpenDSObject_Vtbl;
    struct IADsOpenDSObject_C { const IADsOpenDSObject_Vtbl *lpVtbl; };
    IADsOpenDSObject_C *ads = NULL;
    CHECK(CoCreateInstance(&CLSID_ADs_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsOpenDSObject_, (void **)&ads) == S_OK && ads != NULL);
    if (ads) {
        IDispatch *out_obj = (IDispatch *)(uintptr_t)0x1234;
        BSTR good_ldap = SysAllocString(L"LDAP://dc.contoso.com/CN=Users,DC=contoso,DC=com");
        CHECK(ads->lpVtbl->OpenDSObject(ads, good_ldap, NULL, NULL, 0, &out_obj) == (HRESULT)0x8007203A && out_obj == NULL);
        SysFreeString(good_ldap);
        BSTR bad_path = SysAllocString(L"BAD://invalid");
        CHECK(ads->lpVtbl->OpenDSObject(ads, bad_path, NULL, NULL, 0, &out_obj) == (HRESULT)0x80005000 && out_obj == NULL);
        SysFreeString(bad_path);
        ads->lpVtbl->Release(ads);
    }

    /* H2, H3, H4: WinHttpRequest::Send error recovery (no ST_SENT wedge), invalid SAFEARRAY, cyclic VT_BYREF */
    IWinHttpRequest_C *req = NULL;
    CHECK(CoCreateInstance(&CLSID_WinHttpRequest_, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_, (void **)&req) == S_OK && req != NULL);
    if (req) {
        BSTR bm = SysAllocString(L"POST"), bu = SysAllocString(L"not-a-valid-url");
        VARIANT vas; VariantInit(&vas); vas.vt = VT_BOOL; vas.boolVal = VARIANT_FALSE;
        CHECK(req->lpVtbl->Open(req, bm, bu, vas) == S_OK);
        /* H4: cyclic VT_BYREF|VT_VARIANT fails cleanly and does NOT wedge ST_SENT */
        VARIANT cyc; VariantInit(&cyc); cyc.vt = VT_BYREF | VT_VARIANT; cyc.pvarVal = &cyc;
        CHECK(req->lpVtbl->Send(req, cyc) == E_INVALIDARG);
        /* H2: 2D SAFEARRAY rejected cleanly */
        SAFEARRAYBOUND b2[2] = { { 2, 0 }, { 2, 0 } };
        SAFEARRAY *sa2 = SafeArrayCreate(VT_UI1, 2, b2);
        VARIANT vsa; VariantInit(&vsa); vsa.vt = VT_ARRAY | VT_UI1; vsa.parray = sa2;
        CHECK(req->lpVtbl->Send(req, vsa) == E_INVALIDARG);
        VariantClear(&vsa);
        /* H3: WinHttpCrackUrl failure on bad URL must restore ST_OPENED (SetRequestHeader still succeeds!) */
        VARIANT vempty; VariantInit(&vempty);
        CHECK(FAILED(req->lpVtbl->Send(req, vempty)));
        BSTR hk = SysAllocString(L"X-After-Fail"), hv = SysAllocString(L"StillOpen");
        CHECK(req->lpVtbl->SetRequestHeader(req, hk, hv) == S_OK);
        SysFreeString(hk); SysFreeString(hv);
        SysFreeString(bm); SysFreeString(bu);
        req->lpVtbl->Release(req);
    }

    /* L4 & L5: Advise(NULL) -> E_POINTER; NewMoniker::IsEqual compares target_clsid_ */
    IOleObject *lnk = NULL;
    CHECK(CoCreateInstance(&CLSID_StdOleLink_, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&lnk) == S_OK);
    if (lnk) {
        CHECK(IOleObject_Advise(lnk, NULL, NULL) == E_POINTER);
        IOleObject_Release(lnk);
    }
    IParseDisplayName *pdn = NULL;
    CHECK(CoCreateInstance(&CLSID_NewMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn) == S_OK);
    if (pdn) {
        IMoniker *m1 = NULL, *m2 = NULL, *m3 = NULL; ULONG eaten = 0;
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"new:Pathname", &eaten, &m1) == S_OK);
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"new:Pathname", &eaten, &m2) == S_OK);
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"new:ADSystemInfo", &eaten, &m3) == S_OK);
        if (m1 && m2 && m3) {
            CHECK(IMoniker_IsEqual(m1, m2) == S_OK);
            CHECK(IMoniker_IsEqual(m1, m3) == S_FALSE);
        }
        if (m1) IMoniker_Release(m1);
        if (m2) IMoniker_Release(m2);
        if (m3) IMoniker_Release(m3);
        IParseDisplayName_Release(pdn);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_all_29_cocreate_and_dlls();
    test_winhttp_request();
    test_ddrawex_and_dpnet();
    test_msxml_old_and_msi();
    test_activeds_and_adsldp();
    test_comsvcs_ole32_packager();
    test_round1_regressions();
    CoUninitialize();

    if (fails) {
        printf("P123_COM_CLASSES_489 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P123_COM_CLASSES_489 OK\n");
    return 0;
}

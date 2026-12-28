/*
 * Phase 8 Pass 2 Suite 6 (p8r6): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * COM / OLE / OLEAUT32 / NDR / ATLThunk / SHLWAPI / Shell / WinRT / WMI-WbemDisp
 * (30 target src/ files across 3 pools: com_ole, shlw_sh, sat_com).
 *
 * Stages:
 *   Stage 1 (--stage 1): seed=0 deterministic parameter & boundary sweeps
 *   Stage 2 (--stage 2): seeds=16, steps=24 stateful multi-step lifecycles
 *   Stage 3 (--stage 3): 3A mutated structured inputs + 3B 150ms MT stress (step=9999)
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <stddef.h>
#include <wchar.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <comcat.h>
#include <rpc.h>
#include <rpcndr.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <wbemcli.h>
#include <wbemdisp.h>
#include <wmiutils.h>

/* Explicit US English LCID so date/number/WMI formatting never depends on host locale */
#define P8R6_LCID_US ((LCID)0x0409u)

/* =========================================================================
 * Portable Exception Filter (extends SF_TRY for RPC/NDR exceptions)
 * ========================================================================= */

static int p8r6_rpc_catchable(DWORD c)
{
    if (sf_exc_catchable(c)) return 1;
    if (c >= 1700UL && c <= 1999UL) return 1; /* RPC_S_* / RPC_X_* */
    if (c == ERROR_OUTOFMEMORY || c == ERROR_NOT_ENOUGH_MEMORY || c == ERROR_INVALID_PARAMETER) return 1;
    if (c >= 0x80000000UL && c <= 0x8FFFFFFFUL) return 1;
    return 0;
}

#define RPC_TRY             SF_TRY_FILTER(p8r6_rpc_catchable)
#define RPC_CATCH(code_var) SF_CATCH(code_var)
#define RPC_TRY_END         SF_TRY_END

/* =========================================================================
 * Common Helpers, GUIDs, and Dynamic Export Table (exact Win11 @N arities)
 * ========================================================================= */

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

DEF_GUID(kGUID_NULL,             0x00000000, 0x0000, 0x0000, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00);
DEF_GUID(kCLSID_StdCatMgr,       0x0002E005, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kCLSID_ManualResetEv,   0x0000032C, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kIID_ICatRegister,      0x0002E012, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kIID_ICatInformation,   0x0002E013, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kIID_ISynchronize,      0x00000030, 0x0000, 0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEF_GUID(kCLSID_SynthTest,       0x1440E601, 0x2026, 0x4896, 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x18);
DEF_GUID(kCATID_SynthNone,       0x1440E602, 0x2026, 0x4896, 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x19);
DEF_GUID(kGuidLibRec,            0x1440E603, 0x2026, 0x4896, 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x1A);
DEF_GUID(kGuidTypeRec,           0x1440E604, 0x2026, 0x4896, 0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x1B);
DEF_GUID(kCLSID_InternetShortcut,0xFBF23B40, 0xE3F0, 0x101B, 0x84,0x88,0x00,0xAA,0x00,0x3E,0x56,0xF8);
DEF_GUID(kIID_IUniformResLocW,   0xCABB0DA0, 0xDA57, 0x11CF, 0x99,0x74,0x00,0x20,0xAF,0xD7,0x97,0x62);
DEF_GUID(kCLSID_SWbemLocator,    0x76A64158, 0xCB41, 0x11D1, 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6);
DEF_GUID(kIID_ISWbemLocator,     0x76A6415B, 0xCB41, 0x11D1, 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6);
DEF_GUID(kCLSID_SWbemNVS,        0x9AED384E, 0xCE8B, 0x11D1, 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6);
DEF_GUID(kIID_ISWbemNVS,         0xCF2376EA, 0xCE8C, 0x11D1, 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6);
DEF_GUID(kCLSID_SWbemObjPath,    0x5791BC26, 0xCE9C, 0x11D1, 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C);
DEF_GUID(kIID_ISWbemObjPath,     0x5791BC27, 0xCE9C, 0x11D1, 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C);
DEF_GUID(kCLSID_WbemDefPath,     0xCF4CC405, 0xE2C5, 0x4DDD, 0xB3,0xCE,0x5E,0x75,0x82,0xD8,0xC9,0xFA);
DEF_GUID(kIID_IWbemPath,         0x3BC15AF2, 0x736C, 0x477E, 0x9E,0x51,0x23,0x8A,0xF8,0x66,0x7D,0xCC);
DEF_GUID(kCLSID_WbemStatusCode,  0xEB87E1BD, 0x3233, 0x11D2, 0xAE,0xC9,0x00,0xC0,0x4F,0xB6,0x88,0x20);
DEF_GUID(kIID_IWbemStatusCode,   0xEB87E1BC, 0x3233, 0x11D2, 0xAE,0xC9,0x00,0xC0,0x4F,0xB6,0x88,0x20);
DEF_GUID(kIID_IGameBarStatics,   0x1DB9A292, 0xCC78, 0x4173, 0xBE,0x45,0xB6,0x1E,0x67,0x28,0x3E,0xA7);

typedef void *P8HSTRING;
typedef struct {
    union {
        void *Reserved1;
        char  Reserved2[sizeof(void *) == 8 ? 24 : 20];
    } Reserved;
} P8HSTRING_HEADER;

typedef struct { int64_t value; } P8EventToken;

typedef HANDLE P8HUSKEY;

/* Dynamic exports (all verified against tests/conformance/windows-26100-i386-pops.tsv; zero unused fields) */
typedef struct {
    HMODULE h_combase;
    HMODULE h_ole32;
    HMODULE h_rpcrt4;
    HMODULE h_atlthunk;
    HMODULE h_shlwapi;
    HMODULE h_url;
    HMODULE h_shdocvw;
    HMODULE h_hhctrl;
    HMODULE h_audiostate;
    HMODULE h_gamingtcui;

    /* combase / WinRT (combase_proxy_ext, combase_winrt_co_ext, winrt) */
    HRESULT (WINAPI *RoInitialize)(int);
    void    (WINAPI *RoUninitialize)(void);
    HRESULT (WINAPI *RoGetActivationFactory)(P8HSTRING, REFIID, void **);
    HRESULT (WINAPI *RoGetApartmentIdentifier)(UINT64 *);
    HRESULT (WINAPI *RoOriginateErrorW)(HRESULT, UINT, LPCWSTR);
    HRESULT (WINAPI *RoCaptureErrorContext)(HRESULT);
    void    (WINAPI *RoClearError)(void);
    BOOL    (WINAPI *IsErrorPropagationEnabled)(void);
    HRESULT (WINAPI *GetRestrictedErrorInfo)(IUnknown **);
    HRESULT (WINAPI *SetRestrictedErrorInfo)(IUnknown *);
    HRESULT (WINAPI *WindowsCreateString)(LPCWSTR, UINT32, P8HSTRING *);
    HRESULT (WINAPI *WindowsCreateStringReference)(LPCWSTR, UINT32, P8HSTRING_HEADER *, P8HSTRING *);
    HRESULT (WINAPI *WindowsDeleteString)(P8HSTRING);
    HRESULT (WINAPI *WindowsDuplicateString)(P8HSTRING, P8HSTRING *);
    HRESULT (WINAPI *WindowsConcatString)(P8HSTRING, P8HSTRING, P8HSTRING *);
    HRESULT (WINAPI *WindowsSubstring)(P8HSTRING, UINT32, P8HSTRING *);
    HRESULT (WINAPI *WindowsSubstringWithSpecifiedLength)(P8HSTRING, UINT32, UINT32, P8HSTRING *);
    HRESULT (WINAPI *WindowsTrimStringStart)(P8HSTRING, P8HSTRING, P8HSTRING *);
    HRESULT (WINAPI *WindowsTrimStringEnd)(P8HSTRING, P8HSTRING, P8HSTRING *);
    HRESULT (WINAPI *WindowsCompareStringOrdinal)(P8HSTRING, P8HSTRING, INT32 *);
    LPCWSTR (WINAPI *WindowsGetStringRawBuffer)(P8HSTRING, UINT32 *);
    UINT32  (WINAPI *WindowsGetStringLen)(P8HSTRING);
    BOOL    (WINAPI *WindowsIsStringEmpty)(P8HSTRING);
    HRESULT (WINAPI *WindowsStringHasEmbeddedNull)(P8HSTRING, BOOL *);
    HRESULT (WINAPI *WindowsReplaceString)(P8HSTRING, P8HSTRING, P8HSTRING, P8HSTRING *);
    ULONG   (WINAPI *HSTRING_UserSize)(ULONG *, ULONG, P8HSTRING *);
    BYTE *  (WINAPI *HSTRING_UserMarshal)(ULONG *, BYTE *, P8HSTRING *);
    BYTE *  (WINAPI *HSTRING_UserUnmarshal)(ULONG *, BYTE *, P8HSTRING *);
    void    (WINAPI *HSTRING_UserFree)(ULONG *, P8HSTRING *);
    HRESULT (WINAPI *CoGetApartmentID)(int, ULONG *);
    HRESULT (WINAPI *CoTestCancel)(void);
    HRESULT (WINAPI *CoGetProcessIdentifier)(GUID *);
    HRESULT (WINAPI *CoQueryAuthenticationServices)(DWORD *, SOLE_AUTHENTICATION_SERVICE **);
    HRESULT (WINAPI *EnableHookObject)(BOOL, BOOL *);
    HRESULT (WINAPI *GetHookInterface)(IUnknown **);

    /* ole32 (ole32_ole1) */
    BOOL    (WINAPI *IsValidPtrIn)(const void *, UINT_PTR);
    BOOL    (WINAPI *IsValidPtrOut)(void *, UINT_PTR);
    BOOL    (WINAPI *IsValidIid)(REFIID);
    HRESULT (WINAPI *OpenOrCreateStream)(IStorage *, LPCWSTR, IStream **);
    HRESULT (WINAPI *GetDocumentBitStg)(IStorage *);
    HRESULT (WINAPI *SetDocumentBitStg)(IStorage *, BOOL);
    HRESULT (WINAPI *StgGetIFillLockBytesOnFile)(LPCWSTR, void **);

    /* rpcrt4 (ndr_ext) */
    void *  (WINAPI *NdrFullPointerXlatInit)(ULONG, int);
    void    (WINAPI *NdrFullPointerXlatFree)(void *);
    int     (WINAPI *NdrFullPointerQueryPointer)(void *, void *, BYTE, ULONG *);
    int     (WINAPI *NdrFullPointerQueryRefId)(void *, ULONG, BYTE, void **);
    RPC_STATUS (WINAPI *MesEncodeDynBufferHandleCreate)(char **, ULONG *, handle_t *);
    RPC_STATUS (WINAPI *MesDecodeBufferHandleCreate)(char *, ULONG, handle_t *);
    RPC_STATUS (WINAPI *MesHandleFree)(handle_t);

    /* atlthunk */
    void *  (WINAPI *AtlThunk_AllocateData)(void);
    void    (WINAPI *AtlThunk_InitData)(void *, void *, SIZE_T);
    WNDPROC (WINAPI *AtlThunk_DataToCode)(void *);
    void    (WINAPI *AtlThunk_FreeData)(void *);

    /* shlwapi ordinals & USReg */
    HRESULT (WINAPI *SHCreatePropertyBagOnMemory)(DWORD, REFIID, void **);
    HRESULT (WINAPI *SHPropertyBag_ReadStr)(IUnknown *, LPCWSTR, LPWSTR, int);
    HRESULT (WINAPI *SHPropertyBag_WriteStr)(IUnknown *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *SHPropertyBag_ReadLONG)(IUnknown *, LPCWSTR, LONG *);
    HRESULT (WINAPI *SHPropertyBag_WriteLONG)(IUnknown *, LPCWSTR, LONG);
    HRESULT (WINAPI *SHPropertyBag_Delete)(IUnknown *, LPCWSTR);
    BOOL    (WINAPI *SHIsSameObject)(IUnknown *, IUnknown *);
    int     (WINAPI *SHSearchMapInt)(const int *, const int *, int, int);
    DWORD   (WINAPI *GetUIVersion)(void);
    UINT    (WINAPI *WhichPlatform)(void);
    BOOL    (WINAPI *SHIsLowMemoryMachine)(DWORD);
    DWORD   (WINAPI *SHGetIniStringW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR);
    BOOL    (WINAPI *SHSetIniStringW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    LSTATUS (WINAPI *SHRegCreateUSKeyW)(LPCWSTR, REGSAM, P8HUSKEY, P8HUSKEY *, DWORD);
    LSTATUS (WINAPI *SHRegOpenUSKeyW)(LPCWSTR, REGSAM, P8HUSKEY, P8HUSKEY *, BOOL);
    LSTATUS (WINAPI *SHRegWriteUSValueW)(P8HUSKEY, LPCWSTR, DWORD, const void *, DWORD, DWORD);
    LSTATUS (WINAPI *SHRegQueryUSValueW)(P8HUSKEY, LPCWSTR, DWORD *, void *, DWORD *, BOOL, void *, DWORD);
    LSTATUS (WINAPI *SHRegDeleteUSValueW)(P8HUSKEY, LPCWSTR, DWORD);
    LSTATUS (WINAPI *SHRegDeleteEmptyUSKeyW)(P8HUSKEY, LPCWSTR, DWORD);
    LSTATUS (WINAPI *SHRegCloseUSKey)(P8HUSKEY);
    int     (WINAPI *SHRegGetIntW)(HKEY, LPCWSTR, int);
    HKEY    (WINAPI *SHRegDuplicateHKey)(HKEY);

    /* url.dll, shdocvw.dll, hhctrl.ocx */
    HRESULT (WINAPI *TranslateURLW)(LPCWSTR, DWORD, LPWSTR *);
    HRESULT (WINAPI *TranslateURLA)(LPCSTR, DWORD, LPSTR *);
    BOOL    (WINAPI *InetIsOffline)(DWORD);
    DWORD   (WINAPI *SetQueryNetSessionCount)(DWORD);
    HWND    (WINAPI *HtmlHelpW)(HWND, LPCWSTR, UINT, DWORD_PTR);

    /* windows.media.mediacontrol.dll & gamingtcui.dll */
    HRESULT (WINAPI *CreateRenderAudioStateMonitor)(void **);
    HRESULT (WINAPI *CreateCaptureAudioStateMonitor)(void **);
    HRESULT (WINAPI *CreateRenderAudioStateMonitorForCategory)(int, void **);
    HRESULT (WINAPI *CreateCaptureAudioStateMonitorForCategory)(int, void **);
    HRESULT (WINAPI *CheckGamingPrivilegeSilently)(UINT32, P8HSTRING, P8HSTRING, BOOL *);
    HRESULT (WINAPI *ProcessPendingGameUI)(BOOL);
    HRESULT (WINAPI *TryCancelPendingGameUI)(void);
} P8R6Api;

static P8R6Api g_api;

static void *p8r6_sym(HMODULE m, const char *name)
{
    return m ? (void *)GetProcAddress(m, name) : NULL;
}

static void *p8r6_ord(HMODULE m, WORD ord)
{
    return m ? (void *)GetProcAddress(m, (LPCSTR)(ULONG_PTR)ord) : NULL;
}

static void p8r6_load_apis(void)
{
    memset(&g_api, 0, sizeof g_api);
    g_api.h_combase    = LoadLibraryA("combase.dll");
    g_api.h_ole32      = GetModuleHandleA("ole32.dll");
    if (!g_api.h_ole32) g_api.h_ole32 = LoadLibraryA("ole32.dll");
    g_api.h_rpcrt4     = GetModuleHandleA("rpcrt4.dll");
    if (!g_api.h_rpcrt4) g_api.h_rpcrt4 = LoadLibraryA("rpcrt4.dll");
    g_api.h_atlthunk   = LoadLibraryA("atlthunk.dll");
    g_api.h_shlwapi    = GetModuleHandleA("shlwapi.dll");
    if (!g_api.h_shlwapi) g_api.h_shlwapi = LoadLibraryA("shlwapi.dll");
    g_api.h_url        = LoadLibraryA("url.dll");
    g_api.h_shdocvw    = LoadLibraryA("shdocvw.dll");
    g_api.h_hhctrl     = LoadLibraryA("hhctrl.ocx");
    g_api.h_audiostate = LoadLibraryA("windows.media.mediacontrol.dll");
    g_api.h_gamingtcui = LoadLibraryA("gamingtcui.dll");

    HMODULE cb = g_api.h_combase;
    if (cb) {
        g_api.RoInitialize                        = p8r6_sym(cb, "RoInitialize");
        g_api.RoUninitialize                      = p8r6_sym(cb, "RoUninitialize");
        g_api.RoGetActivationFactory              = p8r6_sym(cb, "RoGetActivationFactory");
        g_api.RoGetApartmentIdentifier            = p8r6_sym(cb, "RoGetApartmentIdentifier");
        g_api.RoOriginateErrorW                   = p8r6_sym(cb, "RoOriginateErrorW");
        g_api.RoCaptureErrorContext               = p8r6_sym(cb, "RoCaptureErrorContext");
        g_api.RoClearError                        = p8r6_sym(cb, "RoClearError");
        g_api.IsErrorPropagationEnabled           = p8r6_sym(cb, "IsErrorPropagationEnabled");
        g_api.GetRestrictedErrorInfo              = p8r6_sym(cb, "GetRestrictedErrorInfo");
        g_api.SetRestrictedErrorInfo              = p8r6_sym(cb, "SetRestrictedErrorInfo");
        g_api.WindowsCreateString                 = p8r6_sym(cb, "WindowsCreateString");
        g_api.WindowsCreateStringReference        = p8r6_sym(cb, "WindowsCreateStringReference");
        g_api.WindowsDeleteString                 = p8r6_sym(cb, "WindowsDeleteString");
        g_api.WindowsDuplicateString              = p8r6_sym(cb, "WindowsDuplicateString");
        g_api.WindowsConcatString                 = p8r6_sym(cb, "WindowsConcatString");
        g_api.WindowsSubstring                    = p8r6_sym(cb, "WindowsSubstring");
        g_api.WindowsSubstringWithSpecifiedLength = p8r6_sym(cb, "WindowsSubstringWithSpecifiedLength");
        g_api.WindowsTrimStringStart              = p8r6_sym(cb, "WindowsTrimStringStart");
        g_api.WindowsTrimStringEnd                = p8r6_sym(cb, "WindowsTrimStringEnd");
        g_api.WindowsCompareStringOrdinal         = p8r6_sym(cb, "WindowsCompareStringOrdinal");
        g_api.WindowsGetStringRawBuffer           = p8r6_sym(cb, "WindowsGetStringRawBuffer");
        g_api.WindowsGetStringLen                 = p8r6_sym(cb, "WindowsGetStringLen");
        g_api.WindowsIsStringEmpty                = p8r6_sym(cb, "WindowsIsStringEmpty");
        g_api.WindowsStringHasEmbeddedNull        = p8r6_sym(cb, "WindowsStringHasEmbeddedNull");
        g_api.WindowsReplaceString                = p8r6_sym(cb, "WindowsReplaceString");
        g_api.HSTRING_UserSize                    = p8r6_sym(cb, "HSTRING_UserSize");
        g_api.HSTRING_UserMarshal                 = p8r6_sym(cb, "HSTRING_UserMarshal");
        g_api.HSTRING_UserUnmarshal               = p8r6_sym(cb, "HSTRING_UserUnmarshal");
        g_api.HSTRING_UserFree                    = p8r6_sym(cb, "HSTRING_UserFree");
        g_api.CoGetApartmentID                    = p8r6_sym(cb, "CoGetApartmentID");
        g_api.CoTestCancel                        = p8r6_sym(cb, "CoTestCancel");
        g_api.CoGetProcessIdentifier              = p8r6_sym(cb, "CoGetProcessIdentifier");
        g_api.CoQueryAuthenticationServices       = p8r6_sym(cb, "CoQueryAuthenticationServices");
        g_api.EnableHookObject                    = p8r6_sym(cb, "EnableHookObject");
        g_api.GetHookInterface                    = p8r6_sym(cb, "GetHookInterface");
    }

    HMODULE o32 = g_api.h_ole32;
    if (o32) {
        g_api.IsValidPtrIn               = p8r6_sym(o32, "IsValidPtrIn");
        g_api.IsValidPtrOut              = p8r6_sym(o32, "IsValidPtrOut");
        g_api.IsValidIid                 = p8r6_sym(o32, "IsValidIid");
        g_api.OpenOrCreateStream         = p8r6_sym(o32, "OpenOrCreateStream");
        g_api.GetDocumentBitStg          = p8r6_sym(o32, "GetDocumentBitStg");
        g_api.SetDocumentBitStg          = p8r6_sym(o32, "SetDocumentBitStg");
        g_api.StgGetIFillLockBytesOnFile = p8r6_sym(o32, "StgGetIFillLockBytesOnFile");
    }

    HMODULE rpc = g_api.h_rpcrt4;
    if (rpc) {
        g_api.NdrFullPointerXlatInit         = p8r6_sym(rpc, "NdrFullPointerXlatInit");
        g_api.NdrFullPointerXlatFree         = p8r6_sym(rpc, "NdrFullPointerXlatFree");
        g_api.NdrFullPointerQueryPointer     = p8r6_sym(rpc, "NdrFullPointerQueryPointer");
        g_api.NdrFullPointerQueryRefId       = p8r6_sym(rpc, "NdrFullPointerQueryRefId");
        g_api.MesEncodeDynBufferHandleCreate = p8r6_sym(rpc, "MesEncodeDynBufferHandleCreate");
        g_api.MesDecodeBufferHandleCreate    = p8r6_sym(rpc, "MesDecodeBufferHandleCreate");
        g_api.MesHandleFree                  = p8r6_sym(rpc, "MesHandleFree");
    }

    HMODULE atl = g_api.h_atlthunk;
    if (atl) {
        g_api.AtlThunk_AllocateData = p8r6_sym(atl, "AtlThunk_AllocateData");
        g_api.AtlThunk_InitData     = p8r6_sym(atl, "AtlThunk_InitData");
        g_api.AtlThunk_DataToCode   = p8r6_sym(atl, "AtlThunk_DataToCode");
        g_api.AtlThunk_FreeData     = p8r6_sym(atl, "AtlThunk_FreeData");
    }

    HMODULE shl = g_api.h_shlwapi;
    if (shl) {
        g_api.SHCreatePropertyBagOnMemory = p8r6_ord(shl, 477);
        g_api.SHPropertyBag_ReadStr       = p8r6_ord(shl, 494);
        g_api.SHPropertyBag_WriteStr      = p8r6_ord(shl, 495);
        g_api.SHPropertyBag_ReadLONG      = p8r6_ord(shl, 496);
        g_api.SHPropertyBag_WriteLONG     = p8r6_ord(shl, 497);
        g_api.SHPropertyBag_Delete        = p8r6_ord(shl, 535);
        g_api.SHIsSameObject              = p8r6_ord(shl, 171);
        g_api.SHSearchMapInt              = p8r6_ord(shl, 198);
        g_api.WhichPlatform               = p8r6_ord(shl, 276);
        g_api.SHGetIniStringW             = p8r6_ord(shl, 294);
        g_api.SHSetIniStringW             = p8r6_ord(shl, 295);
        g_api.GetUIVersion                = p8r6_ord(shl, 542);
        g_api.SHIsLowMemoryMachine        = p8r6_sym(shl, "SHIsLowMemoryMachine");
        g_api.SHRegCreateUSKeyW           = p8r6_sym(shl, "SHRegCreateUSKeyW");
        g_api.SHRegOpenUSKeyW             = p8r6_sym(shl, "SHRegOpenUSKeyW");
        g_api.SHRegWriteUSValueW          = p8r6_sym(shl, "SHRegWriteUSValueW");
        g_api.SHRegQueryUSValueW          = p8r6_sym(shl, "SHRegQueryUSValueW");
        g_api.SHRegDeleteUSValueW         = p8r6_sym(shl, "SHRegDeleteUSValueW");
        g_api.SHRegDeleteEmptyUSKeyW      = p8r6_sym(shl, "SHRegDeleteEmptyUSKeyW");
        g_api.SHRegCloseUSKey             = p8r6_sym(shl, "SHRegCloseUSKey");
        g_api.SHRegGetIntW                = p8r6_sym(shl, "SHRegGetIntW");
        g_api.SHRegDuplicateHKey          = p8r6_sym(shl, "SHRegDuplicateHKey");
    }

    if (g_api.h_url) {
        g_api.TranslateURLW = p8r6_sym(g_api.h_url, "TranslateURLW");
        g_api.TranslateURLA = p8r6_sym(g_api.h_url, "TranslateURLA");
        g_api.InetIsOffline = p8r6_sym(g_api.h_url, "InetIsOffline");
    }
    if (g_api.h_shdocvw) {
        g_api.SetQueryNetSessionCount = p8r6_sym(g_api.h_shdocvw, "SetQueryNetSessionCount");
    }
    if (g_api.h_hhctrl) {
        g_api.HtmlHelpW = p8r6_sym(g_api.h_hhctrl, "HtmlHelpW");
    }
    if (g_api.h_audiostate) {
        g_api.CreateRenderAudioStateMonitor             = p8r6_sym(g_api.h_audiostate, "CreateRenderAudioStateMonitor");
        g_api.CreateCaptureAudioStateMonitor            = p8r6_sym(g_api.h_audiostate, "CreateCaptureAudioStateMonitor");
        g_api.CreateRenderAudioStateMonitorForCategory  = p8r6_sym(g_api.h_audiostate, "CreateRenderAudioStateMonitorForCategory");
        g_api.CreateCaptureAudioStateMonitorForCategory = p8r6_sym(g_api.h_audiostate, "CreateCaptureAudioStateMonitorForCategory");
    }
    if (g_api.h_gamingtcui) {
        g_api.CheckGamingPrivilegeSilently = p8r6_sym(g_api.h_gamingtcui, "CheckGamingPrivilegeSilently");
        g_api.ProcessPendingGameUI         = p8r6_sym(g_api.h_gamingtcui, "ProcessPendingGameUI");
        g_api.TryCancelPendingGameUI       = p8r6_sym(g_api.h_gamingtcui, "TryCancelPendingGameUI");
    }
}

static void p8r6_unload_apis(void)
{
    if (g_api.h_gamingtcui) FreeLibrary(g_api.h_gamingtcui);
    if (g_api.h_audiostate) FreeLibrary(g_api.h_audiostate);
    if (g_api.h_hhctrl)     FreeLibrary(g_api.h_hhctrl);
    if (g_api.h_shdocvw)    FreeLibrary(g_api.h_shdocvw);
    if (g_api.h_url)        FreeLibrary(g_api.h_url);
    if (g_api.h_atlthunk)   FreeLibrary(g_api.h_atlthunk);
    if (g_api.h_combase)    FreeLibrary(g_api.h_combase);
}

static uint64_t hash_wstr(const WCHAR *s)
{
    return s ? sf_hash_bytes(s, wcslen(s) * sizeof(WCHAR)) : 0ULL;
}

static uint64_t mix_h(uint64_t a, uint64_t b)
{
    return (a * 0x9E3779B97F4A7C15ULL) ^ (b + (a >> 29));
}

static uint64_t hash_variant(const VARIANT *v)
{
    if (!v) return 0ULL;
    uint64_t h = sf_hash_bytes(&v->vt, sizeof v->vt);
    switch (V_VT(v)) {
    case VT_EMPTY:
    case VT_NULL:
        return h;
    case VT_I2:
        return h ^ sf_hash_bytes(&V_I2(v), sizeof V_I2(v));
    case VT_I4:
    case VT_ERROR:
        return h ^ sf_hash_bytes(&V_I4(v), sizeof V_I4(v));
    case VT_BOOL:
        return h ^ sf_hash_bytes(&V_BOOL(v), sizeof V_BOOL(v));
    case VT_R4: {
        float f = V_R4(v);
        if (f == 0.0f) f = 0.0f; /* normalize -0.0 */
        return h ^ sf_hash_bytes(&f, sizeof f);
    }
    case VT_R8:
    case VT_DATE: {
        double d = V_R8(v);
        if (d == 0.0) d = 0.0;
        return h ^ sf_hash_bytes(&d, sizeof d);
    }
    case VT_CY:
        return h ^ sf_hash_bytes(&V_CY(v).int64, sizeof V_CY(v).int64);
    case VT_DECIMAL: {
        DECIMAL dec = V_DECIMAL(v);
        dec.wReserved = 0;
        return h ^ sf_hash_bytes(&dec, sizeof dec);
    }
    case VT_BSTR:
        return h ^ hash_wstr(V_BSTR(v));
    default:
        return h;
    }
}

/* Convert arbitrary mutated bytes into a bounded, NUL-terminated printable/edge WCHAR string */
static size_t bytes_to_mut_wstr(const uint8_t *src, size_t len, WCHAR *dst, size_t cap)
{
    if (!dst || cap == 0) return 0;
    size_t n = len < (cap - 1) ? len : (cap - 1);
    for (size_t i = 0; i < n; i++) {
        uint8_t b = src[i];
        dst[i] = (b == 0) ? L'_' : (WCHAR)b;
    }
    dst[n] = 0;
    return n;
}

/* Cap test-only RPC unmarshal callback so mutated NDR MaxCount fails deterministically with OOM */
static void *WINAPI p8r6_rpc_alloc(size_t sz) { return (sz > 65536u) ? NULL : HeapAlloc(GetProcessHeap(), 0, sz); }
static void  WINAPI p8r6_rpc_free(void *p)    { if (p) HeapFree(GetProcessHeap(), 0, p); }

typedef struct { volatile LONG stop; } P8R6MtCtx;

/* =========================================================================
 * POOL 1: com_ole
 * Covers: oleaut32_var, oleaut32_num, oleaut32_hash, oleaut32_record,
 *         ole32_comcat, ole32_ole, ole32_ole1, ole32_oleobj,
 *         combase_proxy_ext, combase_winrt_co_ext, ndr_call, ndr_ext, atlthunk
 * ========================================================================= */

/* Minimal mock IUnknown for shlwapi_com & OLE/WinRT probes */
typedef struct {
    IUnknown unk;
    LONG refs;
} P8Unk;

static HRESULT WINAPI p8u_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((P8Unk *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p8u_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((P8Unk *)s)->refs); }
static ULONG WINAPI p8u_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((P8Unk *)s)->refs); }
static IUnknownVtbl g_p8u_vtbl = { p8u_qi, p8u_ar, p8u_rl };

/* Mock IPersistStorage + IRunnableObject for OleSave / OleRun / OleIsRunning / OleSetContainedObject */
typedef struct P8OleMock {
    const IPersistStorageVtbl *ps_vtbl;
    const IRunnableObjectVtbl *ro_vtbl;
    LONG refs;
    int  running;
    int  contained;
    int  saved_count;
} P8OleMock;

static P8OleMock *p8om_from_ro(IRunnableObject *p)
{
    return (P8OleMock *)((char *)p - offsetof(P8OleMock, ro_vtbl));
}
static HRESULT WINAPI p8om_qi_impl(P8OleMock *m, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) || IsEqualIID(r, &IID_IPersistStorage)) {
        InterlockedIncrement(&m->refs);
        *o = &m->ps_vtbl;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IRunnableObject)) {
        InterlockedIncrement(&m->refs);
        *o = &m->ro_vtbl;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI p8om_ps_qi(IPersistStorage *s, REFIID r, void **o) { return p8om_qi_impl((P8OleMock *)s, r, o); }
static ULONG   WINAPI p8om_ps_ar(IPersistStorage *s) { return (ULONG)InterlockedIncrement(&((P8OleMock *)s)->refs); }
static ULONG   WINAPI p8om_ps_rl(IPersistStorage *s) { return (ULONG)InterlockedDecrement(&((P8OleMock *)s)->refs); }
static HRESULT WINAPI p8om_get_clsid(IPersistStorage *s, CLSID *c) { (void)s; if (!c) return E_POINTER; *c = kCLSID_SynthTest; return S_OK; }
static HRESULT WINAPI p8om_is_dirty(IPersistStorage *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8om_init_new(IPersistStorage *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI p8om_load(IPersistStorage *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI p8om_save(IPersistStorage *s, IStorage *stg, BOOL same)
{
    (void)same;
    P8OleMock *m = (P8OleMock *)s;
    if (!stg) return E_INVALIDARG;
    IStream *stm = NULL;
    HRESULT hr = IStorage_CreateStream(stg, L"P8Payload", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    if (SUCCEEDED(hr) && stm) {
        ULONG wr = 0;
        const char data[8] = "P8R6OLE";
        IStream_Write(stm, data, 8, &wr);
        IStream_Release(stm);
        m->saved_count++;
    }
    return hr;
}
static HRESULT WINAPI p8om_save_done(IPersistStorage *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI p8om_hands_off(IPersistStorage *s) { (void)s; return S_OK; }

static HRESULT WINAPI p8om_ro_qi(IRunnableObject *s, REFIID r, void **o) { return p8om_qi_impl(p8om_from_ro(s), r, o); }
static ULONG   WINAPI p8om_ro_ar(IRunnableObject *s) { return (ULONG)InterlockedIncrement(&p8om_from_ro(s)->refs); }
static ULONG   WINAPI p8om_ro_rl(IRunnableObject *s) { return (ULONG)InterlockedDecrement(&p8om_from_ro(s)->refs); }
static HRESULT WINAPI p8om_ro_get_class(IRunnableObject *s, LPCLSID c) { (void)s; if (!c) return E_POINTER; *c = kCLSID_SynthTest; return S_OK; }
static HRESULT WINAPI p8om_ro_run(IRunnableObject *s, LPBINDCTX bc) { (void)bc; p8om_from_ro(s)->running = 1; return S_OK; }
static BOOL    WINAPI p8om_ro_is_running(IRunnableObject *s) { return p8om_from_ro(s)->running ? TRUE : FALSE; }
static HRESULT WINAPI p8om_ro_lock(IRunnableObject *s, BOOL lk, BOOL lu) { (void)s; (void)lk; (void)lu; return S_OK; }
static HRESULT WINAPI p8om_ro_contained(IRunnableObject *s, BOOL f) { p8om_from_ro(s)->contained = f ? 1 : 0; return S_OK; }

static const IPersistStorageVtbl g_p8om_ps_vtbl = {
    p8om_ps_qi, p8om_ps_ar, p8om_ps_rl, p8om_get_clsid, p8om_is_dirty,
    p8om_init_new, p8om_load, p8om_save, p8om_save_done, p8om_hands_off
};
static const IRunnableObjectVtbl g_p8om_ro_vtbl = {
    p8om_ro_qi, p8om_ro_ar, p8om_ro_rl, p8om_ro_get_class,
    p8om_ro_run, p8om_ro_is_running, p8om_ro_lock, p8om_ro_contained
};

/* ATLThunk test callback (substitutes first param with fixed sentinel 0x13572468) */
static uintptr_t g_atl_got_first = 0;
static LRESULT CALLBACK p8r6_atl_thunk_cb(HWND first, UINT msg, WPARAM wp, LPARAM lp)
{
    g_atl_got_first = (uintptr_t)first;
    return (LRESULT)((msg & 0xFFFFu) + (UINT)wp + (UINT)lp);
}

/* Helper to initialize a deterministic MIDL_STUB_MESSAGE for NDR probes */
static void p8r6_init_ndr_msg(MIDL_STUB_MESSAGE *msg, MIDL_STUB_DESC *sd, RPC_MESSAGE *rm,
                              BYTE *buf, ULONG cap)
{
    memset(msg, 0, sizeof *msg);
    memset(sd, 0, sizeof *sd);
    memset(rm, 0, sizeof *rm);
    sd->pfnAllocate = p8r6_rpc_alloc;
    sd->pfnFree     = p8r6_rpc_free;
    sd->Version     = 0x50002u;
    rm->Buffer       = buf;
    rm->BufferLength = cap;
    rm->DataRepresentation = 0x00000010u; /* NDR little-endian ASCII IEEE */
    msg->RpcMsg       = rm;
    msg->Buffer       = buf;
    msg->BufferStart  = buf;
    msg->BufferEnd    = buf + cap;
    msg->BufferLength = 0;
    msg->StubDesc     = sd;
    msg->pfnAllocate  = p8r6_rpc_alloc;
    msg->pfnFree      = p8r6_rpc_free;
}

static int run_com_ole_stage1(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "com_ole";
    uint32_t step = 0;

    /* 1. oleaut32_var: VarAdd/Sub/Mul/Div/Mod/Cmp/Neg/Abs/Round/Format/Date */
    {
        VARIANT a, b, r;
        VariantInit(&a); VariantInit(&b); VariantInit(&r);
        V_VT(&a) = VT_I4; V_I4(&a) = 100;
        V_VT(&b) = VT_I4; V_I4(&b) = 7;

        HRESULT hadd = VarAdd(&a, &b, &r);
        uint64_t ha = SUCCEEDED(hadd) ? hash_variant(&r) : 0; VariantClear(&r);
        HRESULT hsub = VarSub(&a, &b, &r);
        uint64_t hs = SUCCEEDED(hsub) ? hash_variant(&r) : 0; VariantClear(&r);
        HRESULT hmul = VarMul(&a, &b, &r);
        uint64_t hm = SUCCEEDED(hmul) ? hash_variant(&r) : 0; VariantClear(&r);
        HRESULT hdiv = VarDiv(&a, &b, &r);
        uint64_t hd = SUCCEEDED(hdiv) ? hash_variant(&r) : 0; VariantClear(&r);
        HRESULT hmod = VarMod(&a, &b, &r);
        uint64_t hmo = SUCCEEDED(hmod) ? hash_variant(&r) : 0; VariantClear(&r);
        HRESULT hcmp = VarCmp(&a, &b, P8R6_LCID_US, 0);
        HRESULT hneg = VarNeg(&a, &r);
        uint64_t hn = SUCCEEDED(hneg) ? hash_variant(&r) : 0; VariantClear(&r);
        V_I4(&a) = -42;
        HRESULT habs = VarAbs(&a, &r);
        uint64_t hab = SUCCEEDED(habs) ? hash_variant(&r) : 0; VariantClear(&r);
        V_VT(&a) = VT_R8; V_R8(&a) = 3.14159;
        HRESULT hrnd = VarRound(&a, 2, &r);
        uint64_t hrn = SUCCEEDED(hrnd) ? hash_variant(&r) : 0; VariantClear(&r);

        sf_set_ctx(cfg, pool, 0, step, "var_arith_base");
        sf_log_step(cfg, pool, 0, step++, "var_arith_base",
                    (int64_t)(hadd | hsub | hmul | hdiv | hmod | hneg | habs | hrnd), (DWORD)hcmp,
                    "h=%016llx", (unsigned long long)(ha ^ hs ^ hm ^ hd ^ hmo ^ hn ^ hab ^ hrn));

        /* Div-by-zero, overflow, NULL pointer boundary */
        V_VT(&a) = VT_I4; V_I4(&a) = 0x7FFFFFFF;
        V_VT(&b) = VT_I4; V_I4(&b) = 0;
        HRESULT hdz = VarDiv(&a, &b, &r); VariantClear(&r);
        HRESULT hmz = VarMod(&a, &b, &r); VariantClear(&r);
        V_I4(&b) = 1;
        HRESULT hov = VarAdd(&a, &b, &r); /* promotes I4->R8 on Win11 */
        VARTYPE ov_vt = V_VT(&r);
        VariantClear(&r);
        volatile HRESULT hnull = 0;
        volatile DWORD seh = 0;
        SF_TRY { hnull = VarAdd(NULL, &b, &r); } SF_CATCH(seh) { hnull = E_POINTER; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "var_arith_edge", hdz, (DWORD)hmz,
                    "ov=0x%lx,vt=%u,nu=0x%lx,seh=0x%lx",
                    (unsigned long)hov, (unsigned)ov_vt, (unsigned long)hnull, (unsigned long)seh);

        /* VarFormat (locale-independent format strings) + VarDateFromStr/VarUdateFromDate/VarDateFromUdate */
        V_VT(&a) = VT_I4; V_I4(&a) = 42;
        BSTR fb1 = NULL, fb2 = NULL;
        HRESULT hf1 = VarFormat(&a, L"0000", 1, 1, 0, &fb1);
        uint64_t hfb1 = hash_wstr(fb1); if (fb1) SysFreeString(fb1);
        V_VT(&a) = VT_BSTR; V_BSTR(&a) = SysAllocString(L"AbC");
        HRESULT hf2 = VarFormat(&a, L">", 1, 1, 0, &fb2);
        uint64_t hfb2 = hash_wstr(fb2); if (fb2) SysFreeString(fb2);
        VariantClear(&a);

        DATE dt = 0.0;
        HRESULT hds = VarDateFromStr(L"2026-07-04 12:30:45", P8R6_LCID_US, 0, &dt);
        UDATE ud; memset(&ud, 0, sizeof ud);
        HRESULT hud = SUCCEEDED(hds) ? VarUdateFromDate(dt, 0, &ud) : E_FAIL;
        DATE dt2 = 0.0;
        HRESULT hdu = SUCCEEDED(hud) ? VarDateFromUdate(&ud, 0, &dt2) : E_FAIL;
        DATE dt_bad = 0.0;
        HRESULT hdb = VarDateFromStr(L"not-a-date", P8R6_LCID_US, 0, &dt_bad);
        sf_log_step(cfg, pool, 0, step++, "var_fmt_date", hf1 | hf2 | hds | hud | hdu, (DWORD)hdb,
                    "hf=%016llx,y=%u,m=%u,d=%u,eq=%d",
                    (unsigned long long)(hfb1 ^ hfb2),
                    (unsigned)ud.st.wYear, (unsigned)ud.st.wMonth, (unsigned)ud.st.wDay,
                    (dt == dt2) ? 1 : 0);
    }

    /* 2. oleaut32_num: VarDec*, VarCy*, VarParseNumFromStr, VarNumFromParseNum */
    {
        DECIMAL d1, d2, dr;
        memset(&d1, 0, sizeof d1); memset(&d2, 0, sizeof d2); memset(&dr, 0, sizeof dr);
        VarDecFromI4(12345, &d1);
        VarDecFromI4(67, &d2);
        HRESULT hda = VarDecAdd(&d1, &d2, &dr);
        uint64_t h1 = sf_hash_bytes(&dr.Lo64, sizeof dr.Lo64);
        HRESULT hdm = VarDecMul(&d1, &d2, &dr);
        uint64_t h2 = sf_hash_bytes(&dr.Lo64, sizeof dr.Lo64);
        HRESULT hds = VarDecSub(&d1, &d2, &dr);
        HRESULT hdd = VarDecDiv(&d1, &d2, &dr);
        HRESULT hdc = VarDecCmp(&d1, &d2);

        CY c1, c2, cr;
        c1.int64 = 123450000LL; c2.int64 = 50000LL; cr.int64 = 0;
        HRESULT hca = VarCyAdd(c1, c2, &cr);
        int64_t ca_v = cr.int64;
        HRESULT hcm = VarCyMul(c1, c2, &cr);
        int64_t cm_v = cr.int64;
        HRESULT hcs = VarCySub(c1, c2, &cr);
        HRESULT hcc = VarCyCmp(c1, c2);

        NUMPARSE np; memset(&np, 0, sizeof np);
        np.cDig = 32;
        np.dwInFlags = NUMPRS_STD;
        BYTE digs[32]; memset(digs, 0, sizeof digs);
        HRESULT hpn = VarParseNumFromStr(L"-1234.56", P8R6_LCID_US, 0, &np, digs);
        VARIANT pv; VariantInit(&pv);
        HRESULT hnp = SUCCEEDED(hpn) ? VarNumFromParseNum(&np, digs, VTBIT_R8 | VTBIT_DECIMAL, &pv) : E_FAIL;
        uint64_t hpv = SUCCEEDED(hnp) ? hash_variant(&pv) : 0;
        VariantClear(&pv);

        sf_log_step(cfg, pool, 0, step++, "var_dec_cy_parse",
                    hda | hdm | hds | hdd | hca | hcm | hcs | hpn | hnp, (DWORD)(hdc ^ (hcc << 4)),
                    "h=%016llx,ca=%lld,cm=%lld",
                    (unsigned long long)(h1 ^ h2 ^ hpv), (long long)ca_v, (long long)cm_v);
    }

    /* 3. oleaut32_hash: LHashValOfNameSys & LHashValOfNameSysA */
    {
        ULONG hw1 = LHashValOfNameSys(SYS_WIN32, P8R6_LCID_US, L"QueryInterface");
        ULONG hw2 = LHashValOfNameSys(SYS_WIN64, P8R6_LCID_US, L"queryinterface");
        ULONG ha1 = LHashValOfNameSysA(SYS_WIN32, P8R6_LCID_US, "QueryInterface");
        ULONG hem = LHashValOfNameSys(SYS_WIN32, P8R6_LCID_US, L"");
        sf_log_step(cfg, pool, 0, step++, "lhash_name", (int64_t)hw1, hw2,
                    "a=0x%lx,e=0x%lx,eq=%d", (unsigned long)ha1, (unsigned long)hem, (hw1 == hw2 && hw1 == ha1) ? 1 : 0);
    }

    /* 4. oleaut32_record: GetRecordInfoFromTypeInfo + GetRecordInfoFromGuids */
    {
        WCHAR tlb_path[MAX_PATH];
        _snwprintf(tlb_path, MAX_PATH, L"%ls\\p8r6_rec.tlb", tmp_dir);
        tlb_path[MAX_PATH - 1] = 0;

        HRESULT hrec_guid = E_FAIL;
        IRecordInfo *ri_bad = NULL;
        hrec_guid = GetRecordInfoFromGuids(&kGuidLibRec, 1, 0, P8R6_LCID_US, &kGuidTypeRec, &ri_bad);
        if (ri_bad) IRecordInfo_Release(ri_bad);

        HRESULT hrec_ti = E_FAIL;
        ULONG rec_sz = 0, nf = 0;
        LONG got_id = 0;
        ICreateTypeLib2 *ctl = NULL;
        if (CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl) == S_OK && ctl) {
            ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"P8R6RecLib");
            ICreateTypeLib2_SetGuid(ctl, &kGuidLibRec);
            ICreateTypeInfo *cti = NULL;
            if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"P8R6Struct", TKIND_RECORD, &cti) == S_OK && cti) {
                ICreateTypeInfo_SetGuid(cti, &kGuidTypeRec);
                VARDESC vd; memset(&vd, 0, sizeof vd);
                vd.memid = 0; vd.varkind = VAR_PERINSTANCE;
                vd.elemdescVar.tdesc.vt = VT_I4;
                ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
                ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"id");
                memset(&vd, 0, sizeof vd);
                vd.memid = 1; vd.varkind = VAR_PERINSTANCE;
                vd.oInst = (ULONG)sizeof(void *);
                vd.elemdescVar.tdesc.vt = VT_BSTR;
                ICreateTypeInfo_AddVarDesc(cti, 1, &vd);
                ICreateTypeInfo_SetVarName(cti, 1, (LPOLESTR)L"label");
                ICreateTypeInfo_LayOut(cti);
                ICreateTypeInfo_Release(cti);
            }
            ICreateTypeLib2_SaveAllChanges(ctl);
            ICreateTypeLib2_Release(ctl);
        }
        ITypeLib *tl = NULL;
        if (LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl) == S_OK && tl) {
            ITypeInfo *ti = NULL;
            if (ITypeLib_GetTypeInfo(tl, 0, &ti) == S_OK && ti) {
                IRecordInfo *ri = NULL;
                hrec_ti = GetRecordInfoFromTypeInfo(ti, &ri);
                if (SUCCEEDED(hrec_ti) && ri) {
                    IRecordInfo_GetSize(ri, &rec_sz);
                    IRecordInfo_GetFieldNames(ri, &nf, NULL);
                    void *rec = IRecordInfo_RecordCreate(ri);
                    if (rec) {
                        VARIANT vi, vo; VariantInit(&vi); VariantInit(&vo);
                        V_VT(&vi) = VT_I4; V_I4(&vi) = 777;
                        IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"id", &vi);
                        if (SUCCEEDED(IRecordInfo_GetField(ri, rec, L"id", &vo)) && V_VT(&vo) == VT_I4)
                            got_id = V_I4(&vo);
                        VariantClear(&vo);
                        IRecordInfo_RecordDestroy(ri, rec);
                    }
                    IRecordInfo_Release(ri);
                }
                ITypeInfo_Release(ti);
            }
            ITypeLib_Release(tl);
        }
        DeleteFileW(tlb_path);
        sf_log_step(cfg, pool, 0, step++, "record_info", hrec_ti, (DWORD)hrec_guid,
                    "sz=%lu,nf=%lu,id=%ld", (unsigned long)rec_sz, (unsigned long)nf, (long)got_id);
    }

    /* 5. ole32_comcat: ICatInformation safe read-only queries + CLSID_ManualResetEvent */
    {
        ICatInformation *ci = NULL;
        HRESULT hci = CoCreateInstance(&kCLSID_StdCatMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ICatInformation, (void **)&ci);
        HRESULT his = E_FAIL, hdesc = E_FAIL, henum = E_FAIL, hreg_qi = E_FAIL;
        ULONG enum_cnt = 0;
        if (SUCCEEDED(hci) && ci) {
            CATID cid = kCATID_SynthNone;
            his = ICatInformation_IsClassOfCategories(ci, &kCLSID_SynthTest, 1, &cid, 0, NULL);
            LPWSTR desc = NULL;
            hdesc = ICatInformation_GetCategoryDesc(ci, &cid, P8R6_LCID_US, &desc);
            if (desc) CoTaskMemFree(desc);
            IEnumGUID *eg = NULL;
            henum = ICatInformation_EnumClassesOfCategories(ci, 1, &cid, 0, NULL, &eg);
            if (SUCCEEDED(henum) && eg) {
                GUID g; ULONG got = 0;
                if (IEnumGUID_Next(eg, 1, &g, &got) == S_OK) enum_cnt = got;
                IEnumGUID_Release(eg);
            }
            ICatRegister *cr = NULL;
            hreg_qi = ICatInformation_QueryInterface(ci, &kIID_ICatRegister, (void **)&cr);
            if (cr) ICatRegister_Release(cr);
            ICatInformation_Release(ci);
        }
        ISynchronize *syn = NULL;
        HRESULT hsyn = CoCreateInstance(&kCLSID_ManualResetEv, NULL, CLSCTX_INPROC_SERVER, &kIID_ISynchronize, (void **)&syn);
        HRESULT hw0 = E_FAIL, hw1 = E_FAIL;
        if (SUCCEEDED(hsyn) && syn) {
            hw0 = ISynchronize_Wait(syn, 0, 0);
            ISynchronize_Signal(syn);
            hw1 = ISynchronize_Wait(syn, 0, 0);
            ISynchronize_Reset(syn);
            ISynchronize_Release(syn);
        }
        sf_log_step(cfg, pool, 0, step++, "comcat_sync", hci | hreg_qi | hsyn, (DWORD)his,
                    "desc=0x%lx,en=0x%lx,cnt=%lu,w=%lx/%lx",
                    (unsigned long)hdesc, (unsigned long)henum, (unsigned long)enum_cnt,
                    (unsigned long)hw0, (unsigned long)hw1);
    }

    /* 6. ole32_ole + ole32_ole1 + ole32_oleobj */
    {
        P8OleMock mock = { &g_p8om_ps_vtbl, &g_p8om_ro_vtbl, 1, 0, 0, 0 };
        BOOL r0 = OleIsRunning((IOleObject *)&mock.ps_vtbl);
        HRESULT hrun = OleRun((IUnknown *)&mock.ps_vtbl);
        BOOL r1 = OleIsRunning((IOleObject *)&mock.ps_vtbl);
        HRESULT hcnt = OleSetContainedObject((IUnknown *)&mock.ps_vtbl, TRUE);

        IStorage *stg = NULL;
        HRESULT hstg = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
        HRESULT hsave = E_FAIL, hrcls = E_FAIL, hfmt = E_FAIL, hcvt = E_FAIL, hdoc = E_FAIL, hload = E_FAIL;
        int cls_eq = 0, fmt_ok = 0;
        if (SUCCEEDED(hstg) && stg) {
            hsave = OleSave((IPersistStorage *)&mock.ps_vtbl, stg, TRUE);
            CLSID out_c; memset(&out_c, 0, sizeof out_c);
            hrcls = ReadClassStg(stg, &out_c);
            cls_eq = IsEqualCLSID(&out_c, &kCLSID_SynthTest) ? 1 : 0;
            HRESULT hwf = WriteFmtUserTypeStg(stg, CF_TEXT, (LPOLESTR)L"P8R6Doc");
            CLIPFORMAT cf = 0; LPOLESTR ut = NULL;
            hfmt = ReadFmtUserTypeStg(stg, &cf, &ut);
            if (SUCCEEDED(hwf) && SUCCEEDED(hfmt) && cf == CF_TEXT && ut && wcscmp(ut, L"P8R6Doc") == 0) fmt_ok = 1;
            if (ut) CoTaskMemFree(ut);
            SetConvertStg(stg, TRUE);
            hcvt = GetConvertStg(stg);
            if (g_api.SetDocumentBitStg && g_api.GetDocumentBitStg) {
                g_api.SetDocumentBitStg(stg, TRUE);
                hdoc = g_api.GetDocumentBitStg(stg);
            }
            if (g_api.OpenOrCreateStream) {
                IStream *os = NULL;
                if (SUCCEEDED(g_api.OpenOrCreateStream(stg, L"P8Extra", &os)) && os) IStream_Release(os);
            }
            /* OleLoad on unregistered synthetic CLSID returns REGDB_E_CLASSNOTREG */
            void *loaded = NULL;
            hload = OleLoad(stg, &IID_IUnknown, NULL, &loaded);
            if (loaded) IUnknown_Release((IUnknown *)loaded);
            IStorage_Release(stg);
        }
        IUnknown *defh = NULL;
        HRESULT hdef = OleCreateDefaultHandler(&kCLSID_SynthTest, NULL, &IID_IUnknown, (void **)&defh);
        if (defh) IUnknown_Release(defh);

        IDataAdviseHolder *dah = NULL;
        IOleAdviseHolder *oah = NULL;
        HRESULT hdah = CreateDataAdviseHolder(&dah);
        HRESULT hoah = CreateOleAdviseHolder(&oah);
        if (dah) IDataAdviseHolder_Release(dah);
        if (oah) IOleAdviseHolder_Release(oah);

        BOOL vp1 = g_api.IsValidPtrIn  ? g_api.IsValidPtrIn(&mock, sizeof mock) : FALSE;
        BOOL vp0 = g_api.IsValidPtrIn  ? g_api.IsValidPtrIn(NULL, 4) : FALSE;
        BOOL vo1 = g_api.IsValidPtrOut ? g_api.IsValidPtrOut(&mock, sizeof mock) : FALSE;
        BOOL vi1 = g_api.IsValidIid    ? g_api.IsValidIid(&IID_IUnknown) : FALSE;
        volatile HRESULT hfill = E_NOTIMPL;
        volatile DWORD seh_fl = 0;
        if (g_api.StgGetIFillLockBytesOnFile) {
            SF_TRY { hfill = g_api.StgGetIFillLockBytesOnFile(NULL, NULL); }
            SF_CATCH(seh_fl) { hfill = E_POINTER; }
            SF_TRY_END;
        }

        sf_log_step(cfg, pool, 0, step++, "ole_stg_handler",
                    hrun | hcnt | hsave | hrcls | hfmt | hdef | hdah | hoah, (DWORD)hload,
                    "r=%d/%d,c=%d,f=%d,cv=0x%lx,db=0x%lx,vp=%d/%d/%d/%d,fl=0x%lx/0x%lx",
                    r0 ? 1 : 0, r1 ? 1 : 0, cls_eq, fmt_ok,
                    (unsigned long)hcvt, (unsigned long)hdoc,
                    vp1 ? 1 : 0, vp0 ? 1 : 0, vo1 ? 1 : 0, vi1 ? 1 : 0,
                    (unsigned long)hfill, (unsigned long)seh_fl);
    }

    /* 7. combase_proxy_ext & combase_winrt_co_ext */
    {
        if (g_api.WindowsCreateString && g_api.WindowsDeleteString &&
            g_api.HSTRING_UserSize && g_api.HSTRING_UserMarshal &&
            g_api.HSTRING_UserUnmarshal && g_api.HSTRING_UserFree) {
            P8HSTRING hs = NULL, hs_out = NULL;
            HRESULT hcs = g_api.WindowsCreateString(L"P8R6WireStr", 11, &hs);
            ULONG flags = MSHCTX_INPROC;
            volatile ULONG sz = 0;
            volatile DWORD seh = 0;
            int eq = 0;
            RPC_TRY {
                sz = g_api.HSTRING_UserSize(&flags, 0, &hs);
                union { uint64_t a; BYTE b[128]; } wire;
                memset(wire.b, 0, sizeof wire.b);
                if (sz > 0 && sz <= sizeof wire.b) {
                    BYTE *end_m = g_api.HSTRING_UserMarshal(&flags, wire.b, &hs);
                    BYTE *end_u = g_api.HSTRING_UserUnmarshal(&flags, wire.b, &hs_out);
                    if (end_m && end_u && g_api.WindowsCompareStringOrdinal) {
                        INT32 cmp = -99;
                        if (SUCCEEDED(g_api.WindowsCompareStringOrdinal(hs, hs_out, &cmp)) && cmp == 0) eq = 1;
                    }
                    g_api.HSTRING_UserFree(&flags, &hs_out);
                }
            } RPC_CATCH(seh) { eq = -1; } RPC_TRY_END;
            if (hs) g_api.WindowsDeleteString(hs);
            sf_log_step(cfg, pool, 0, step++, "hstring_user_marshal", hcs, (DWORD)sz,
                        "eq=%d,seh=0x%lx", eq, (unsigned long)seh);
        } else {
            sf_log_step(cfg, pool, 0, step++, "hstring_user_marshal", 0, 0, "skip=1");
        }

        ULONG apt_id = 0;
        HRESULT hapt = g_api.CoGetApartmentID ? g_api.CoGetApartmentID(0, &apt_id) : E_NOTIMPL;
        HRESULT hcan = g_api.CoTestCancel ? g_api.CoTestCancel() : E_NOTIMPL;
        GUID pid_g; memset(&pid_g, 0, sizeof pid_g);
        HRESULT hpid = g_api.CoGetProcessIdentifier ? g_api.CoGetProcessIdentifier(&pid_g) : E_NOTIMPL;
        int pid_nz = (pid_g.Data1 | pid_g.Data2 | pid_g.Data3) != 0;
        DWORD svc_cnt = 0;
        SOLE_AUTHENTICATION_SERVICE *svcs = NULL;
        HRESULT hauth = g_api.CoQueryAuthenticationServices ? g_api.CoQueryAuthenticationServices(&svc_cnt, &svcs) : E_NOTIMPL;
        if (svcs) CoTaskMemFree(svcs);
        BOOL prev_hk = FALSE;
        HRESULT hhk = g_api.EnableHookObject ? g_api.EnableHookObject(FALSE, &prev_hk) : E_NOTIMPL;
        IUnknown *hki = NULL;
        HRESULT hhki = g_api.GetHookInterface ? g_api.GetHookInterface(&hki) : E_NOTIMPL;
        if (hki) IUnknown_Release(hki);
        BOOL eprop = g_api.IsErrorPropagationEnabled ? g_api.IsErrorPropagationEnabled() : FALSE;
        HRESULT hcap = g_api.RoCaptureErrorContext ? g_api.RoCaptureErrorContext(E_INVALIDARG) : E_NOTIMPL;
        if (g_api.RoClearError) g_api.RoClearError();
        sf_log_step(cfg, pool, 0, step++, "combase_co_ext", hapt | hpid | hauth, (DWORD)hcan,
                    "anz=%d,pnz=%d,sv=%d,hk=0x%lx/0x%lx,ep=%d,cap=0x%lx",
                    apt_id != 0 ? 1 : 0, pid_nz, svc_cnt > 0 ? 1 : 0,
                    (unsigned long)hhk, (unsigned long)hhki, eprop ? 1 : 0, (unsigned long)hcap);
    }

    /* 8. ndr_call + ndr_ext: NdrSimpleType*, NdrConformantString*, FullPointerXlat, Mes* */
    {
        union { uint64_t a; BYTE b[128]; } wire;
        memset(wire.b, 0, sizeof wire.b);
        MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
        p8r6_init_ndr_msg(&msg, &sd, &rm, wire.b, sizeof wire.b);

        volatile DWORD seh = 0;
        uint32_t in_u32 = 0x12345678u, out_u32 = 0;
        uint64_t in_u64 = 0x0123456789ABCDEFULL, out_u64 = 0;
        uint16_t in_u16 = 0xBEEFu, out_u16 = 0;
        RPC_TRY {
            NdrSimpleTypeMarshall(&msg, (unsigned char *)&in_u16, 0x06 /* FC_SHORT */);
            NdrSimpleTypeMarshall(&msg, (unsigned char *)&in_u32, 0x08 /* FC_LONG */);
            NdrSimpleTypeMarshall(&msg, (unsigned char *)&in_u64, 0x0B /* FC_HYPER */);
            msg.Buffer = wire.b;
            NdrSimpleTypeUnmarshall(&msg, (unsigned char *)&out_u16, 0x06);
            NdrSimpleTypeUnmarshall(&msg, (unsigned char *)&out_u32, 0x08);
            NdrSimpleTypeUnmarshall(&msg, (unsigned char *)&out_u64, 0x0B);
        } RPC_CATCH(seh) {} RPC_TRY_END;

        /* Conformant string marshall/unmarshall + truncated wire error */
        static const unsigned char kFmtWStr[] = { 0x25 /* FC_C_WSTRING */, 0x5C /* FC_PAD */ };
        WCHAR src_w[] = L"NdrFuzzP8R6";
        union { uint64_t a; BYTE b[128]; } swire;
        memset(swire.b, 0, sizeof swire.b);
        p8r6_init_ndr_msg(&msg, &sd, &rm, swire.b, sizeof swire.b);
        volatile DWORD seh_s = 0, seh_bad = 0;
        volatile ULONG bsz = 0;
        volatile int str_eq = 0;
        unsigned char *volatile dst_w = NULL;
        RPC_TRY {
            NdrConformantStringBufferSize(&msg, (unsigned char *)src_w, kFmtWStr);
            bsz = msg.BufferLength;
            msg.Buffer = swire.b;
            NdrConformantStringMarshall(&msg, (unsigned char *)src_w, kFmtWStr);
            msg.Buffer = swire.b;
            msg.BufferEnd = swire.b + sizeof swire.b;
            unsigned char *ldst = NULL;
            NdrConformantStringUnmarshall(&msg, &ldst, kFmtWStr, 1);
            dst_w = ldst;
            if (ldst) str_eq = (wcscmp((const WCHAR *)ldst, src_w) == 0) ? 1 : 0;
        } RPC_CATCH(seh_s) {} RPC_TRY_END;
        if (dst_w) p8r6_rpc_free(dst_w);

        /* Truncated conformant string (MaxCount=0x7FFFFFFF > BufferEnd) -> RPC_X_BAD_STUB_DATA */
        static const BYTE kBadWire[16] = { 0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0 };
        union { uint64_t a; BYTE b[16]; } bad_wire;
        memcpy(bad_wire.b, kBadWire, sizeof kBadWire);
        p8r6_init_ndr_msg(&msg, &sd, &rm, bad_wire.b, sizeof bad_wire.b);
        unsigned char *volatile bad_out = NULL;
        RPC_TRY {
            unsigned char *lbad = NULL;
            NdrConformantStringUnmarshall(&msg, &lbad, kFmtWStr, 1);
            bad_out = lbad;
        } RPC_CATCH(seh_bad) {} RPC_TRY_END;
        if (bad_out) p8r6_rpc_free(bad_out);

        /* FullPointerXlat (XLAT_SERVER=1 allocates both tables on Win11) + MesEncodeDynBufferHandleCreate */
        volatile int xlat_ok = 0;
        volatile DWORD seh_xl = 0, seh_mes = 0;
        if (g_api.NdrFullPointerXlatInit && g_api.NdrFullPointerQueryPointer &&
            g_api.NdrFullPointerQueryRefId && g_api.NdrFullPointerXlatFree) {
            void *volatile xt = NULL;
            RPC_TRY {
                xt = g_api.NdrFullPointerXlatInit(16, 1 /* XLAT_SERVER */);
                if (xt) {
                    ULONG rid = 0; void *pout = NULL; int dummy = 1;
                    int q1 = g_api.NdrFullPointerQueryPointer(xt, &dummy, 1, &rid);
                    int q2 = g_api.NdrFullPointerQueryRefId(xt, rid, 1, &pout);
                    xlat_ok = (q1 == 0 && rid != 0 && q2 == 1 && pout == &dummy) ? 1 : 0;
                }
            } RPC_CATCH(seh_xl) { xlat_ok = -1; } RPC_TRY_END;
            if (xt) g_api.NdrFullPointerXlatFree(xt);
        }
        volatile RPC_STATUS mes_st = RPC_S_OK, mes_dec_st = RPC_S_OK;
        if (g_api.MesEncodeDynBufferHandleCreate && g_api.MesDecodeBufferHandleCreate && g_api.MesHandleFree) {
            char *lmbuf = NULL;
            ULONG mlen = 0;
            char *volatile mbuf = NULL;
            handle_t volatile mh = NULL, dmh = NULL;
            uint64_t dec_buf[4] = { 0, 0, 0, 0 };
            RPC_TRY {
                handle_t lmh = NULL, ldmh = NULL;
                mes_st = g_api.MesEncodeDynBufferHandleCreate(&lmbuf, &mlen, &lmh);
                mbuf = lmbuf; mh = lmh;
                mes_dec_st = g_api.MesDecodeBufferHandleCreate((char *)dec_buf, (ULONG)sizeof dec_buf, &ldmh);
                dmh = ldmh;
            } RPC_CATCH(seh_mes) { mes_st = (RPC_STATUS)seh_mes; } RPC_TRY_END;
            if (mh) g_api.MesHandleFree(mh);
            if (mbuf) p8r6_rpc_free(mbuf);
            if (dmh) g_api.MesHandleFree(dmh);
        }
        /* ndr_call: NdrStubCall2 safe boundary probe under RPC_TRY */
        volatile LONG nsc_ret = -1;
        volatile DWORD seh_sc = 0;
        RPC_TRY {
            DWORD phase = 0;
            nsc_ret = NdrStubCall2(NULL, NULL, NULL, &phase);
        } RPC_CATCH(seh_sc) {} RPC_TRY_END;

        sf_log_step(cfg, pool, 0, step++, "ndr_ext_probes",
                    (out_u16 == in_u16 && out_u32 == in_u32 && out_u64 == in_u64) ? 1 : 0, (DWORD)bsz,
                    "seq=%d,seh=0x%lx/0x%lx/0x%lx/0x%lx/0x%lx/0x%lx,xl=%d,mes=%ld/%ld,sc=%ld",
                    (int)str_eq, (unsigned long)seh, (unsigned long)seh_s, (unsigned long)seh_bad,
                    (unsigned long)seh_sc, (unsigned long)seh_xl, (unsigned long)seh_mes,
                    (int)xlat_ok, (long)mes_st, (long)mes_dec_st, (long)nsc_ret);
    }

    /* 9. atlthunk: safe allocate -> init -> DataToCode -> invoke -> free (skip=1 if absent) */
    if (g_api.AtlThunk_AllocateData && g_api.AtlThunk_InitData &&
        g_api.AtlThunk_DataToCode && g_api.AtlThunk_FreeData) {
        void *td = g_api.AtlThunk_AllocateData();
        LRESULT r = -1;
        int first_ok = 0;
        if (td) {
            const SIZE_T kFirst = (SIZE_T)0x13572468u;
            g_atl_got_first = 0;
            g_api.AtlThunk_InitData(td, (void *)p8r6_atl_thunk_cb, kFirst);
            WNDPROC proc = g_api.AtlThunk_DataToCode(td);
            if (proc) {
                r = proc((HWND)(uintptr_t)0x9999u, 0x0100u, 12, 30);
                first_ok = (g_atl_got_first == (uintptr_t)kFirst) ? 1 : 0;
            }
            g_api.AtlThunk_FreeData(td);
        }
        sf_log_step(cfg, pool, 0, step++, "atlthunk_exec", (int64_t)r, (DWORD)first_ok, "ok=1");
    } else {
        sf_log_step(cfg, pool, 0, step++, "atlthunk_exec", 0, 0, "skip=1");
    }

    return 1;
}

static int run_com_ole_stage2_seed(sf_config_t *cfg, uint64_t seed)
{
    const char *pool = "com_ole";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x86010001ULL);

    VARIANT vars[6];
    for (int i = 0; i < 6; i++) VariantInit(&vars[i]);
    IStorage *stgs[2] = { NULL, NULL };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        if (op == 0) {
            /* Populate VARIANT slot with deterministic typed value */
            uint32_t s = sf_rng_u32(&rng) % 6u;
            uint32_t kind = sf_rng_u32(&rng) % 7u;
            int32_t val = (int32_t)(sf_rng_u32(&rng) % 2001u) - 1000;
            VariantClear(&vars[s]);
            if (kind == 0) { V_VT(&vars[s]) = VT_I4; V_I4(&vars[s]) = val; }
            else if (kind == 1) { V_VT(&vars[s]) = VT_R8; V_R8(&vars[s]) = (double)val * 0.25; }
            else if (kind == 2) {
                WCHAR nb[32]; _snwprintf(nb, 32, L"%d", (int)val); nb[31] = 0;
                V_VT(&vars[s]) = VT_BSTR; V_BSTR(&vars[s]) = SysAllocString(nb);
            } else if (kind == 3) { V_VT(&vars[s]) = VT_CY; V_CY(&vars[s]).int64 = (int64_t)val * 10000LL; }
            else if (kind == 4) { V_VT(&vars[s]) = VT_DECIMAL; VarDecFromI4(val, &V_DECIMAL(&vars[s])); }
            else if (kind == 5) { V_VT(&vars[s]) = VT_BOOL; V_BOOL(&vars[s]) = (val & 1) ? VARIANT_TRUE : VARIANT_FALSE; }
            else { V_VT(&vars[s]) = VT_NULL; }
            sf_set_ctx(cfg, pool, seed, step, "var_set");
            sf_log_step(cfg, pool, seed, step, "var_set", (int64_t)V_VT(&vars[s]), 0,
                        "s=%u,h=%016llx", (unsigned)s, (unsigned long long)hash_variant(&vars[s]));
        } else if (op == 1) {
            /* Binary VARIANT arithmetic / compare */
            uint32_t a = sf_rng_u32(&rng) % 6u;
            uint32_t b = sf_rng_u32(&rng) % 6u;
            uint32_t d = sf_rng_u32(&rng) % 6u;
            uint32_t aop = sf_rng_u32(&rng) % 6u;
            VARIANT res; VariantInit(&res);
            HRESULT hr = E_FAIL;
            if (aop == 0) hr = VarAdd(&vars[a], &vars[b], &res);
            else if (aop == 1) hr = VarSub(&vars[a], &vars[b], &res);
            else if (aop == 2) hr = VarMul(&vars[a], &vars[b], &res);
            else if (aop == 3) hr = VarDiv(&vars[a], &vars[b], &res);
            else if (aop == 4) hr = VarMod(&vars[a], &vars[b], &res);
            else hr = VarCmp(&vars[a], &vars[b], P8R6_LCID_US, 0);
            uint64_t hv = (aop < 5 && SUCCEEDED(hr)) ? hash_variant(&res) : 0;
            if (aop < 5 && SUCCEEDED(hr)) {
                VariantClear(&vars[d]);
                vars[d] = res;
            } else {
                VariantClear(&res);
            }
            sf_set_ctx(cfg, pool, seed, step, "var_binop");
            sf_log_step(cfg, pool, seed, step, "var_binop", hr, aop,
                        "vt=%u,h=%016llx", (unsigned)V_VT(&vars[d]), (unsigned long long)hv);
        } else if (op == 2) {
            /* Unary VARIANT op + VarFormat */
            uint32_t a = sf_rng_u32(&rng) % 6u;
            uint32_t uop = sf_rng_u32(&rng) % 4u;
            VARIANT res; VariantInit(&res);
            HRESULT hr = E_FAIL;
            uint64_t hv = 0;
            if (uop == 0) { hr = VarNeg(&vars[a], &res); hv = SUCCEEDED(hr) ? hash_variant(&res) : 0; }
            else if (uop == 1) { hr = VarAbs(&vars[a], &res); hv = SUCCEEDED(hr) ? hash_variant(&res) : 0; }
            else if (uop == 2) { hr = VarRound(&vars[a], 1, &res); hv = SUCCEEDED(hr) ? hash_variant(&res) : 0; }
            else {
                BSTR fb = NULL;
                hr = VarFormat(&vars[a], L"Yes/No", 1, 1, 0, &fb);
                hv = hash_wstr(fb);
                if (fb) SysFreeString(fb);
            }
            VariantClear(&res);
            sf_set_ctx(cfg, pool, seed, step, "var_unop");
            sf_log_step(cfg, pool, seed, step, "var_unop", hr, uop, "h=%016llx", (unsigned long long)hv);
        } else if (op == 3) {
            /* Decimal / Currency op + LHashValOfNameSys */
            int32_t x = (int32_t)(sf_rng_u32(&rng) % 500u) - 250;
            int32_t y = (int32_t)(sf_rng_u32(&rng) % 499u) + 1;
            DECIMAL dx, dy, dr;
            VarDecFromI4(x, &dx); VarDecFromI4(y, &dy); memset(&dr, 0, sizeof dr);
            HRESULT hd = VarDecMul(&dx, &dy, &dr);
            CY cx, cy, cr;
            cx.int64 = (int64_t)x * 10000LL; cy.int64 = (int64_t)y * 10000LL; cr.int64 = 0;
            HRESULT hc = VarCyAdd(cx, cy, &cr);
            WCHAR nm[24]; _snwprintf(nm, 24, L"Sym_%d_%d", (int)x, (int)y); nm[23] = 0;
            ULONG lh = LHashValOfNameSys(SYS_WIN32, P8R6_LCID_US, nm);
            sf_set_ctx(cfg, pool, seed, step, "dec_cy_hash");
            sf_log_step(cfg, pool, seed, step, "dec_cy_hash", hd | hc, lh,
                        "lo=%llu,cy=%lld", (unsigned long long)dr.Lo64, (long long)cr.int64);
        } else if (op == 4) {
            /* Storage / OleSave / DocumentBit / ConvertStg lifecycle */
            uint32_t s = sf_rng_u32(&rng) & 1u;
            uint32_t sub = sf_rng_u32(&rng) % 3u;
            HRESULT hr = S_OK;
            if (sub == 0 || !stgs[s]) {
                if (stgs[s]) { IStorage_Release(stgs[s]); stgs[s] = NULL; }
                hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stgs[s]);
            } else if (sub == 1) {
                P8OleMock m = { &g_p8om_ps_vtbl, &g_p8om_ro_vtbl, 1, 0, 0, 0 };
                hr = OleSave((IPersistStorage *)&m.ps_vtbl, stgs[s], TRUE);
                if (g_api.SetDocumentBitStg) g_api.SetDocumentBitStg(stgs[s], (step & 1) ? TRUE : FALSE);
            } else {
                CLSID c; memset(&c, 0, sizeof c);
                hr = ReadClassStg(stgs[s], &c);
                IStorage_Release(stgs[s]); stgs[s] = NULL;
            }
            sf_set_ctx(cfg, pool, seed, step, "ole_stg_life");
            sf_log_step(cfg, pool, seed, step, "ole_stg_life", hr, sub, "open=%d", stgs[s] ? 1 : 0);
        } else if (op == 5) {
            /* NDR simple + conformant string roundtrip */
            uint32_t n = sf_rng_u32(&rng);
            WCHAR txt[24]; _snwprintf(txt, 24, L"s%u", (unsigned)(n % 10000u)); txt[23] = 0;
            union { uint64_t a; BYTE b[128]; } wire;
            memset(wire.b, 0, sizeof wire.b);
            MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
            p8r6_init_ndr_msg(&msg, &sd, &rm, wire.b, sizeof wire.b);
            static const unsigned char kFmtW[] = { 0x25, 0x5C };
            volatile DWORD seh = 0;
            volatile int eq = 0;
            unsigned char *volatile out = NULL;
            RPC_TRY {
                NdrConformantStringMarshall(&msg, (unsigned char *)txt, kFmtW);
                msg.Buffer = wire.b;
                unsigned char *lout = NULL;
                NdrConformantStringUnmarshall(&msg, &lout, kFmtW, 1);
                out = lout;
                if (lout) eq = (wcscmp((const WCHAR *)lout, txt) == 0) ? 1 : 0;
            } RPC_CATCH(seh) {} RPC_TRY_END;
            if (out) p8r6_rpc_free(out);
            sf_set_ctx(cfg, pool, seed, step, "ndr_str_rt");
            sf_log_step(cfg, pool, seed, step, "ndr_str_rt", (int64_t)eq, seh, "n=%u", (unsigned)(n % 10000u));
        } else {
            /* HSTRING_UserMarshal roundtrip (RNG lockstep even if skipped) */
            uint32_t v = sf_rng_u32(&rng) % 1000u;
            if (g_api.WindowsCreateString && g_api.WindowsDeleteString &&
                g_api.HSTRING_UserSize && g_api.HSTRING_UserMarshal &&
                g_api.HSTRING_UserUnmarshal && g_api.HSTRING_UserFree) {
                WCHAR wb[24]; _snwprintf(wb, 24, L"hs_%u", (unsigned)v); wb[23] = 0;
                P8HSTRING h1 = NULL;
                P8HSTRING volatile h2 = NULL;
                HRESULT hr = g_api.WindowsCreateString(wb, (UINT32)wcslen(wb), &h1);
                ULONG fl = MSHCTX_INPROC;
                union { uint64_t a; BYTE b[128]; } wire;
                memset(wire.b, 0, sizeof wire.b);
                volatile int eq = 0;
                volatile DWORD seh = 0;
                RPC_TRY {
                    ULONG sz = g_api.HSTRING_UserSize(&fl, 0, &h1);
                    if (sz > 0 && sz <= sizeof wire.b) {
                        P8HSTRING lh2 = NULL;
                        g_api.HSTRING_UserMarshal(&fl, wire.b, &h1);
                        g_api.HSTRING_UserUnmarshal(&fl, wire.b, &lh2);
                        h2 = lh2;
                        INT32 cmp = -1;
                        if (g_api.WindowsCompareStringOrdinal &&
                            SUCCEEDED(g_api.WindowsCompareStringOrdinal(h1, lh2, &cmp)) && cmp == 0) eq = 1;
                    }
                } RPC_CATCH(seh) {} RPC_TRY_END;
                if (h2) {
                    P8HSTRING lh2 = h2;
                    g_api.HSTRING_UserFree(&fl, &lh2);
                }
                if (h1) g_api.WindowsDeleteString(h1);
                sf_set_ctx(cfg, pool, seed, step, "hstr_marshal_rt");
                sf_log_step(cfg, pool, seed, step, "hstr_marshal_rt", hr, (DWORD)eq, "seh=0x%lx", (unsigned long)seh);
            } else {
                sf_log_step(cfg, pool, seed, step, "hstr_marshal_rt", 0, 0, "skip=1");
            }
        }
    }

    for (int i = 0; i < 6; i++) VariantClear(&vars[i]);
    for (int i = 0; i < 2; i++) if (stgs[i]) IStorage_Release(stgs[i]);
    return 1;
}

static DWORD WINAPI p8r6_com_ole_mt_worker(LPVOID arg)
{
    P8R6MtCtx *ctx = (P8R6MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    uint32_t it = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VARIANT a, b, r; VariantInit(&a); VariantInit(&b); VariantInit(&r);
        V_VT(&a) = VT_I4; V_I4(&a) = (LONG)(it & 0xFFu);
        V_VT(&b) = VT_I4; V_I4(&b) = 17;
        VarAdd(&a, &b, &r);
        VariantClear(&r);
        DECIMAL d1, d2, dr;
        VarDecFromI4((LONG)(it & 0xFFu), &d1); VarDecFromI4(3, &d2);
        VarDecMul(&d1, &d2, &dr);
        LHashValOfNameSys(SYS_WIN32, P8R6_LCID_US, L"MTStressName");
        union { uint64_t a; BYTE b[64]; } wire;
        MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
        p8r6_init_ndr_msg(&msg, &sd, &rm, wire.b, sizeof wire.b);
        uint32_t uin = it, uout = 0;
        NdrSimpleTypeMarshall(&msg, (unsigned char *)&uin, 0x08);
        msg.Buffer = wire.b;
        NdrSimpleTypeUnmarshall(&msg, (unsigned char *)&uout, 0x08);
        it++;
    }
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_com_ole_stage3(sf_config_t *cfg)
{
    const char *pool = "com_ole";
    static const char kNumSeed[]  = "-123,456.789e-2";
    static const char kDateSeed[] = "2026-11-28 23:59:59";
    static const BYTE kNdrWStrSeed[24] = {
        4, 0, 0, 0,   0, 0, 0, 0,   4, 0, 0, 0,
        'A', 0, 'B', 0, 'C', 0, 0, 0,   0, 0, 0, 0
    };

    /* 3A: Mutated VarParseNumFromStr, VarDateFromStr, and NDR conformant string wire blobs */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A860001ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated numeric string */
        {
            uint8_t buf[64];
            size_t sl = sizeof(kNumSeed) - 1;
            memcpy(buf, kNumSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR wstr[64];
            bytes_to_mut_wstr(buf, ml, wstr, 64);
            NUMPARSE np; memset(&np, 0, sizeof np);
            np.cDig = 32; np.dwInFlags = NUMPRS_STD;
            BYTE digs[32]; memset(digs, 0, sizeof digs);
            HRESULT hr = VarParseNumFromStr(wstr, P8R6_LCID_US, 0, &np, digs);
            VARIANT out; VariantInit(&out);
            HRESULT h2 = SUCCEEDED(hr) ? VarNumFromParseNum(&np, digs, VTBIT_R8 | VTBIT_DECIMAL | VTBIT_I4, &out) : E_FAIL;
            uint64_t hv = SUCCEEDED(h2) ? hash_variant(&out) : 0;
            VariantClear(&out);
            sf_set_ctx(cfg, pool, seed, step, "mut_parse_num");
            sf_log_step(cfg, pool, seed, step++, "mut_parse_num", hr, (DWORD)h2,
                        "h=%016llx", (unsigned long long)hv);
        }

        /* 3A-2: Mutated date string */
        {
            uint8_t buf[64];
            size_t sl = sizeof(kDateSeed) - 1;
            memcpy(buf, kDateSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR wstr[64];
            bytes_to_mut_wstr(buf, ml, wstr, 64);
            DATE dt = 0.0;
            HRESULT hr = VarDateFromStr(wstr, P8R6_LCID_US, 0, &dt);
            UDATE ud; memset(&ud, 0, sizeof ud);
            HRESULT hu = SUCCEEDED(hr) ? VarUdateFromDate(dt, 0, &ud) : E_FAIL;
            sf_set_ctx(cfg, pool, seed, step, "mut_date_str");
            sf_log_step(cfg, pool, seed, step++, "mut_date_str", hr, (DWORD)hu,
                        "y=%u,m=%u,d=%u", (unsigned)ud.st.wYear, (unsigned)ud.st.wMonth, (unsigned)ud.st.wDay);
        }

        /* 3A-3: Mutated NDR conformant string wire buffer under RPC_TRY */
        {
            union { uint64_t a; uint8_t b[64]; } wire;
            memset(wire.b, 0, sizeof wire.b);
            memcpy(wire.b, kNdrWStrSeed, sizeof kNdrWStrSeed);
            size_t ml = sf_mutate_blob(&rng, wire.b, sizeof kNdrWStrSeed, sizeof wire.b);
            MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
            p8r6_init_ndr_msg(&msg, &sd, &rm, wire.b, (ULONG)ml);
            static const unsigned char kFmtW[] = { 0x25, 0x5C };
            volatile DWORD seh = 0;
            unsigned char * volatile out = NULL;
            RPC_TRY {
                unsigned char *tmp = NULL;
                NdrConformantStringUnmarshall(&msg, &tmp, kFmtW, 1);
                out = tmp;
            } RPC_CATCH(seh) {} RPC_TRY_END;
            uint64_t hv = 0;
            if (out) {
                /* Bounded hash up to 64 WCHARs in case mutated blob had no NUL */
                const WCHAR *ws = (const WCHAR *)out;
                size_t wl = 0;
                while (wl < 64 && ws[wl]) wl++;
                hv = sf_hash_bytes(ws, wl * sizeof(WCHAR));
                p8r6_rpc_free(out);
            }
            sf_set_ctx(cfg, pool, seed, step, "mut_ndr_wstr");
            sf_log_step(cfg, pool, seed, step++, "mut_ndr_wstr", seh == 0 ? 1 : 0, seh,
                        "ml=%u,h=%016llx", (unsigned)ml, (unsigned long long)hv);
        }
    }

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8R6MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8r6_com_ole_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * POOL 2: shlw_sh
 * Covers: shlwapi_path, shlwapi_url, shlwapi_str, shlwapi_reg, shlwapi_com,
 *         shlwapi_ui, shreg, shfileinfo, url_dll, shdocvw, hhctrl
 * ========================================================================= */

/* Minimal C vtable for IUniformResourceLocatorW (CLSID_InternetShortcut) */
typedef struct P8UrlLocW P8UrlLocW;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8UrlLocW *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8UrlLocW *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8UrlLocW *);
    HRESULT (STDMETHODCALLTYPE *SetURL)(P8UrlLocW *, LPCWSTR, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetURL)(P8UrlLocW *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *InvokeCommand)(P8UrlLocW *, void *);
} P8UrlLocWVtbl;
struct P8UrlLocW { const P8UrlLocWVtbl *lpVtbl; };

#define P8R6_HH_CLOSE_ALL      0x0012u
#define P8R6_HH_GET_LAST_ERROR 0x0014u
#define P8R6_HH_INITIALIZE     0x001Cu
#define P8R6_HH_UNINITIALIZE   0x001Du
#define P8R6_SHREGSET_HKCU     0x00000002u
#define P8R6_SHREGDEL_HKCU     0x00000001u
#define P8R6_TRANSLATE_GUESS   0x00000001u

static void p8r6_make_reg_root(WCHAR *out, size_t cap)
{
    _snwprintf(out, cap, L"Software\\TitaniaFuzz_p8r6_%lu", (unsigned long)GetCurrentProcessId());
    out[cap - 1] = 0;
}

static int run_shlw_sh_stage1(sf_config_t *cfg, const WCHAR *tmp_dir)
{
    const char *pool = "shlw_sh";
    uint32_t step = 0;

    /* 1. shlwapi_path: PathCanonicalizeW / PathCombineW / PathMatchSpecExW / PathRelativePathToW / PathParseIconLocationW */
    {
        WCHAR buf[MAX_PATH];
        memset(buf, 0, sizeof buf);
        BOOL bcan = PathCanonicalizeW(buf, L"C:\\alpha\\beta\\..\\gamma\\.\\file.txt");
        uint64_t hcan = bcan ? hash_wstr(buf) : 0;

        WCHAR comb[MAX_PATH]; memset(comb, 0, sizeof comb);
        LPWSTR pc = PathCombineW(comb, L"C:\\root\\sub", L"..\\leaf.bin");
        uint64_t hcomb = pc ? hash_wstr(comb) : 0;

        HRESULT hm1 = PathMatchSpecExW(L"report_2026.txt", L"*.txt;*.log", PMSF_MULTIPLE);
        HRESULT hm2 = PathMatchSpecExW(L"image.png", L"*.txt;*.log", PMSF_MULTIPLE);

        WCHAR rel[MAX_PATH]; memset(rel, 0, sizeof rel);
        BOOL brel = PathRelativePathToW(rel, L"C:\\a\\b\\c", FILE_ATTRIBUTE_DIRECTORY,
                                        L"C:\\a\\d\\f.txt", FILE_ATTRIBUTE_NORMAL);
        uint64_t hrel = brel ? hash_wstr(rel) : 0;

        WCHAR ico[64]; wcscpy(ico, L"C:\\dir\\shell32.dll,-42");
        int idx = PathParseIconLocationW(ico);
        uint64_t hico = hash_wstr(ico);

        volatile BOOL bnull = FALSE;
        volatile DWORD seh_pn = 0;
        SF_TRY { bnull = PathCanonicalizeW(NULL, L"C:\\x"); }
        SF_CATCH(seh_pn) { bnull = FALSE; }
        SF_TRY_END;
        sf_set_ctx(cfg, pool, 0, step, "shlw_path");
        sf_log_step(cfg, pool, 0, step++, "shlw_path",
                    (int64_t)((bcan ? 1 : 0) | ((pc != NULL) << 1) | ((brel ? 1 : 0) << 2) | ((bnull ? 1 : 0) << 3)),
                    (DWORD)idx,
                    "m=%lx/%lx,seh=0x%lx,h=%016llx", (unsigned long)hm1, (unsigned long)hm2,
                    (unsigned long)seh_pn,
                    (unsigned long long)mix_h(mix_h(hcan, hcomb), mix_h(hrel, hico)));
    }

    /* 2. shlwapi_url: UrlCanonicalizeW / Combine / ApplyScheme / CreateFromPath / Escape / Unescape / GetPart / Hash */
    {
        WCHAR u1[256]; DWORD n1 = 256;
        HRESULT h1 = UrlCanonicalizeW(L"http://example.com/a/b/../c?q=1#f", u1, &n1, 0);
        WCHAR u2[256]; DWORD n2 = 256;
        HRESULT h2 = UrlCombineW(L"https://example.com/dir/page.html", L"../img/pic.png", u2, &n2, 0);
        WCHAR u3[256]; DWORD n3 = 256;
        HRESULT h3 = UrlApplySchemeW(L"www.example.org", u3, &n3, URL_APPLY_GUESSSCHEME | URL_APPLY_DEFAULT);
        WCHAR u4[256]; DWORD n4 = 256;
        HRESULT h4 = UrlCreateFromPathW(L"C:\\Users\\test\\file name.txt", u4, &n4, 0);
        WCHAR u5[256]; DWORD n5 = 256;
        HRESULT h5 = UrlEscapeW(L"http://ex.com/a b%c", u5, &n5, URL_ESCAPE_PERCENT);
        WCHAR u6[256]; DWORD n6 = 256;
        wcscpy(u6, u5);
        HRESULT h6 = UrlUnescapeW(u6, u6, &n6, URL_UNESCAPE_INPLACE);
        WCHAR part[128]; DWORD np = 128;
        HRESULT h7 = UrlGetPartW(L"https://host.example.com:8443/p", part, &np, URL_PART_HOSTNAME, 0);
        BYTE uh[8]; memset(uh, 0, sizeof uh);
        HRESULT h8 = UrlHashW(L"https://example.com/test", uh, sizeof uh);
        uint64_t hh = sf_hash_bytes(uh, sizeof uh) ^ hash_wstr(u1) ^ hash_wstr(u2) ^ hash_wstr(u3) ^
                      hash_wstr(u4) ^ hash_wstr(u5) ^ hash_wstr(u6) ^ hash_wstr(part);
        sf_log_step(cfg, pool, 0, step++, "shlw_url",
                    h1 | h2 | h3 | h4 | h5 | h6 | h7 | h8, n1, "h=%016llx", (unsigned long long)hh);
    }

    /* 3. shlwapi_str: StrCmpLogicalW / StrToIntExW / StrFormatByteSizeW / StrFormatKBSizeW / SHStrDupW */
    {
        int c1 = StrCmpLogicalW(L"file2.txt", L"file10.txt");
        int c2 = StrCmpLogicalW(L"file10.txt", L"file2.txt");
        int v1 = 0, v2 = 0;
        BOOL ti1 = StrToIntExW(L"  -12345", STIF_DEFAULT, &v1);
        BOOL ti2 = StrToIntExW(L"0x1A2B", STIF_SUPPORT_HEX, &v2);
        WCHAR fb[64], fk[64];
        memset(fb, 0, sizeof fb); memset(fk, 0, sizeof fk);
        StrFormatByteSizeW(1536LL, fb, 64);
        StrFormatKBSizeW(20480LL, fk, 64);
        LPWSTR dup = NULL;
        HRESULT hdup = SHStrDupW(L"P8R6Dup", &dup);
        uint64_t hs = hash_wstr(fb) ^ hash_wstr(fk) ^ hash_wstr(dup);
        if (dup) CoTaskMemFree(dup);
        sf_log_step(cfg, pool, 0, step++, "shlw_str", hdup, (DWORD)(v1 + v2),
                    "cmp=%d/%d,ti=%d/%d,h=%016llx",
                    c1 < 0 ? -1 : (c1 > 0 ? 1 : 0),
                    c2 < 0 ? -1 : (c2 > 0 ? 1 : 0),
                    ti1 ? 1 : 0, ti2 ? 1 : 0, (unsigned long long)hs);
    }

    /* 4. shlwapi_com: SHCreatePropertyBagOnMemory + SHPropertyBag_Write/Read/Delete + IUnknown_Set/AtomicRelease/SHIsSameObject */
    if (g_api.SHCreatePropertyBagOnMemory && g_api.SHPropertyBag_WriteStr &&
        g_api.SHPropertyBag_ReadStr && g_api.SHPropertyBag_WriteLONG &&
        g_api.SHPropertyBag_ReadLONG && g_api.SHPropertyBag_Delete) {
        IUnknown *bag = NULL;
        HRESULT hc = g_api.SHCreatePropertyBagOnMemory(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag);
        HRESULT hw = E_FAIL, hr = E_FAIL, hwl = E_FAIL, hrl = E_FAIL, hdel = E_FAIL, hmiss = E_FAIL;
        WCHAR rb[64]; memset(rb, 0, sizeof rb);
        LONG lv = 0;
        if (SUCCEEDED(hc) && bag) {
            hw  = g_api.SHPropertyBag_WriteStr(bag, L"Title", L"FuzzBag");
            hr  = g_api.SHPropertyBag_ReadStr(bag, L"Title", rb, 64);
            hwl = g_api.SHPropertyBag_WriteLONG(bag, L"Count", 9001);
            hrl = g_api.SHPropertyBag_ReadLONG(bag, L"Count", &lv);
            hdel = g_api.SHPropertyBag_Delete(bag, L"Title");
            WCHAR rb2[32]; memset(rb2, 0, sizeof rb2);
            hmiss = g_api.SHPropertyBag_ReadStr(bag, L"Title", rb2, 32);
            IUnknown *copy = NULL;
            IUnknown_Set(&copy, bag);
            BOOL same = g_api.SHIsSameObject ? g_api.SHIsSameObject(bag, copy) : FALSE;
            IUnknown_AtomicRelease((void **)&copy);
            IUnknown_AtomicRelease((void **)&bag);
            sf_log_step(cfg, pool, 0, step++, "shlw_propbag",
                        hc | hw | hr | hwl | hrl | hdel, (DWORD)hmiss,
                        "lv=%ld,same=%d,h=%016llx", (long)lv, same ? 1 : 0, (unsigned long long)hash_wstr(rb));
        } else {
            sf_log_step(cfg, pool, 0, step++, "shlw_propbag", hc, 0, "bag=0");
        }
    } else {
        sf_log_step(cfg, pool, 0, step++, "shlw_propbag", 0, 0, "skip=1");
    }

    /* 5. shlwapi_ui: ColorRGBToHLS/HLSToRGB/AdjustLuma + SHSearchMapInt/GetUIVersion/WhichPlatform/SHSet/GetIniStringW */
    {
        WORD h = 0, l = 0, s = 0;
        COLORREF orig = RGB(64, 160, 224);
        ColorRGBToHLS(orig, &h, &l, &s);
        COLORREF back = ColorHLSToRGB(h, l, s);
        COLORREF adj  = ColorAdjustLuma(orig, 250, TRUE);

        static const int kKeys[4] = { 10, 20, 30, 40 };
        static const int kVals[4] = { 100, 200, 300, 400 };
        int mv1 = g_api.SHSearchMapInt ? g_api.SHSearchMapInt(kKeys, kVals, 4, 30) : -2;
        int mv0 = g_api.SHSearchMapInt ? g_api.SHSearchMapInt(kKeys, kVals, 4, 99) : -2;
        DWORD uiv = g_api.GetUIVersion ? g_api.GetUIVersion() : 0;
        UINT plat = g_api.WhichPlatform ? g_api.WhichPlatform() : 0;
        BOOL lowm = g_api.SHIsLowMemoryMachine ? g_api.SHIsLowMemoryMachine(1) : FALSE;

        WCHAR ini_path[MAX_PATH], ini_out[64];
        _snwprintf(ini_path, MAX_PATH, L"%ls\\p8r6_ui.ini", tmp_dir);
        ini_path[MAX_PATH - 1] = 0;
        memset(ini_out, 0, sizeof ini_out);
        BOOL si_ok = g_api.SHSetIniStringW ? g_api.SHSetIniStringW(L"Sec", L"Key", L"Val123", ini_path) : FALSE;
        DWORD gi_n = g_api.SHGetIniStringW ? g_api.SHGetIniStringW(L"Sec", L"Key", ini_out, 64, ini_path) : 0;
        DeleteFileW(ini_path);
        sf_log_step(cfg, pool, 0, step++, "shlw_ui_color",
                    (int64_t)back, (DWORD)adj,
                    "hls=%u/%u/%u,map=%d/%d,ui=%lu/%u/%d,ini=%d/%lu,h=%016llx",
                    (unsigned)h, (unsigned)l, (unsigned)s, mv1, mv0,
                    (unsigned long)uiv, (unsigned)plat, lowm ? 1 : 0,
                    si_ok ? 1 : 0, (unsigned long)gi_n, (unsigned long long)hash_wstr(ini_out));
    }

    /* 6. shlwapi_reg + shreg: SHRegGetValueW / SHDeleteKeyW / SHRegCreateUSKeyW..CloseUSKey / SHRegGetIntW / DuplicateHKey */
    {
        WCHAR reg_root[96];
        p8r6_make_reg_root(reg_root, 96);
        SHDeleteKeyW(HKEY_CURRENT_USER, reg_root);

        LSTATUS st_c = ERROR_CALL_NOT_IMPLEMENTED, st_w = 0, st_q = 0, st_de = ERROR_CALL_NOT_IMPLEMENTED, st_g = 0, st_d = 0;
        WCHAR qbuf[64]; memset(qbuf, 0, sizeof qbuf);
        DWORD qcb = sizeof qbuf, qt = 0;
        int got_int = -1;
        if (g_api.SHRegCreateUSKeyW && g_api.SHRegOpenUSKeyW && g_api.SHRegWriteUSValueW &&
            g_api.SHRegQueryUSValueW && g_api.SHRegDeleteUSValueW &&
            g_api.SHRegDeleteEmptyUSKeyW && g_api.SHRegCloseUSKey) {
            P8HUSKEY hk = NULL;
            st_c = g_api.SHRegCreateUSKeyW(reg_root, KEY_ALL_ACCESS, NULL, &hk, P8R6_SHREGSET_HKCU);
            if (st_c == ERROR_SUCCESS && hk) {
                const WCHAR *vstr = L"4242";
                st_w = g_api.SHRegWriteUSValueW(hk, L"NumVal", REG_SZ, vstr, (DWORD)((wcslen(vstr) + 1) * sizeof(WCHAR)), P8R6_SHREGSET_HKCU);
                g_api.SHRegCloseUSKey(hk);
                hk = NULL;
                if (g_api.SHRegOpenUSKeyW(reg_root, KEY_ALL_ACCESS, NULL, &hk, FALSE) == ERROR_SUCCESS && hk) {
                    st_q = g_api.SHRegQueryUSValueW(hk, L"NumVal", &qt, qbuf, &qcb, FALSE, NULL, 0);
                    /* Create & delete an empty child subkey relative to the open parent USKey */
                    P8HUSKEY hek = NULL;
                    if (g_api.SHRegCreateUSKeyW(L"EmptyChild", KEY_ALL_ACCESS, hk, &hek, P8R6_SHREGSET_HKCU) == ERROR_SUCCESS && hek) {
                        g_api.SHRegCloseUSKey(hek);
                        st_de = g_api.SHRegDeleteEmptyUSKeyW(hk, L"EmptyChild", P8R6_SHREGDEL_HKCU);
                    }
                    g_api.SHRegCloseUSKey(hk);
                }
            }
        }
        WCHAR rv[64]; DWORD rcb = sizeof rv, rt = 0; memset(rv, 0, sizeof rv);
        st_g = SHRegGetValueW(HKEY_CURRENT_USER, reg_root, L"NumVal", SRRF_RT_REG_SZ, &rt, rv, &rcb);
        HKEY hraw = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, reg_root, 0, KEY_READ, &hraw) == ERROR_SUCCESS && hraw) {
            if (g_api.SHRegDuplicateHKey) {
                HKEY hdup = g_api.SHRegDuplicateHKey(hraw);
                if (hdup) {
                    if (g_api.SHRegGetIntW) got_int = g_api.SHRegGetIntW(hdup, L"NumVal", -1);
                    RegCloseKey(hdup);
                }
            }
            RegCloseKey(hraw);
        }
        st_d = SHDeleteKeyW(HKEY_CURRENT_USER, reg_root);
        sf_log_step(cfg, pool, 0, step++, "shlw_reg_us",
                    st_c | st_w | st_q | st_de | st_g | st_d, (DWORD)got_int,
                    "qt=%lu,de=%ld,h=%016llx", (unsigned long)qt, (long)st_de,
                    (unsigned long long)mix_h(hash_wstr(qbuf), hash_wstr(rv)));
    }

    /* 7. shfileinfo: SHGetFileInfoW with SHGFI_USEFILEATTRIBUTES (no host file / no HICON leak) */
    {
        SHFILEINFOW sfi; memset(&sfi, 0, sizeof sfi);
        DWORD_PTR r1 = SHGetFileInfoW(L"C:\\nonexistent\\sample.txt", FILE_ATTRIBUTE_NORMAL,
                                      &sfi, sizeof sfi, SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME);
        uint64_t hd1 = hash_wstr(sfi.szDisplayName);
        SHFILEINFOW sfi2; memset(&sfi2, 0, sizeof sfi2);
        DWORD_PTR r2 = SHGetFileInfoW(L"C:\\nonexistent\\dir", FILE_ATTRIBUTE_DIRECTORY,
                                      &sfi2, sizeof sfi2, SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME);
        uint64_t hd2 = hash_wstr(sfi2.szDisplayName);
        volatile DWORD_PTR rbad = 0;
        volatile DWORD seh_fi = 0;
        SF_TRY { rbad = SHGetFileInfoW(NULL, 0, &sfi, 0, SHGFI_USEFILEATTRIBUTES); }
        SF_CATCH(seh_fi) { rbad = 0; }
        SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "shfileinfo_attr",
                    (r1 ? 1 : 0) | ((r2 ? 1 : 0) << 1) | ((rbad ? 1 : 0) << 2), seh_fi,
                    "h=%016llx", (unsigned long long)mix_h(hd1, hd2));
    }

    /* 8. url_dll: TranslateURLW / TranslateURLA / InetIsOffline */
    if (g_api.TranslateURLW && g_api.TranslateURLA && g_api.InetIsOffline) {
        LPWSTR ow = NULL;
        HRESULT hw1 = g_api.TranslateURLW(L"www.example.org", P8R6_TRANSLATE_GUESS, &ow);
        uint64_t h1 = hash_wstr(ow); if (ow) LocalFree(ow);
        ow = NULL;
        HRESULT hw2 = g_api.TranslateURLW(L"https://example.org/a", P8R6_TRANSLATE_GUESS, &ow);
        if (ow) LocalFree(ow);
        LPSTR oa = NULL;
        volatile HRESULT ha1 = E_FAIL;
        volatile DWORD seh_tu = 0;
        SF_TRY { ha1 = g_api.TranslateURLA(NULL, P8R6_TRANSLATE_GUESS, &oa); }
        SF_CATCH(seh_tu) { ha1 = E_POINTER; }
        SF_TRY_END;
        if (oa) LocalFree(oa);
        BOOL off = g_api.InetIsOffline(0);
        sf_log_step(cfg, pool, 0, step++, "url_dll_probe", hw1, (DWORD)hw2,
                    "ha=0x%lx,seh=0x%lx,off=%d,h=%016llx",
                    (unsigned long)ha1, (unsigned long)seh_tu, off ? 1 : 0, (unsigned long long)h1);
    } else {
        sf_log_step(cfg, pool, 0, step++, "url_dll_probe", 0, 0, "skip=1");
    }

    /* 9. shdocvw: CLSID_InternetShortcut (SetURL/GetURL + IPersistFile Save/Load) + SetQueryNetSessionCount */
    {
        P8UrlLocW *url = NULL;
        HRESULT hc = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IUniformResLocW, (void **)&url);
        HRESULT hset = E_FAIL, hget = E_FAIL, hsave = E_FAIL, hload = E_FAIL;
        uint64_t hu = 0;
        if (SUCCEEDED(hc) && url) {
            hset = url->lpVtbl->SetURL(url, L"https://example.com/p8r6", 0);
            LPWSTR got = NULL;
            hget = url->lpVtbl->GetURL(url, &got);
            if (got) { hu = hash_wstr(got); CoTaskMemFree(got); }
            IPersistFile *pf = NULL;
            if (SUCCEEDED(url->lpVtbl->QueryInterface(url, &IID_IPersistFile, (void **)&pf)) && pf) {
                WCHAR upath[MAX_PATH];
                _snwprintf(upath, MAX_PATH, L"%ls\\p8r6.url", tmp_dir);
                upath[MAX_PATH - 1] = 0;
                hsave = IPersistFile_Save(pf, upath, TRUE);
                hload = IPersistFile_Load(pf, upath, STGM_READ);
                DeleteFileW(upath);
                IPersistFile_Release(pf);
            }
            url->lpVtbl->Release(url);
        }
        DWORD nsc = g_api.SetQueryNetSessionCount ? g_api.SetQueryNetSessionCount(0 /* SESSION_QUERY */) : 0xFFFFFFFFu;
        sf_log_step(cfg, pool, 0, step++, "shdocvw_shortcut", hc | hset | hget | hsave | hload,
                    nsc == 0xFFFFFFFFu ? 0xFFFFFFFFu : (nsc > 0 ? 1u : 0u),
                    "h=%016llx", (unsigned long long)hu);
    }

    /* 10. hhctrl: non-UI HH_INITIALIZE / HH_GET_LAST_ERROR / HH_CLOSE_ALL / HH_UNINITIALIZE */
    if (g_api.HtmlHelpW) {
        DWORD_PTR cookie = 0;
        g_api.HtmlHelpW(NULL, NULL, P8R6_HH_INITIALIZE, (DWORD_PTR)&cookie);
        struct { int cbStruct; HRESULT hr; BSTR desc; } hh_err;
        memset(&hh_err, 0, sizeof hh_err);
        hh_err.cbStruct = (int)sizeof hh_err;
        g_api.HtmlHelpW(NULL, NULL, P8R6_HH_GET_LAST_ERROR, (DWORD_PTR)&hh_err);
        if (hh_err.desc) SysFreeString(hh_err.desc);
        g_api.HtmlHelpW(NULL, NULL, P8R6_HH_CLOSE_ALL, 0);
        if (cookie) g_api.HtmlHelpW(NULL, NULL, P8R6_HH_UNINITIALIZE, cookie);
        sf_log_step(cfg, pool, 0, step++, "hhctrl_nonui", hh_err.hr, cookie ? 1u : 0u, "ok=1");
    } else {
        sf_log_step(cfg, pool, 0, step++, "hhctrl_nonui", 0, 0, "skip=1");
    }

    return 1;
}

static int run_shlw_sh_stage2_seed(sf_config_t *cfg, uint64_t seed, const WCHAR *tmp_dir)
{
    const char *pool = "shlw_sh";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x86020002ULL);

    WCHAR reg_root[96];
    p8r6_make_reg_root(reg_root, 96);
    SHDeleteKeyW(HKEY_CURRENT_USER, reg_root);

    WCHAR ini_path[MAX_PATH];
    _snwprintf(ini_path, MAX_PATH, L"%ls\\p8r6_s%llu.ini", tmp_dir, (unsigned long long)seed);
    ini_path[MAX_PATH - 1] = 0;

    IUnknown *bags[2] = { NULL, NULL };
    P8HUSKEY usk = NULL;

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        if (op == 0) {
            /* PropertyBag lifecycle */
            uint32_t s = sf_rng_u32(&rng) & 1u;
            uint32_t sub = sf_rng_u32(&rng) % 4u;
            uint32_t k = sf_rng_u32(&rng) % 4u;
            WCHAR kn[16]; _snwprintf(kn, 16, L"k%u", (unsigned)k); kn[15] = 0;
            if (g_api.SHCreatePropertyBagOnMemory && g_api.SHPropertyBag_WriteStr &&
                g_api.SHPropertyBag_ReadStr && g_api.SHPropertyBag_Delete) {
                HRESULT hr = S_OK;
                uint64_t hv = 0;
                if (sub == 0 || !bags[s]) {
                    if (bags[s]) { IUnknown_Release(bags[s]); bags[s] = NULL; }
                    hr = g_api.SHCreatePropertyBagOnMemory(STGM_READWRITE, &IID_IPropertyBag, (void **)&bags[s]);
                } else if (sub == 1) {
                    WCHAR val[24]; _snwprintf(val, 24, L"v_%u_%u", (unsigned)step, (unsigned)k); val[23] = 0;
                    hr = g_api.SHPropertyBag_WriteStr(bags[s], kn, val);
                } else if (sub == 2) {
                    WCHAR rb[32]; memset(rb, 0, sizeof rb);
                    hr = g_api.SHPropertyBag_ReadStr(bags[s], kn, rb, 32);
                    if (SUCCEEDED(hr)) hv = hash_wstr(rb);
                } else {
                    hr = g_api.SHPropertyBag_Delete(bags[s], kn);
                }
                sf_set_ctx(cfg, pool, seed, step, "propbag_op");
                sf_log_step(cfg, pool, seed, step, "propbag_op", hr, sub, "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step, "propbag_op", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            /* SHReg USKey lifecycle under PID-unique HKCU root */
            uint32_t sub = sf_rng_u32(&rng) % 4u;
            uint32_t k = sf_rng_u32(&rng) % 4u;
            WCHAR vn[16]; _snwprintf(vn, 16, L"v%u", (unsigned)k); vn[15] = 0;
            if (g_api.SHRegCreateUSKeyW && g_api.SHRegWriteUSValueW &&
                g_api.SHRegQueryUSValueW && g_api.SHRegDeleteUSValueW && g_api.SHRegCloseUSKey) {
                LSTATUS st = ERROR_SUCCESS;
                uint64_t hv = 0;
                if (!usk) {
                    st = g_api.SHRegCreateUSKeyW(reg_root, KEY_ALL_ACCESS, NULL, &usk, P8R6_SHREGSET_HKCU);
                } else if (sub == 0) {
                    WCHAR data[24]; _snwprintf(data, 24, L"d_%u", (unsigned)step); data[23] = 0;
                    st = g_api.SHRegWriteUSValueW(usk, vn, REG_SZ, data, (DWORD)((wcslen(data) + 1) * sizeof(WCHAR)), P8R6_SHREGSET_HKCU);
                } else if (sub == 1) {
                    WCHAR rb[32]; DWORD cb = sizeof rb, tp = 0; memset(rb, 0, sizeof rb);
                    st = g_api.SHRegQueryUSValueW(usk, vn, &tp, rb, &cb, FALSE, NULL, 0);
                    if (st == ERROR_SUCCESS) hv = hash_wstr(rb);
                } else if (sub == 2) {
                    st = g_api.SHRegDeleteUSValueW(usk, vn, P8R6_SHREGDEL_HKCU);
                } else {
                    st = g_api.SHRegCloseUSKey(usk);
                    usk = NULL;
                }
                sf_set_ctx(cfg, pool, seed, step, "shreg_us_op");
                sf_log_step(cfg, pool, seed, step, "shreg_us_op", st, sub, "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step, "shreg_us_op", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            /* Path combine/canonicalize/match */
            static const WCHAR *const kDirs[4]  = { L"C:\\a\\b", L"C:\\x\\y\\z", L"\\\\srv\\shr", L"D:\\root" };
            static const WCHAR *const kLeaf[4]  = { L"..\\f.txt", L"sub\\.\\g.log", L"h.bin", L"..\\..\\k.ini" };
            WCHAR out[MAX_PATH]; memset(out, 0, sizeof out);
            LPWSTR p = PathCombineW(out, kDirs[sf_rng_u32(&rng) & 3u], kLeaf[sf_rng_u32(&rng) & 3u]);
            HRESULT hm = p ? PathMatchSpecExW(p, L"*.txt;*.log", PMSF_MULTIPLE) : E_FAIL;
            sf_set_ctx(cfg, pool, seed, step, "path_op");
            sf_log_step(cfg, pool, seed, step, "path_op", p ? 1 : 0, (DWORD)hm,
                        "h=%016llx", (unsigned long long)(p ? hash_wstr(out) : 0ULL));
        } else if (op == 3) {
            /* Url combine/escape/part/hash */
            static const WCHAR *const kBase[4] = { L"http://a.test/d/p.html", L"https://b.test:8080/x/", L"file:///C:/dir/", L"ftp://c.test/pub/" };
            static const WCHAR *const kRel[4]  = { L"../q?a=1", L"sub/r%20s", L"/abs/t#h", L"u.txt" };
            WCHAR out[256]; DWORD len = 256;
            HRESULT hr = UrlCombineW(kBase[sf_rng_u32(&rng) & 3u], kRel[sf_rng_u32(&rng) & 3u], out, &len, 0);
            BYTE uh[8]; memset(uh, 0, sizeof uh);
            if (SUCCEEDED(hr)) UrlHashW(out, uh, sizeof uh);
            sf_set_ctx(cfg, pool, seed, step, "url_op");
            sf_log_step(cfg, pool, seed, step, "url_op", hr, len,
                        "h=%016llx", (unsigned long long)(SUCCEEDED(hr) ? (hash_wstr(out) ^ sf_hash_bytes(uh, sizeof uh)) : 0ULL));
        } else if (op == 4) {
            /* Color HLS / AdjustLuma + StrFormatByteSizeW */
            uint32_t rgb = sf_rng_u32(&rng) & 0x00FFFFFFu;
            int luma = (int)(sf_rng_u32(&rng) % 1001u) - 500;
            WORD h = 0, l = 0, s = 0;
            ColorRGBToHLS(rgb, &h, &l, &s);
            COLORREF c2 = ColorAdjustLuma(rgb, luma, (step & 1) ? TRUE : FALSE);
            WCHAR bs[48]; memset(bs, 0, sizeof bs);
            StrFormatByteSizeW((LONGLONG)(sf_rng_u32(&rng) & 0xFFFFFu) * 1024LL, bs, 48);
            sf_set_ctx(cfg, pool, seed, step, "color_fmt_op");
            sf_log_step(cfg, pool, seed, step, "color_fmt_op", (int64_t)c2, (DWORD)((h << 16) | l),
                        "s=%u,h=%016llx", (unsigned)s, (unsigned long long)hash_wstr(bs));
        } else {
            /* SHSetIniStringW / SHGetIniStringW roundtrip */
            uint32_t k = sf_rng_u32(&rng) % 4u;
            uint32_t wr = sf_rng_u32(&rng) & 1u;
            WCHAR kn[16]; _snwprintf(kn, 16, L"ik%u", (unsigned)k); kn[15] = 0;
            if (g_api.SHSetIniStringW && g_api.SHGetIniStringW) {
                if (wr) {
                    WCHAR val[24]; _snwprintf(val, 24, L"iv_%u", (unsigned)step); val[23] = 0;
                    BOOL ok = g_api.SHSetIniStringW(L"S", kn, val, ini_path);
                    sf_log_step(cfg, pool, seed, step, "ini_op", ok ? 1 : 0, 1, "k=%u", (unsigned)k);
                } else {
                    WCHAR out[32]; memset(out, 0, sizeof out);
                    DWORD n = g_api.SHGetIniStringW(L"S", kn, out, 32, ini_path);
                    sf_log_step(cfg, pool, seed, step, "ini_op", (int64_t)n, 0,
                                "h=%016llx", (unsigned long long)hash_wstr(out));
                }
            } else {
                sf_log_step(cfg, pool, seed, step, "ini_op", 0, 0, "skip=1");
            }
        }
    }

    if (usk && g_api.SHRegCloseUSKey) g_api.SHRegCloseUSKey(usk);
    for (int i = 0; i < 2; i++) if (bags[i]) IUnknown_Release(bags[i]);
    SHDeleteKeyW(HKEY_CURRENT_USER, reg_root);
    DeleteFileW(ini_path);
    return 1;
}

static DWORD WINAPI p8r6_shlw_mt_worker(LPVOID arg)
{
    P8R6MtCtx *ctx = (P8R6MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    uint32_t it = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        WCHAR out[256]; DWORD len = 256;
        UrlCanonicalizeW(L"https://example.com/a/../b?x=1", out, &len, 0);
        WCHAR pc[MAX_PATH];
        PathCanonicalizeW(pc, L"C:\\dir1\\dir2\\..\\file.txt");
        PathMatchSpecExW(L"sample.txt", L"*.txt;*.csv", PMSF_MULTIPLE);
        StrCmpLogicalW(L"item9", L"item10");
        WORD h, l, s;
        ColorRGBToHLS(RGB(it & 255, (it * 3) & 255, 128), &h, &l, &s);
        if (g_api.SHCreatePropertyBagOnMemory && g_api.SHPropertyBag_WriteLONG && (it & 3u) == 0) {
            IUnknown *bag = NULL;
            if (SUCCEEDED(g_api.SHCreatePropertyBagOnMemory(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag)) && bag) {
                g_api.SHPropertyBag_WriteLONG(bag, L"v", (LONG)it);
                IUnknown_Release(bag);
            }
        }
        it++;
    }
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_shlw_sh_stage3(sf_config_t *cfg)
{
    const char *pool = "shlw_sh";
    static const char kUrlSeed[]  = "https://user:pw@example.com:8443/a/b/../c%20d?k=v#frag";
    static const char kPathSeed[] = "C:\\alpha\\beta\\..\\gamma\\.\\doc_123.txt,-4";
    static const char kSpecSeed[] = "*.txt;doc_?.log;test*.*";

    /* 3A: Mutated URLs, paths, PathMatchSpecExW patterns, and TranslateURLW inputs */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A860002ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated URL */
        {
            uint8_t buf[128];
            size_t sl = sizeof(kUrlSeed) - 1;
            memcpy(buf, kUrlSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR wu[128];
            bytes_to_mut_wstr(buf, ml, wu, 128);
            WCHAR can[256], esc[256], part[128];
            DWORD nc = 256, ne = 256, np = 128;
            memset(can, 0, sizeof can); memset(esc, 0, sizeof esc); memset(part, 0, sizeof part);
            HRESULT hc = UrlCanonicalizeW(wu, can, &nc, 0);
            HRESULT he = UrlEscapeW(wu, esc, &ne, URL_ESCAPE_PERCENT);
            HRESULT hp = UrlGetPartW(wu, part, &np, URL_PART_SCHEME, 0);
            uint64_t hv = (SUCCEEDED(hc) ? hash_wstr(can) : 0) ^
                          (SUCCEEDED(he) ? hash_wstr(esc) : 0) ^
                          (SUCCEEDED(hp) ? hash_wstr(part) : 0);
            sf_set_ctx(cfg, pool, seed, step, "mut_url");
            sf_log_step(cfg, pool, seed, step++, "mut_url", hc, (DWORD)hp,
                        "he=0x%lx,h=%016llx", (unsigned long)he, (unsigned long long)hv);
        }

        /* 3A-2: Mutated Path + PathMatchSpecExW pattern */
        {
            uint8_t pbuf[128], sbuf[64];
            size_t pl = sizeof(kPathSeed) - 1, ssl = sizeof(kSpecSeed) - 1;
            memcpy(pbuf, kPathSeed, pl);
            memcpy(sbuf, kSpecSeed, ssl);
            size_t mpl = sf_mutate_blob(&rng, pbuf, pl, sizeof(pbuf) - 1);
            size_t msl = sf_mutate_blob(&rng, sbuf, ssl, sizeof(sbuf) - 1);
            WCHAR wp[128], ws[64], wcan[MAX_PATH];
            bytes_to_mut_wstr(pbuf, mpl, wp, 128);
            bytes_to_mut_wstr(sbuf, msl, ws, 64);
            memset(wcan, 0, sizeof wcan);
            BOOL bcan = PathCanonicalizeW(wcan, wp);
            HRESULT hm = PathMatchSpecExW(wp, ws, PMSF_MULTIPLE);
            WCHAR wico[128]; wcscpy(wico, wp);
            int idx = PathParseIconLocationW(wico);
            sf_set_ctx(cfg, pool, seed, step, "mut_path_spec");
            sf_log_step(cfg, pool, seed, step++, "mut_path_spec", hm, (DWORD)idx,
                        "c=%d,h=%016llx", bcan ? 1 : 0, (unsigned long long)(bcan ? hash_wstr(wcan) : 0ULL));
        }

        /* 3A-3: Mutated TranslateURLW (RNG lockstep even if url.dll absent) */
        {
            uint8_t buf[96];
            size_t sl = sizeof(kUrlSeed) - 1;
            memcpy(buf, kUrlSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR wu[96];
            bytes_to_mut_wstr(buf, ml, wu, 96);
            if (g_api.TranslateURLW) {
                LPWSTR out = NULL;
                HRESULT hr = g_api.TranslateURLW(wu, P8R6_TRANSLATE_GUESS, &out);
                uint64_t hv = hash_wstr(out);
                if (out) LocalFree(out);
                sf_set_ctx(cfg, pool, seed, step, "mut_translate_url");
                sf_log_step(cfg, pool, seed, step++, "mut_translate_url", hr, 0,
                            "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_translate_url", 0, 0, "skip=1");
            }
        }
    }

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8R6MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8r6_shlw_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * POOL 3: sat_com
 * Covers: winrt, winrt_audiostate, winrt_gamebar, gamingtcui, wbemdisp, wmiutils
 * ========================================================================= */

/* Minimal C vtables for IAudioStateMonitor and IGameBarStatics */
typedef struct P8AudioMon P8AudioMon;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8AudioMon *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8AudioMon *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8AudioMon *);
    HRESULT (STDMETHODCALLTYPE *RegisterCallback)(P8AudioMon *, void *, void *, LONGLONG *);
    void    (STDMETHODCALLTYPE *UnregisterCallback)(P8AudioMon *, LONGLONG);
    int     (STDMETHODCALLTYPE *GetSoundLevel)(P8AudioMon *);
} P8AudioMonVtbl;
struct P8AudioMon { const P8AudioMonVtbl *lpVtbl; };

static void WINAPI p8r6_audio_cb(P8AudioMon *mon, void *ctx) { (void)mon; (void)ctx; }

typedef struct P8GameBar P8GameBar;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(P8GameBar *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(P8GameBar *);
    ULONG   (STDMETHODCALLTYPE *Release)(P8GameBar *);
    HRESULT (STDMETHODCALLTYPE *GetIids)(P8GameBar *, ULONG *, GUID **);
    HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(P8GameBar *, P8HSTRING *);
    HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(P8GameBar *, int *);
    HRESULT (STDMETHODCALLTYPE *add_VisibilityChanged)(P8GameBar *, IUnknown *, P8EventToken *);
    HRESULT (STDMETHODCALLTYPE *remove_VisibilityChanged)(P8GameBar *, P8EventToken);
    HRESULT (STDMETHODCALLTYPE *add_IsInputRedirectedChanged)(P8GameBar *, IUnknown *, P8EventToken *);
    HRESULT (STDMETHODCALLTYPE *remove_IsInputRedirectedChanged)(P8GameBar *, P8EventToken);
    HRESULT (STDMETHODCALLTYPE *get_Visible)(P8GameBar *, uint8_t *);
    HRESULT (STDMETHODCALLTYPE *get_IsInputRedirected)(P8GameBar *, uint8_t *);
} P8GameBarVtbl;
struct P8GameBar { const P8GameBarVtbl *lpVtbl; };

static uint64_t hash_hstring(P8HSTRING h)
{
    if (!h || !g_api.WindowsGetStringRawBuffer) return 0ULL;
    UINT32 len = 0;
    LPCWSTR p = g_api.WindowsGetStringRawBuffer(h, &len);
    return p ? sf_hash_bytes(p, (size_t)len * sizeof(WCHAR)) : 0ULL;
}

static int run_sat_com_stage1(sf_config_t *cfg)
{
    const char *pool = "sat_com";
    uint32_t step = 0;

    /* 1. winrt: RoInitialize/Uninitialize + HSTRING full ops + RoGetActivationFactory boundary + RestrictedErrorInfo */
    if (g_api.WindowsCreateString && g_api.WindowsDeleteString &&
        g_api.WindowsDuplicateString && g_api.WindowsConcatString &&
        g_api.WindowsSubstring && g_api.WindowsSubstringWithSpecifiedLength &&
        g_api.WindowsTrimStringStart && g_api.WindowsTrimStringEnd &&
        g_api.WindowsCompareStringOrdinal && g_api.WindowsGetStringLen &&
        g_api.WindowsIsStringEmpty && g_api.WindowsStringHasEmbeddedNull) {
        HRESULT hro = g_api.RoInitialize ? g_api.RoInitialize(0 /* RO_INIT_SINGLETHREADED */) : S_FALSE;
        P8HSTRING s1 = NULL, s2 = NULL, sdup = NULL, scat = NULL, ssub = NULL, strim = NULL, srep = NULL, spat = NULL;
        HRESULT h1 = g_api.WindowsCreateString(L"  Hello", 7, &s1);
        HRESULT h2 = g_api.WindowsCreateString(L"World  ", 7, &s2);
        P8HSTRING_HEADER sref_hdr;
        P8HSTRING sref = NULL;
        HRESULT href = g_api.WindowsCreateStringReference
            ? g_api.WindowsCreateStringReference(L"RefStr", 6, &sref_hdr, &sref) : S_OK;
        HRESULT hd = g_api.WindowsDuplicateString(s1, &sdup);
        HRESULT hc = g_api.WindowsConcatString(s1, s2, &scat);
        HRESULT hs = g_api.WindowsSubstringWithSpecifiedLength(scat, 2, 10, &ssub);
        HRESULT hp = g_api.WindowsCreateString(L" ", 1, &spat);
        HRESULT ht = g_api.WindowsTrimStringStart(scat, spat, &strim);
        HRESULT hrp = g_api.WindowsReplaceString ? g_api.WindowsReplaceString(ssub, s2, s1, &srep) : S_OK;
        INT32 cmp = -99;
        HRESULT hcmp = g_api.WindowsCompareStringOrdinal(s1, sdup, &cmp);
        UINT32 len = g_api.WindowsGetStringLen(scat);
        BOOL emp0 = g_api.WindowsIsStringEmpty(NULL);
        BOOL emp1 = g_api.WindowsIsStringEmpty(scat);
        WCHAR emb_buf[5] = { L'A', 0, L'B', L'C', 0 };
        P8HSTRING semb = NULL;
        g_api.WindowsCreateString(emb_buf, 4, &semb);
        BOOL has_nul = FALSE;
        HRESULT hn = g_api.WindowsStringHasEmbeddedNull(semb, &has_nul);
        P8HSTRING soob = NULL;
        HRESULT hoob = g_api.WindowsSubstring(s1, 999, &soob);
        if (soob) g_api.WindowsDeleteString(soob);

        /* RoGetActivationFactory on unknown class */
        P8HSTRING sbad = NULL;
        g_api.WindowsCreateString(L"Windows.NonExistent.P8R6Class", 29, &sbad);
        IUnknown *fac = NULL;
        HRESULT hfac = g_api.RoGetActivationFactory ? g_api.RoGetActivationFactory(sbad, &IID_IUnknown, (void **)&fac) : E_NOTIMPL;
        if (fac) IUnknown_Release(fac);
        g_api.WindowsDeleteString(sbad);

        /* RoGetApartmentIdentifier & RoOriginateErrorW / GetRestrictedErrorInfo */
        UINT64 apt = 0;
        HRESULT hapt = g_api.RoGetApartmentIdentifier ? g_api.RoGetApartmentIdentifier(&apt) : E_NOTIMPL;
        HRESULT horig = g_api.RoOriginateErrorW ? g_api.RoOriginateErrorW(E_INVALIDARG, 4, L"P8R6") : E_NOTIMPL;
        IUnknown *rei = NULL;
        HRESULT hrei = g_api.GetRestrictedErrorInfo ? g_api.GetRestrictedErrorInfo(&rei) : E_NOTIMPL;
        if (rei) {
            if (g_api.SetRestrictedErrorInfo) g_api.SetRestrictedErrorInfo(NULL);
            IUnknown_Release(rei);
        }

        uint64_t hh = hash_hstring(scat) ^ hash_hstring(ssub) ^ hash_hstring(strim) ^ hash_hstring(srep) ^ hash_hstring(sref);
        if (semb) g_api.WindowsDeleteString(semb);
        if (srep) g_api.WindowsDeleteString(srep);
        if (strim) g_api.WindowsDeleteString(strim);
        if (spat) g_api.WindowsDeleteString(spat);
        if (ssub) g_api.WindowsDeleteString(ssub);
        if (scat) g_api.WindowsDeleteString(scat);
        if (sdup) g_api.WindowsDeleteString(sdup);
        if (s2) g_api.WindowsDeleteString(s2);
        if (s1) g_api.WindowsDeleteString(s1);
        if (SUCCEEDED(hro) && g_api.RoUninitialize) g_api.RoUninitialize();

        sf_set_ctx(cfg, pool, 0, step, "winrt_hstring");
        sf_log_step(cfg, pool, 0, step++, "winrt_hstring",
                    h1 | h2 | href | hd | hc | hs | hp | ht | hrp | hcmp | hn, (DWORD)hoob,
                    "len=%u,cmp=%d,emp=%d/%d,nul=%d,fac=0x%lx,apt=%d,rei=0x%lx/0x%lx,h=%016llx",
                    (unsigned)len, (int)cmp, emp0 ? 1 : 0, emp1 ? 1 : 0, has_nul ? 1 : 0,
                    (unsigned long)hfac, (SUCCEEDED(hapt) && apt != 0) ? 1 : 0,
                    (unsigned long)horig, (unsigned long)hrei, (unsigned long long)hh);
    } else {
        sf_log_step(cfg, pool, 0, step++, "winrt_hstring", 0, 0, "skip=1");
    }

    /* 2. winrt_audiostate: CreateRender/CaptureAudioStateMonitor + ForCategory */
    if (g_api.CreateRenderAudioStateMonitor && g_api.CreateCaptureAudioStateMonitor &&
        g_api.CreateRenderAudioStateMonitorForCategory && g_api.CreateCaptureAudioStateMonitorForCategory) {
        P8AudioMon *rmon = NULL, *cmon = NULL, *catm = NULL, *ccatm = NULL;
        HRESULT hr1 = g_api.CreateRenderAudioStateMonitor((void **)&rmon);
        HRESULT hr2 = g_api.CreateCaptureAudioStateMonitor((void **)&cmon);
        HRESULT hr3 = g_api.CreateRenderAudioStateMonitorForCategory(0, (void **)&catm);
        HRESULT hr4 = g_api.CreateCaptureAudioStateMonitorForCategory(0, (void **)&ccatm);
        volatile HRESULT hnull = E_FAIL;
        volatile DWORD seh_am = 0;
        SF_TRY { hnull = g_api.CreateRenderAudioStateMonitor(NULL); }
        SF_CATCH(seh_am) { hnull = E_POINTER; }
        SF_TRY_END;
        int lvl = -1;
        HRESULT hcb = E_FAIL;
        if (SUCCEEDED(hr1) && rmon) {
            lvl = rmon->lpVtbl->GetSoundLevel(rmon);
            LONGLONG reg = 0;
            hcb = rmon->lpVtbl->RegisterCallback(rmon, (void *)p8r6_audio_cb, NULL, &reg);
            if (SUCCEEDED(hcb) && reg) rmon->lpVtbl->UnregisterCallback(rmon, reg);
            rmon->lpVtbl->Release(rmon);
        }
        if (cmon)  cmon->lpVtbl->Release(cmon);
        if (catm)  catm->lpVtbl->Release(catm);
        if (ccatm) ccatm->lpVtbl->Release(ccatm);
        sf_log_step(cfg, pool, 0, step++, "winrt_audiostate", hr1 | hr2 | hr3 | hr4, (DWORD)hnull,
                    "seh=0x%lx,lvl=%d,cb=0x%lx", (unsigned long)seh_am, lvl, (unsigned long)hcb);
    } else {
        sf_log_step(cfg, pool, 0, step++, "winrt_audiostate", 0, 0, "skip=1");
    }

    /* 3. winrt_gamebar: Windows.Gaming.UI.GameBar safe read-only query + event add/remove */
    if (g_api.RoGetActivationFactory && g_api.WindowsCreateString && g_api.WindowsDeleteString) {
        P8HSTRING gbn = NULL;
        g_api.WindowsCreateString(L"Windows.Gaming.UI.GameBar", 25, &gbn);
        P8GameBar *gb = NULL;
        HRESULT hr = g_api.RoGetActivationFactory(gbn, &kIID_IGameBarStatics, (void **)&gb);
        g_api.WindowsDeleteString(gbn);
        if (SUCCEEDED(hr) && gb) {
            volatile uint8_t vis = 0xFF, redir = 0xFF;
            volatile HRESULT hv = E_FAIL, hi = E_FAIL, hvn = E_FAIL, hev = E_FAIL;
            volatile DWORD seh_gb = 0, seh_ev = 0;
            P8Unk handler = { { &g_p8u_vtbl }, 1 };
            P8EventToken tok = { 0 };
            SF_TRY {
                uint8_t lv = 0xFF, lr = 0xFF;
                hv = gb->lpVtbl->get_Visible(gb, &lv);
                hi = gb->lpVtbl->get_IsInputRedirected(gb, &lr);
                vis = lv; redir = lr;
            } SF_CATCH(seh_gb) { hv = (HRESULT)seh_gb; } SF_TRY_END;
            SF_TRY { hvn = gb->lpVtbl->get_Visible(gb, NULL); }
            SF_CATCH(seh_gb) { hvn = E_POINTER; }
            SF_TRY_END;
            SF_TRY {
                hev = gb->lpVtbl->add_VisibilityChanged(gb, &handler.unk, &tok);
                if (SUCCEEDED(hev)) gb->lpVtbl->remove_VisibilityChanged(gb, tok);
            } SF_CATCH(seh_ev) { hev = (HRESULT)seh_ev; } SF_TRY_END;
            gb->lpVtbl->Release(gb);
            sf_log_step(cfg, pool, 0, step++, "winrt_gamebar", (int64_t)(hv | hi | hev), (DWORD)hvn,
                        "seh=0x%lx/0x%lx,vis=%u,red=%u", (unsigned long)seh_gb, (unsigned long)seh_ev,
                        (unsigned)vis, (unsigned)redir);
        } else {
            sf_log_step(cfg, pool, 0, step++, "winrt_gamebar", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, pool, 0, step++, "winrt_gamebar", 0, 0, "skip=1");
    }

    /* 4. gamingtcui: non-UI privilege check + pending queue drain/cancel */
    if (g_api.CheckGamingPrivilegeSilently && g_api.ProcessPendingGameUI && g_api.TryCancelPendingGameUI) {
        volatile BOOL has_priv = TRUE;
        volatile HRESULT hp1 = E_FAIL, hp0 = E_FAIL;
        volatile DWORD seh_gp1 = 0, seh_gp = 0;
        SF_TRY {
            BOOL lpriv = TRUE;
            hp1 = g_api.CheckGamingPrivilegeSilently(254, NULL, NULL, &lpriv);
            has_priv = lpriv;
        } SF_CATCH(seh_gp1) { hp1 = E_POINTER; } SF_TRY_END;
        SF_TRY { hp0 = g_api.CheckGamingPrivilegeSilently(254, NULL, NULL, NULL); }
        SF_CATCH(seh_gp) { hp0 = E_POINTER; }
        SF_TRY_END;
        HRESULT hpr = g_api.ProcessPendingGameUI(FALSE);
        HRESULT htc = g_api.TryCancelPendingGameUI();
        sf_log_step(cfg, pool, 0, step++, "gamingtcui_nonui", (int64_t)(hp1 | hpr | htc), (DWORD)hp0,
                    "seh=0x%lx/0x%lx,priv=%d", (unsigned long)seh_gp1, (unsigned long)seh_gp, has_priv ? 1 : 0);
    } else {
        sf_log_step(cfg, pool, 0, step++, "gamingtcui_nonui", 0, 0, "skip=1");
    }

    /* 5. wbemdisp: SWbemLocator + SWbemNamedValueSet + SWbemObjectPath */
    {
        ISWbemLocator *loc = NULL;
        HRESULT hloc = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, (void **)&loc);
        HRESULT hsec = E_FAIL, hids = E_FAIL;
        DISPID did = DISPID_UNKNOWN;
        if (SUCCEEDED(hloc) && loc) {
            ISWbemSecurity *sec = NULL;
            hsec = ISWbemLocator_get_Security_(loc, &sec);
            if (sec) ISWbemSecurity_Release(sec);
            LPOLESTR nm = (LPOLESTR)L"ConnectServer";
            hids = ISWbemLocator_GetIDsOfNames(loc, &kGUID_NULL, &nm, 1, P8R6_LCID_US, &did);
            ISWbemLocator_Release(loc);
        }

        ISWbemNamedValueSet *nvs = NULL;
        HRESULT hnvs = CoCreateInstance(&kCLSID_SWbemNVS, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemNVS, (void **)&nvs);
        LONG nvs_cnt = -1;
        HRESULT hadd = E_FAIL;
        if (SUCCEEDED(hnvs) && nvs) {
            BSTR kn = SysAllocString(L"FlagA");
            VARIANT v; VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = 123;
            ISWbemNamedValue *nv = NULL;
            hadd = ISWbemNamedValueSet_Add(nvs, kn, &v, 0, &nv);
            if (nv) ISWbemNamedValue_Release(nv);
            ISWbemNamedValueSet_get_Count(nvs, &nvs_cnt);
            ISWbemNamedValueSet_DeleteAll(nvs);
            SysFreeString(kn);
            ISWbemNamedValueSet_Release(nvs);
        }

        ISWbemObjectPath *op = NULL;
        HRESULT hop = CoCreateInstance(&kCLSID_SWbemObjPath, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemObjPath, (void **)&op);
        HRESULT hpp = E_FAIL;
        uint64_t hcls = 0;
        if (SUCCEEDED(hop) && op) {
            BSTR p = SysAllocString(L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\"");
            hpp = ISWbemObjectPath_put_Path(op, p);
            SysFreeString(p);
            BSTR cls = NULL, ns = NULL;
            if (SUCCEEDED(ISWbemObjectPath_get_Class(op, &cls)) && cls) { hcls ^= hash_wstr(cls); SysFreeString(cls); }
            if (SUCCEEDED(ISWbemObjectPath_get_Namespace(op, &ns)) && ns) { hcls ^= hash_wstr(ns); SysFreeString(ns); }
            ISWbemObjectPath_Release(op);
        }
        sf_log_step(cfg, pool, 0, step++, "wbemdisp_objs", hloc | hsec | hids | hnvs | hadd | hop | hpp,
                    (DWORD)did, "cnt=%ld,h=%016llx", (long)nvs_cnt, (unsigned long long)hcls);
    }

    /* 6. wmiutils: CLSID_WbemDefPath (IWbemPath + IWbemPathKeyList) + CLSID_WbemStatusCodeText */
    {
        IWbemPath *wp = NULL;
        HRESULT hwp = CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, (void **)&wp);
        HRESULT hst = E_FAIL, hgt = E_FAIL, hcn = E_FAIL, hkl = E_FAIL, hbad = E_FAIL;
        ULONG nsc = 0, kcnt = 0;
        uint64_t hh = 0;
        if (SUCCEEDED(hwp) && wp) {
            hst = IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\.\\root\\cimv2:Win32_OperatingSystem.Name=\"OS1\"");
            WCHAR out[256]; ULONG olen = 256; memset(out, 0, sizeof out);
            hgt = IWbemPath_GetText(wp, WBEMPATH_GET_RELATIVE_ONLY, &olen, out);
            if (SUCCEEDED(hgt)) hh ^= hash_wstr(out);
            WCHAR cls[128]; ULONG clen = 128; memset(cls, 0, sizeof cls);
            hcn = IWbemPath_GetClassName(wp, &clen, cls);
            if (SUCCEEDED(hcn)) hh ^= hash_wstr(cls);
            IWbemPath_GetNamespaceCount(wp, &nsc);
            IWbemPathKeyList *kl = NULL;
            hkl = IWbemPath_GetKeyList(wp, &kl);
            if (SUCCEEDED(hkl) && kl) {
                IWbemPathKeyList_GetCount(kl, &kcnt);
                IWbemPathKeyList_Release(kl);
            }
            hbad = IWbemPath_SetText(wp, 0x7FFFFFFFu, L"root\\cimv2");
            IWbemPath_Release(wp);
        }

        IWbemStatusCodeText *sct = NULL;
        HRESULT hsct = CoCreateInstance(&kCLSID_WbemStatusCode, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemStatusCode, (void **)&sct);
        HRESULT he1 = E_FAIL, hf1 = E_FAIL;
        int e_nz = 0, f_nz = 0;
        if (SUCCEEDED(hsct) && sct) {
            BSTR et = NULL, ft = NULL;
            he1 = IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_NOT_FOUND, P8R6_LCID_US, 0, &et);
            if (et) { e_nz = wcslen(et) > 0 ? 1 : 0; SysFreeString(et); }
            hf1 = IWbemStatusCodeText_GetFacilityCodeText(sct, WBEM_E_NOT_FOUND, P8R6_LCID_US, 0, &ft);
            if (ft) { f_nz = wcslen(ft) > 0 ? 1 : 0; SysFreeString(ft); }
            IWbemStatusCodeText_Release(sct);
        }
        sf_log_step(cfg, pool, 0, step++, "wmiutils_path_err",
                    hwp | hst | hgt | hcn | hkl | hsct | he1 | hf1, (DWORD)hbad,
                    "ns=%lu,kc=%lu,txt=%d/%d,h=%016llx",
                    (unsigned long)nsc, (unsigned long)kcnt, e_nz, f_nz, (unsigned long long)hh);
    }

    return 1;
}

static int run_sat_com_stage2_seed(sf_config_t *cfg, uint64_t seed)
{
    const char *pool = "sat_com";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x86030003ULL);

    P8HSTRING hstrs[4] = { NULL, NULL, NULL, NULL };
    IWbemPath *wpath = NULL;
    CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, (void **)&wpath);
    ISWbemNamedValueSet *nvs = NULL;
    CoCreateInstance(&kCLSID_SWbemNVS, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemNVS, (void **)&nvs);
    ISWbemObjectPath *swop = NULL;
    CoCreateInstance(&kCLSID_SWbemObjPath, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemObjPath, (void **)&swop);

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 5u;
        if (op == 0 || op == 1) {
            /* HSTRING slot operations (create/dup/concat/substring/trim/compare/delete) */
            uint32_t s1 = sf_rng_u32(&rng) & 3u;
            uint32_t s2 = sf_rng_u32(&rng) & 3u;
            uint32_t sub = sf_rng_u32(&rng) % 6u;
            if (g_api.WindowsCreateString && g_api.WindowsDeleteString &&
                g_api.WindowsDuplicateString && g_api.WindowsConcatString &&
                g_api.WindowsSubstring && g_api.WindowsCompareStringOrdinal) {
                HRESULT hr = S_OK;
                if (sub == 0) {
                    WCHAR wb[24]; _snwprintf(wb, 24, L"t%u_%u", (unsigned)step, (unsigned)s1); wb[23] = 0;
                    if (hstrs[s1]) { g_api.WindowsDeleteString(hstrs[s1]); hstrs[s1] = NULL; }
                    hr = g_api.WindowsCreateString(wb, (UINT32)wcslen(wb), &hstrs[s1]);
                } else if (sub == 1) {
                    P8HSTRING dup = NULL;
                    hr = g_api.WindowsDuplicateString(hstrs[s1], &dup);
                    if (SUCCEEDED(hr)) {
                        if (hstrs[s2]) g_api.WindowsDeleteString(hstrs[s2]);
                        hstrs[s2] = dup;
                    }
                } else if (sub == 2) {
                    P8HSTRING cat = NULL;
                    UINT32 l1 = g_api.WindowsGetStringLen ? g_api.WindowsGetStringLen(hstrs[s1]) : 0;
                    UINT32 l2 = g_api.WindowsGetStringLen ? g_api.WindowsGetStringLen(hstrs[s2]) : 0;
                    if (l1 + l2 < 128) {
                        hr = g_api.WindowsConcatString(hstrs[s1], hstrs[s2], &cat);
                        if (SUCCEEDED(hr)) {
                            if (hstrs[s1]) g_api.WindowsDeleteString(hstrs[s1]);
                            hstrs[s1] = cat;
                        }
                    }
                } else if (sub == 3) {
                    P8HSTRING ss = NULL;
                    hr = g_api.WindowsSubstring(hstrs[s1], 1, &ss);
                    if (SUCCEEDED(hr)) {
                        if (hstrs[s2]) g_api.WindowsDeleteString(hstrs[s2]);
                        hstrs[s2] = ss;
                    }
                } else if (sub == 4) {
                    INT32 cmp = 0;
                    hr = g_api.WindowsCompareStringOrdinal(hstrs[s1], hstrs[s2], &cmp);
                } else {
                    if (hstrs[s1]) { g_api.WindowsDeleteString(hstrs[s1]); hstrs[s1] = NULL; }
                }
                sf_set_ctx(cfg, pool, seed, step, "hstr_op");
                sf_log_step(cfg, pool, seed, step, "hstr_op", hr, sub,
                            "h=%016llx", (unsigned long long)hash_hstring(hstrs[s1]));
            } else {
                sf_log_step(cfg, pool, seed, step, "hstr_op", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            /* IWbemPath + IWbemPathKeyList mutations */
            uint32_t sub = sf_rng_u32(&rng) % 5u;
            uint32_t k = sf_rng_u32(&rng) & 3u;
            if (wpath) {
                HRESULT hr = S_OK;
                uint64_t hv = 0;
                if (sub == 0) {
                    static const WCHAR *const kP[4] = {
                        L"\\\\.\\root\\cimv2:Win32_Service.Name=\"Spooler\"",
                        L"root\\default:MyClass.Id=7",
                        L"Win32_LogicalDisk.DeviceID=\"C:\"",
                        L"\\\\srv\\root\\wmi:Foo=@"
                    };
                    hr = IWbemPath_SetText(wpath, WBEMPATH_CREATE_ACCEPT_ALL, kP[k]);
                } else if (sub == 1) {
                    WCHAR cn[24]; _snwprintf(cn, 24, L"Cls_%u", (unsigned)k); cn[23] = 0;
                    hr = IWbemPath_SetClassName(wpath, cn);
                } else if (sub == 2) {
                    IWbemPathKeyList *kl = NULL;
                    hr = IWbemPath_GetKeyList(wpath, &kl);
                    if (SUCCEEDED(hr) && kl) {
                        VARIANT kv; VariantInit(&kv); V_VT(&kv) = VT_I4; V_I4(&kv) = (LONG)step;
                        hr = IWbemPathKeyList_SetKey2(kl, L"K", 0, CIM_SINT32, &kv);
                        IWbemPathKeyList_Release(kl);
                    }
                } else if (sub == 3) {
                    WCHAR out[256]; ULONG olen = 256; memset(out, 0, sizeof out);
                    hr = IWbemPath_GetText(wpath, WBEMPATH_GET_RELATIVE_ONLY, &olen, out);
                    if (SUCCEEDED(hr)) hv = hash_wstr(out);
                } else {
                    IWbemPathKeyList *kl = NULL;
                    if (SUCCEEDED(IWbemPath_GetKeyList(wpath, &kl)) && kl) {
                        hr = IWbemPathKeyList_RemoveAllKeys(kl, 0);
                        IWbemPathKeyList_Release(kl);
                    }
                }
                sf_set_ctx(cfg, pool, seed, step, "wbem_path_op");
                sf_log_step(cfg, pool, seed, step, "wbem_path_op", hr, sub, "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step, "wbem_path_op", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            /* ISWbemNamedValueSet lifecycle */
            uint32_t sub = sf_rng_u32(&rng) % 4u;
            uint32_t k = sf_rng_u32(&rng) & 3u;
            if (nvs) {
                WCHAR kn[16]; _snwprintf(kn, 16, L"nv%u", (unsigned)k); kn[15] = 0;
                BSTR bkn = SysAllocString(kn);
                HRESULT hr = S_OK;
                LONG cnt = 0;
                if (sub == 0) {
                    VARIANT v; VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = (LONG)step;
                    ISWbemNamedValue *nv = NULL;
                    hr = ISWbemNamedValueSet_Add(nvs, bkn, &v, 0, &nv);
                    if (nv) ISWbemNamedValue_Release(nv);
                } else if (sub == 1) {
                    ISWbemNamedValue *nv = NULL;
                    hr = ISWbemNamedValueSet_Item(nvs, bkn, 0, &nv);
                    if (nv) ISWbemNamedValue_Release(nv);
                } else if (sub == 2) {
                    hr = ISWbemNamedValueSet_Remove(nvs, bkn, 0);
                } else {
                    hr = ISWbemNamedValueSet_DeleteAll(nvs);
                }
                ISWbemNamedValueSet_get_Count(nvs, &cnt);
                SysFreeString(bkn);
                sf_set_ctx(cfg, pool, seed, step, "swbem_nvs_op");
                sf_log_step(cfg, pool, seed, step, "swbem_nvs_op", hr, sub, "cnt=%ld", (long)cnt);
            } else {
                sf_log_step(cfg, pool, seed, step, "swbem_nvs_op", 0, 0, "skip=1");
            }
        } else {
            /* ISWbemObjectPath put_Path / get_Class */
            uint32_t k = sf_rng_u32(&rng) & 3u;
            if (swop) {
                static const WCHAR *const kSP[4] = {
                    L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\"",
                    L"\\\\.\\root\\default:StdRegProv",
                    L"root\\cimv2:Win32_BIOS=@",
                    L"Win32_Share.Name=\"C$\""
                };
                BSTR bp = SysAllocString(kSP[k]);
                HRESULT hr = ISWbemObjectPath_put_Path(swop, bp);
                SysFreeString(bp);
                BSTR cls = NULL;
                uint64_t hv = 0;
                if (SUCCEEDED(ISWbemObjectPath_get_Class(swop, &cls)) && cls) { hv = hash_wstr(cls); SysFreeString(cls); }
                sf_set_ctx(cfg, pool, seed, step, "swbem_path_op");
                sf_log_step(cfg, pool, seed, step, "swbem_path_op", hr, k, "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step, "swbem_path_op", 0, 0, "skip=1");
            }
        }
    }

    if (swop) ISWbemObjectPath_Release(swop);
    if (nvs)  ISWbemNamedValueSet_Release(nvs);
    if (wpath) IWbemPath_Release(wpath);
    if (g_api.WindowsDeleteString) {
        for (int i = 0; i < 4; i++) if (hstrs[i]) g_api.WindowsDeleteString(hstrs[i]);
    }
    return 1;
}

static DWORD WINAPI p8r6_sat_mt_worker(LPVOID arg)
{
    P8R6MtCtx *ctx = (P8R6MtCtx *)arg;
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWbemPath *wp = NULL;
    CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, (void **)&wp);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        if (g_api.WindowsCreateString && g_api.WindowsConcatString && g_api.WindowsDeleteString) {
            P8HSTRING a = NULL, b = NULL, c = NULL;
            g_api.WindowsCreateString(L"MT_", 3, &a);
            g_api.WindowsCreateString(L"WinRT", 5, &b);
            g_api.WindowsConcatString(a, b, &c);
            if (c) g_api.WindowsDeleteString(c);
            if (b) g_api.WindowsDeleteString(b);
            if (a) g_api.WindowsDeleteString(a);
        }
        if (wp) {
            IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\"");
            WCHAR out[128]; ULONG len = 128;
            IWbemPath_GetText(wp, WBEMPATH_GET_RELATIVE_ONLY, &len, out);
        }
    }
    if (wp) IWbemPath_Release(wp);
    if (SUCCEEDED(ihr)) CoUninitialize();
    return 0;
}

static int run_sat_com_stage3(sf_config_t *cfg)
{
    const char *pool = "sat_com";
    static const char kWmiPathSeed[] = "\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\",Priority=8";
    static const char kHStrSeed[]    = "  WinRT_Fuzz::Seed_String  ";

    IWbemPath *wp = NULL;
    CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, (void **)&wp);
    ISWbemObjectPath *swop = NULL;
    CoCreateInstance(&kCLSID_SWbemObjPath, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemObjPath, (void **)&swop);

    /* 3A: Mutated WMI object paths (IWbemPath + ISWbemObjectPath) & mutated HSTRING ops */
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A860003ULL);
        uint32_t step = 8000;

        /* 3A-1: Mutated IWbemPath::SetText + GetText + GetClassName + GetNamespaceCount + GetKeyList */
        {
            uint8_t buf[128];
            size_t sl = sizeof(kWmiPathSeed) - 1;
            memcpy(buf, kWmiPathSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR wtxt[128];
            bytes_to_mut_wstr(buf, ml, wtxt, 128);
            if (wp) {
                HRESULT hst = IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, wtxt);
                WCHAR out[256], cls[128];
                ULONG olen = 256, clen = 128, nsc = 0, kc = 0;
                memset(out, 0, sizeof out); memset(cls, 0, sizeof cls);
                HRESULT hgt = SUCCEEDED(hst) ? IWbemPath_GetText(wp, WBEMPATH_GET_RELATIVE_ONLY, &olen, out) : E_FAIL;
                if (SUCCEEDED(hst)) {
                    IWbemPath_GetClassName(wp, &clen, cls);
                    IWbemPath_GetNamespaceCount(wp, &nsc);
                    IWbemPathKeyList *kl = NULL;
                    if (SUCCEEDED(IWbemPath_GetKeyList(wp, &kl)) && kl) {
                        IWbemPathKeyList_GetCount(kl, &kc);
                        IWbemPathKeyList_Release(kl);
                    }
                }
                sf_set_ctx(cfg, pool, seed, step, "mut_wbem_path");
                sf_log_step(cfg, pool, seed, step++, "mut_wbem_path", hst, (DWORD)hgt,
                            "ns=%lu,kc=%lu,h=%016llx", (unsigned long)nsc, (unsigned long)kc,
                            (unsigned long long)(hash_wstr(out) ^ hash_wstr(cls)));
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_wbem_path", 0, 0, "skip=1");
            }

            /* 3A-2: Feed same mutated path to ISWbemObjectPath::put_Path */
            if (swop) {
                BSTR bp = SysAllocString(wtxt);
                HRESULT hp = ISWbemObjectPath_put_Path(swop, bp);
                SysFreeString(bp);
                BSTR cls = NULL;
                uint64_t hc = 0;
                if (SUCCEEDED(hp) && SUCCEEDED(ISWbemObjectPath_get_Class(swop, &cls)) && cls) {
                    hc = hash_wstr(cls);
                    SysFreeString(cls);
                }
                sf_set_ctx(cfg, pool, seed, step, "mut_swbem_path");
                sf_log_step(cfg, pool, seed, step++, "mut_swbem_path", hp, 0,
                            "h=%016llx", (unsigned long long)hc);
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_swbem_path", 0, 0, "skip=1");
            }
        }

        /* 3A-3: Mutated HSTRING trim/replace/compare */
        {
            uint8_t buf[96];
            size_t sl = sizeof(kHStrSeed) - 1;
            memcpy(buf, kHStrSeed, sl);
            size_t ml = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 1);
            WCHAR ws[96];
            size_t wn = bytes_to_mut_wstr(buf, ml, ws, 96);
            if (g_api.WindowsCreateString && g_api.WindowsDeleteString &&
                g_api.WindowsTrimStringStart && g_api.WindowsTrimStringEnd) {
                P8HSTRING h1 = NULL, hp = NULL, ht1 = NULL, ht2 = NULL;
                HRESULT hcs = g_api.WindowsCreateString(ws, (UINT32)wn, &h1);
                g_api.WindowsCreateString(L" _:", 3, &hp);
                HRESULT ht = g_api.WindowsTrimStringStart(h1, hp, &ht1);
                HRESULT he = g_api.WindowsTrimStringEnd(ht1, hp, &ht2);
                uint64_t hv = hash_hstring(ht2);
                if (ht2) g_api.WindowsDeleteString(ht2);
                if (ht1) g_api.WindowsDeleteString(ht1);
                if (hp)  g_api.WindowsDeleteString(hp);
                if (h1)  g_api.WindowsDeleteString(h1);
                sf_set_ctx(cfg, pool, seed, step, "mut_hstring");
                sf_log_step(cfg, pool, seed, step++, "mut_hstring", hcs | ht | he, (DWORD)wn,
                            "h=%016llx", (unsigned long long)hv);
            } else {
                sf_log_step(cfg, pool, seed, step++, "mut_hstring", 0, 0, "skip=1");
            }
        }
    }

    if (swop) ISWbemObjectPath_Release(swop);
    if (wp)   IWbemPath_Release(wp);

    /* 3B: 150ms MT stress */
    {
        sf_set_ctx(cfg, pool, 0, 9999, "mt_stress");
        P8R6MtCtx mctx = { 0 };
        HANDLE ths[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, p8r6_sat_mt_worker, &mctx, 0, NULL);
        Sleep(150);
        InterlockedExchange(&mctx.stop, 1);
        for (int i = 0; i < 3; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        sf_log_step(cfg, pool, 0, 9999, "mt_stress", 0, 0, "ok=1");
    }
    return 1;
}

/* =========================================================================
 * Main Driver
 * ========================================================================= */

int main(int argc, char **argv)
{
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr < 0) return 1;
    if (pr > 0) return 0;

    HRESULT co_hr = OleInitialize(NULL);
    SF_CHECK(&cfg, "main", 0, 0, "OleInitialize", SUCCEEDED(co_hr),
             "OleInitialize hr=0x%08lx", (unsigned long)co_hr);

    WCHAR tmp_dir[MAX_PATH];
    memset(tmp_dir, 0, sizeof tmp_dir);
    SF_CHECK(&cfg, "main", 0, 0, "sf_make_temp_dir",
             sf_make_temp_dir(tmp_dir, MAX_PATH, L"p8r6"), "temp dir failed");

    p8r6_load_apis();
    sf_veh_begin();
    HANDLE wd = sf_watchdog_start(&cfg);

    /* Pool 1: com_ole */
    if (sf_pool_enabled(&cfg, "com_ole")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_com_ole_stage1(&cfg, tmp_dir);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_com_ole_stage2_seed(&cfg, cfg.seed_start + si)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_com_ole_stage3(&cfg);
    }

    /* Pool 2: shlw_sh */
    if (sf_pool_enabled(&cfg, "shlw_sh")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_shlw_sh_stage1(&cfg, tmp_dir);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_shlw_sh_stage2_seed(&cfg, cfg.seed_start + si, tmp_dir)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_shlw_sh_stage3(&cfg);
    }

    /* Pool 3: sat_com */
    if (sf_pool_enabled(&cfg, "sat_com")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) run_sat_com_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t si = 0; si < cfg.num_seeds; si++) {
                cfg.total_seeds++;
                if (!run_sat_com_stage2_seed(&cfg, cfg.seed_start + si)) break;
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) run_sat_com_stage3(&cfg);
    }

    sf_watchdog_stop(wd);
    sf_veh_end();
    p8r6_unload_apis();
    sf_rm_tree(tmp_dir);
    OleUninitialize();

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P8R6_FUZZ_COM_OLE_SH_1440 FAILED (%u failures, %llu seeds, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_seeds,
                (unsigned long long)cfg.total_steps);
        return 1;
    }

    if (!cfg.diff_log) {
        printf("TEST_P8R6_FUZZ_COM_OLE_SH_1440 OK (%llu seeds, %llu steps)\n",
               (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
    }
    return 0;
}

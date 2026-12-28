/*
 * Phase 8 Pass 2 Suite 7 (p8r7): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Networking / Firewall / NSI / Directory / Mail / Util (17 target src/ files).
 *
 * Target 17 src/ files:
 *   dhcpcsvc.cpp, dhcpsapi.cpp, fwpuclnt.cpp, hnetcfg.cpp, netapi32_ext.cpp,
 *   netprofm.cpp, nsi.cpp, ws2_32_ext.cpp, jsproxy.cpp, activeds.cpp,
 *   p3_adsldpc.cpp, mapi32.cpp, bluetooth_bth.cpp, tapi32.cpp, resutils.cpp,
 *   loadperf.cpp, utildll.cpp.
 *
 * Pools:
 *   net_dhcp - dhcpcsvc/dhcpcsvc6 (DhcpCApi*, DhcpRequestParams, DhcpUndoRequestParams,
 *              McastApi*), dhcpsapi (DhcpGetVersion, DhcpRpcFreeMemory, ThreadOptions),
 *              netapi32_ext (NetApiBuffer*, NetValidateName, NetGetJoinInformation,
 *              NetpwNameValidate, NetpwPathType), netprofm (CLSID_NetworkListManager
 *              read-only QI/boundary/enum), ws2_32_ext (WSAEnumProtocolsW,
 *              WSADuplicateSocketW loopback, TransmitFile, TransmitPackets, WSAEvent*),
 *              jsproxy (InternetInitializeAutoProxyDll, InternetGetProxyInfo,
 *              InternetDeInitializeAutoProxyDll + Stage 3A mutated PAC JS).
 *   fw_nsi   - fwpuclnt (FwpmEngineOpen0/Close0 dynamic session, Layer queries,
 *              permit-only provider/sublayer/filter lifecycle; honors UNSUPPORTED.md
 *              by never asserting block filters or IPsec tunnels succeed),
 *              hnetcfg (INetFwPolicy2 read-only boundary + standalone INetFwRule/2
 *              allow-rule property lifecycle without modifying host firewall),
 *              nsi (NsiGetParameter, NsiGetAllParameters, NsiEnumerateObjectsAllParameters,
 *              NsiFreeTable boundary probes), bluetooth_bth (BluetoothFindFirstRadio,
 *              BluetoothGetRadioInfo, BluetoothIsDiscoverable/Connectable,
 *              BluetoothSdpGetElementData + Stage 3A mutated SDP blobs),
 *              tapi32 (lineInitializeExW/lineShutdown/lineTranslateAddressW/lineGetCountryW).
 *   dir_mail - activeds & adsldpc (AllocADsMem/ReallocADsMem/FreeADsMem, AllocADsStr,
 *              ADsEncodeBinaryData/ADsDecodeBinaryData, ADsBuildVarArrayStr/Int,
 *              ADsSetLastError/GetLastError, ADsOpenObject/GetObject invalid paths),
 *              mapi32 (MAPIInitialize with MAPI_NT_SERVICE to prevent UI popups,
 *              MAPIAllocateBuffer/More/Free, ScInitMapiUtil/DeinitMapiUtil,
 *              OpenStreamOnFile, HexFromBin/FBinFromHex/FEqualNames),
 *              resutils (ResUtilFindDword/Sz/Binary/LongProperty, ResUtilVerifyPropertyTable,
 *              ResUtilVerifyPrivatePropertyList, ResUtilPropertyListFromParameterBlock,
 *              ResUtilDup/FreeParameterBlock, ResUtilDupString, ResUtilIsPathValid +
 *              Stage 3A mutated CLUSPROP_LIST blobs),
 *              loadperf (LoadPerfCounterTextStringsW/A, UnloadPerfCounterTextStringsW/A
 *              safe invalid-arg probes),
 *              utildll (CachedGetUserFromSid, StrConnectState/ProcessState/SdClass/WaitReason,
 *              ElapsedTimeString, CalculateDiffTime/ElapsedTime/CompareElapsedTime,
 *              Form/ParseDecoratedAsyncDeviceName).
 *
 * Stages:
 *   Stage 1 (seed=0):     Deterministic parameter & boundary sweeps.
 *   Stage 2 (seeds=16):   Stateful multi-step lifecycles (24 steps/seed default).
 *   Stage 3A (seeds=16):  Mutated self-contained blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): 150ms multi-threaded concurrency stress per pool.
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u
#define COBJMACROS

#include "seq_fuzz_common.h"

#include <ole2.h>
#include <oleauto.h>
#include <wchar.h>

#define VSLOT(obj, idx, fn_t) ((fn_t)(*(void ***)(obj))[(idx)])

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

/* =========================================================================
 * Explicit Win11 x64 / i386 ABI Structs & GUIDs
 * ========================================================================= */

DEF_GUID(K_CLSID_NetworkListManager, 0xdcb00c01, 0x570f, 0x4a9b, 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b);
DEF_GUID(K_IID_INetworkListManager,  0xdcb00000, 0x570f, 0x4a9b, 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b);
DEF_GUID(K_IID_IConnPtContainer,     0xb196b284, 0xbab4, 0x101a, 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
DEF_GUID(K_CLSID_NetFwPolicy2,       0xe2b3c97f, 0x6ae1, 0x41ac, 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd);
DEF_GUID(K_IID_INetFwPolicy2,        0x98325047, 0xc671, 0x4174, 0x8d,0x81,0xde,0xfc,0xd3,0xf0,0x31,0x86);
DEF_GUID(K_CLSID_NetFwRule,          0x2c5bc43e, 0x3369, 0x4c33, 0xab,0x0c,0xbe,0x94,0x69,0x67,0x7a,0xf4);
DEF_GUID(K_IID_INetFwRule,           0xaf230d27, 0xbaba, 0x4e42, 0xac,0xed,0xf5,0x24,0xf2,0x2c,0xfc,0xe2);
DEF_GUID(K_IID_INetFwRule2,          0x9c27c8da, 0x189b, 0x4dde, 0x89,0xf7,0x8b,0x39,0xa3,0x16,0x78,0x2c);
DEF_GUID(K_IID_Bogus,                0xdead7701, 0x1440, 0x4f77, 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22);
DEF_GUID(K_FWPM_LAYER_CONNECT_V4,    0xc38d57d1, 0x05a7, 0x4c33, 0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82);
DEF_GUID(K_WSAID_TRANSMITFILE,       0xb5367df0, 0xcbac, 0x11cf, 0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92);
DEF_GUID(K_WSAID_TRANSMITPACKETS,    0xd9689da0, 0x1f90, 0x11d3, 0x99,0x71,0x00,0xc0,0x4f,0x68,0xc8,0x76);

/* dhcpcsvc */
typedef struct {
    ULONG Flags;
    ULONG OptionId;
    BOOL  IsVendor;
    BYTE *Data;
    DWORD nBytesData;
} P8_DHCPCAPI_PARAMS;

typedef struct {
    ULONG               nParams;
    P8_DHCPCAPI_PARAMS *Params;
} P8_DHCPCAPI_PARAMS_ARRAY;

typedef struct {
    ULONG Flags;
    BYTE *Data;
    ULONG nBytesData;
} P8_DHCPCAPI_CLASSID;

/* jsproxy */
typedef struct {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
} P8_AUTOPROXY_SCRIPT_BUFFER;

/* fwpuclnt */
typedef struct {
    UINT32 size;
    UINT8 *data;
} P8_FWP_BYTE_BLOB;

typedef struct {
    UINT32 type;
    union {
        UINT8   uint8;
        UINT32  uint32;
        UINT64 *uint64;
    };
} P8_FWP_VALUE0;

typedef struct {
    WCHAR *name;
    WCHAR *description;
} P8_FWPM_DISPLAY_DATA0;

typedef struct {
    UINT32 type;
    GUID   filterType;
} P8_FWPM_ACTION0;

typedef struct {
    GUID                  sessionKey;
    P8_FWPM_DISPLAY_DATA0 displayData;
    UINT32                flags;
    UINT32                txnWaitTimeoutInMSec;
    DWORD                 processId;
    void                 *sid;
    WCHAR                *username;
    BOOL                  kernelMode;
} P8_FWPM_SESSION0;

typedef struct {
    GUID                  providerKey;
    P8_FWPM_DISPLAY_DATA0 displayData;
    UINT32                flags;
    P8_FWP_BYTE_BLOB      providerData;
    WCHAR                *serviceName;
} P8_FWPM_PROVIDER0;

typedef struct {
    GUID                  subLayerKey;
    P8_FWPM_DISPLAY_DATA0 displayData;
    UINT16                flags;
    GUID                 *providerKey;
    P8_FWP_BYTE_BLOB      providerData;
    UINT16                weight;
} P8_FWPM_SUBLAYER0;

typedef struct {
    GUID                  filterKey;
    P8_FWPM_DISPLAY_DATA0 displayData;
    UINT32                flags;
    GUID                 *providerKey;
    P8_FWP_BYTE_BLOB      providerData;
    GUID                  layerKey;
    GUID                  subLayerKey;
    P8_FWP_VALUE0         weight;
    UINT32                numFilterConditions;
    void                 *filterCondition;
    P8_FWPM_ACTION0       action;
    union {
        uint64_t __attribute__((aligned(8))) rawContext;
        GUID     providerContextKey;
    };
    GUID                 *reserved;
    uint64_t __attribute__((aligned(8))) filterId;
    P8_FWP_VALUE0         effectiveWeight;
} P8_FWPM_FILTER0;

typedef struct {
    GUID   *providerKey;
    GUID    layerKey;
    UINT32  enumType;
    UINT32  flags;
    void   *providerContextTemplate;
    UINT32  numFilterConditions;
    void   *filterCondition;
    UINT32  actionMask;
    GUID   *calloutKey;
} P8_FWPM_FILTER_ENUM_TEMPLATE0;

typedef struct {
    GUID                  layerKey;
    P8_FWPM_DISPLAY_DATA0 displayData;
    UINT32                flags;
    UINT32                numFields;
    void                 *field;
    GUID                  defaultSubLayerKey;
    UINT16                layerId;
} P8_FWPM_LAYER0;

/* nsi */
typedef struct {
    USHORT Length;
    ULONG  Type;
    GUID   Guid;
} P8_NPI_MODULEID;

/* bluetooth */
typedef struct {
    DWORD dwSize;
} P8_BT_FIND_RADIO_PARAMS;

typedef struct {
    DWORD  dwSize;
    DWORD  pad0;
    uint64_t __attribute__((aligned(8))) address;
    WCHAR  szName[248];
    ULONG  ulClassofDevice;
    USHORT lmpSubversion;
    USHORT manufacturer;
} P8_BT_RADIO_INFO;

typedef struct {
    DWORD type;
    DWORD specificType;
    union {
        uint64_t __attribute__((aligned(8))) u64;
        uint32_t u32;
        uint16_t u16;
        uint8_t  u8;
        GUID     uuid128;
        struct { BYTE *value; ULONG length; } seq;
    } data;
} P8_SDP_ELEMENT_DATA;

/* tapi32 */
typedef DWORD P8_HLINEAPP;

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union {
        HANDLE hEvent;
        HANDLE hCompletionPort;
    } Handles;
    DWORD dwCompletionKey;
} P8_LINEINITEXPARAMS;

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwDialableStringSize;
    DWORD dwDialableStringOffset;
    DWORD dwDisplayableStringSize;
    DWORD dwDisplayableStringOffset;
    DWORD dwCurrentCountry;
    DWORD dwDestCountry;
    DWORD dwTranslateResults;
} P8_LINETRANSLATEOUTPUT;

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwNumCountries;
    DWORD dwCountryListSize;
    DWORD dwCountryListOffset;
} P8_LINECOUNTRYLIST;

/* mapi32 */
typedef struct {
    ULONG ulVersion;
    ULONG ulFlags;
} P8_MAPIINIT_0;

typedef struct {
    GUID *lpguid;
    ULONG ulKind;
    union {
        LONG   lID;
        LPWSTR lpwstrName;
    } Kind;
} P8_MAPINAMEID;

/* resutils */
typedef struct {
    WCHAR    *Name;
    WCHAR    *KeyName;
    DWORD     Format;
    ULONG_PTR DefaultPtr;
    DWORD     Minimum;
    DWORD     Maximum;
    DWORD     Flags;
    DWORD     Offset;
} P8_RESUTIL_PROP_ITEM;

typedef struct {
    DWORD  dwPort;
    WCHAR *pszHost;
} P8_RU_PARAMS;

/* utildll */
typedef struct {
    USHORT days;
    USHORT hours;
    USHORT minutes;
    USHORT seconds;
} P8_ELAPSEDTIME;

/* ABI layout assertions (must match both Win64 and Win32) */
#if defined(__x86_64__) || defined(_M_AMD64)
_Static_assert(sizeof(P8_DHCPCAPI_PARAMS) == 32, "DHCPCAPI_PARAMS x64");
_Static_assert(sizeof(P8_DHCPCAPI_PARAMS_ARRAY) == 16, "DHCPCAPI_PARAMS_ARRAY x64");
_Static_assert(sizeof(P8_AUTOPROXY_SCRIPT_BUFFER) == 24, "AUTOPROXY_SCRIPT_BUFFER x64");
_Static_assert(sizeof(P8_FWPM_SESSION0) == 72, "FWPM_SESSION0 x64");
_Static_assert(sizeof(P8_FWPM_PROVIDER0) == 64, "FWPM_PROVIDER0 x64");
_Static_assert(sizeof(P8_FWPM_SUBLAYER0) == 72, "FWPM_SUBLAYER0 x64");
_Static_assert(sizeof(P8_FWPM_FILTER0) == 200, "FWPM_FILTER0 x64");
_Static_assert(sizeof(P8_FWPM_LAYER0) == 72, "FWPM_LAYER0 x64");
_Static_assert(sizeof(P8_RESUTIL_PROP_ITEM) == 48, "RESUTIL_PROP_ITEM x64");
#else
_Static_assert(sizeof(P8_DHCPCAPI_PARAMS) == 20, "DHCPCAPI_PARAMS x86");
_Static_assert(sizeof(P8_DHCPCAPI_PARAMS_ARRAY) == 8, "DHCPCAPI_PARAMS_ARRAY x86");
_Static_assert(sizeof(P8_AUTOPROXY_SCRIPT_BUFFER) == 12, "AUTOPROXY_SCRIPT_BUFFER x86");
_Static_assert(sizeof(P8_FWPM_SESSION0) == 48, "FWPM_SESSION0 x86");
_Static_assert(sizeof(P8_FWPM_PROVIDER0) == 40, "FWPM_PROVIDER0 x86");
_Static_assert(sizeof(P8_FWPM_SUBLAYER0) == 44, "FWPM_SUBLAYER0 x86");
_Static_assert(sizeof(P8_FWPM_FILTER0) == 152, "FWPM_FILTER0 x86");
_Static_assert(sizeof(P8_FWPM_LAYER0) == 56, "FWPM_LAYER0 x86");
_Static_assert(sizeof(P8_RESUTIL_PROP_ITEM) == 32, "RESUTIL_PROP_ITEM x86");
#endif
_Static_assert(sizeof(P8_NPI_MODULEID) == 24, "NPI_MODULEID");
_Static_assert(sizeof(P8_BT_RADIO_INFO) == 520, "BT_RADIO_INFO");
_Static_assert(sizeof(P8_SDP_ELEMENT_DATA) == 24, "SDP_ELEMENT_DATA");
_Static_assert(sizeof(P8_ELAPSEDTIME) == 8, "ELAPSEDTIME");

/* =========================================================================
 * Dynamic API Table (zero unused fields!)
 * ========================================================================= */

typedef struct {
    /* dhcpcsvc / dhcpcsvc6 */
    DWORD (WINAPI *DhcpCApiInitialize)(DWORD *);
    void  (WINAPI *DhcpCApiCleanup)(void);
    DWORD (WINAPI *DhcpRequestParams)(DWORD, void *, WCHAR *, P8_DHCPCAPI_CLASSID *,
                                      P8_DHCPCAPI_PARAMS_ARRAY, P8_DHCPCAPI_PARAMS_ARRAY,
                                      BYTE *, DWORD *, WCHAR *);
    DWORD (WINAPI *DhcpUndoRequestParams)(DWORD, void *, WCHAR *, WCHAR *);
    DWORD (WINAPI *McastApiStartup)(DWORD *);
    void  (WINAPI *McastApiCleanup)(void);
    void  (WINAPI *Dhcpv6CApiInitialize)(DWORD *);
    void  (WINAPI *Dhcpv6CApiCleanup)(void);

    /* dhcpsapi (optional on Win11 desktop) */
    DWORD (WINAPI *DhcpGetVersion)(const WCHAR *, DWORD *, DWORD *);
    void  (WINAPI *DhcpRpcFreeMemory)(void *);
    DWORD (WINAPI *DhcpGetThreadOptions)(DWORD *, void *);
    DWORD (WINAPI *DhcpSetThreadOptions)(DWORD, void *);

    /* netapi32 */
    DWORD (WINAPI *NetApiBufferAllocate)(DWORD, LPVOID *);
    DWORD (WINAPI *NetApiBufferSize)(LPVOID, LPDWORD);
    DWORD (WINAPI *NetApiBufferReallocate)(LPVOID, DWORD, LPVOID *);
    DWORD (WINAPI *NetApiBufferFree)(LPVOID);
    DWORD (WINAPI *NetValidateName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    DWORD (WINAPI *NetGetJoinInformation)(LPCWSTR, LPWSTR *, int *);
    DWORD (WINAPI *NetpwNameValidate)(LPCWSTR, DWORD, DWORD);
    DWORD (WINAPI *NetpwPathType)(LPCWSTR, LPDWORD, DWORD);

    /* ws2_32 / mswsock extension pointers */
    BOOL  (WINAPI *TransmitFile)(SOCKET, HANDLE, DWORD, DWORD, LPOVERLAPPED, LPTRANSMIT_FILE_BUFFERS, DWORD);
    BOOL  (WINAPI *TransmitPackets)(SOCKET, LPTRANSMIT_PACKETS_ELEMENT, DWORD, DWORD, LPOVERLAPPED, DWORD);

    /* jsproxy */
    BOOL  (WINAPI *InternetInitializeAutoProxyDll)(DWORD, char *, char *, void *, P8_AUTOPROXY_SCRIPT_BUFFER *);
    BOOL  (WINAPI *InternetDeInitializeAutoProxyDll)(char *, DWORD);
    BOOL  (WINAPI *InternetGetProxyInfo)(const char *, DWORD, char *, DWORD, char **, DWORD *);

    /* fwpuclnt */
    DWORD (WINAPI *FwpmEngineOpen0)(const WCHAR *, UINT32, void *, const P8_FWPM_SESSION0 *, HANDLE *);
    DWORD (WINAPI *FwpmEngineClose0)(HANDLE);
    void  (WINAPI *FwpmFreeMemory0)(void **);
    DWORD (WINAPI *FwpmTransactionBegin0)(HANDLE, UINT32);
    DWORD (WINAPI *FwpmTransactionAbort0)(HANDLE);
    DWORD (WINAPI *FwpmLayerGetByKey0)(HANDLE, const GUID *, P8_FWPM_LAYER0 **);
    DWORD (WINAPI *FwpmLayerGetById0)(HANDLE, UINT16, P8_FWPM_LAYER0 **);
    DWORD (WINAPI *FwpmProviderAdd0)(HANDLE, const P8_FWPM_PROVIDER0 *, void *);
    DWORD (WINAPI *FwpmProviderGetByKey0)(HANDLE, const GUID *, P8_FWPM_PROVIDER0 **);
    DWORD (WINAPI *FwpmProviderDeleteByKey0)(HANDLE, const GUID *);
    DWORD (WINAPI *FwpmSubLayerAdd0)(HANDLE, const P8_FWPM_SUBLAYER0 *, void *);
    DWORD (WINAPI *FwpmSubLayerDeleteByKey0)(HANDLE, const GUID *);
    DWORD (WINAPI *FwpmFilterAdd0)(HANDLE, const P8_FWPM_FILTER0 *, void *, UINT64 *);
    DWORD (WINAPI *FwpmFilterGetByKey0)(HANDLE, const GUID *, P8_FWPM_FILTER0 **);
    DWORD (WINAPI *FwpmFilterDeleteByKey0)(HANDLE, const GUID *);
    DWORD (WINAPI *FwpmFilterCreateEnumHandle0)(HANDLE, const P8_FWPM_FILTER_ENUM_TEMPLATE0 *, HANDLE *);
    DWORD (WINAPI *FwpmFilterEnum0)(HANDLE, HANDLE, UINT32, P8_FWPM_FILTER0 ***, UINT32 *);
    DWORD (WINAPI *FwpmFilterDestroyEnumHandle0)(HANDLE, HANDLE);

    /* nsi */
    DWORD (WINAPI *NsiGetParameter)(DWORD, const P8_NPI_MODULEID *, DWORD, const void *, DWORD, DWORD, void *, DWORD, DWORD);
    DWORD (WINAPI *NsiGetAllParameters)(DWORD, const P8_NPI_MODULEID *, DWORD, const void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD);
    DWORD (WINAPI *NsiEnumerateObjectsAllParameters)(DWORD, DWORD, const P8_NPI_MODULEID *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, DWORD *);
    void  (WINAPI *NsiFreeTable)(void *, void *, void *, void *);

    /* bluetoothapis */
    HANDLE (WINAPI *BluetoothFindFirstRadio)(const P8_BT_FIND_RADIO_PARAMS *, HANDLE *);
    BOOL   (WINAPI *BluetoothFindRadioClose)(HANDLE);
    DWORD  (WINAPI *BluetoothGetRadioInfo)(HANDLE, P8_BT_RADIO_INFO *);
    BOOL   (WINAPI *BluetoothIsDiscoverable)(HANDLE);
    BOOL   (WINAPI *BluetoothIsConnectable)(HANDLE);
    DWORD  (WINAPI *BluetoothSdpGetElementData)(const BYTE *, ULONG, P8_SDP_ELEMENT_DATA *);

    /* tapi32 */
    LONG (WINAPI *lineInitializeExW)(P8_HLINEAPP *, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, P8_LINEINITEXPARAMS *);
    LONG (WINAPI *lineShutdown)(P8_HLINEAPP);
    LONG (WINAPI *lineTranslateAddressW)(P8_HLINEAPP, DWORD, DWORD, const WCHAR *, DWORD, DWORD, P8_LINETRANSLATEOUTPUT *);
    LONG (WINAPI *lineGetCountryW)(DWORD, DWORD, P8_LINECOUNTRYLIST *);

    /* activeds */
    HRESULT (WINAPI *ADsEncodeBinaryData)(const BYTE *, DWORD, WCHAR **);
    HRESULT (WINAPI *ADsDecodeBinaryData)(const WCHAR *, BYTE **, ULONG *);
    void   *(WINAPI *AllocADsMem)(DWORD);
    void   *(WINAPI *ReallocADsMem)(void *, DWORD, DWORD);
    BOOL    (WINAPI *FreeADsMem)(void *);
    WCHAR  *(WINAPI *AllocADsStr)(const WCHAR *);
    BOOL    (WINAPI *ReallocADsStr)(WCHAR **, const WCHAR *);
    BOOL    (WINAPI *FreeADsStr)(WCHAR *);
    HRESULT (WINAPI *ADsBuildVarArrayStr)(WCHAR **, DWORD, VARIANT *);
    HRESULT (WINAPI *ADsBuildVarArrayInt)(DWORD *, DWORD, VARIANT *);
    HRESULT (WINAPI *ADsOpenObject)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *ADsGetObject)(const WCHAR *, const GUID *, void **);
    void    (WINAPI *ADsSetLastError)(DWORD, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *ADsGetLastError)(DWORD *, WCHAR *, DWORD, WCHAR *, DWORD);

    /* adsldpc (p3_adsldpc.cpp) */
    HRESULT (WINAPI *LdpcEncodeBinaryData)(const BYTE *, DWORD, WCHAR **);
    HRESULT (WINAPI *LdpcDecodeBinaryData)(const WCHAR *, BYTE **, ULONG *);
    void   *(WINAPI *LdpcAllocADsMem)(DWORD);
    BOOL    (WINAPI *LdpcFreeADsMem)(void *);

    /* mapi32 */
    HRESULT (WINAPI *MAPIInitialize)(LPVOID);
    void    (WINAPI *MAPIUninitialize)(void);
    LONG    (WINAPI *MAPIAllocateBuffer)(ULONG, LPVOID *);
    LONG    (WINAPI *MAPIAllocateMore)(ULONG, LPVOID, LPVOID *);
    ULONG   (WINAPI *MAPIFreeBuffer)(LPVOID);
    LONG    (WINAPI *ScInitMapiUtil)(ULONG);
    void    (WINAPI *DeinitMapiUtil)(void);
    HRESULT (WINAPI *OpenStreamOnFile)(void *, void *, ULONG, LPCSTR, LPCSTR, void **);
    void    (WINAPI *HexFromBin)(BYTE *, int, LPSTR);
    BOOL    (WINAPI *FBinFromHex)(LPSTR, BYTE *);
    BOOL    (WINAPI *FEqualNames)(const P8_MAPINAMEID *, const P8_MAPINAMEID *);

    /* resutils (optional on Win11 desktop) */
    DWORD  (WINAPI *ResUtilFindDwordProperty)(const void *, DWORD, const WCHAR *, DWORD *);
    DWORD  (WINAPI *ResUtilFindSzProperty)(const void *, DWORD, const WCHAR *, WCHAR **);
    DWORD  (WINAPI *ResUtilFindBinaryProperty)(const void *, DWORD, const WCHAR *, BYTE **, DWORD *);
    DWORD  (WINAPI *ResUtilFindLongProperty)(const void *, DWORD, const WCHAR *, LONG *);
    DWORD  (WINAPI *ResUtilVerifyPropertyTable)(const P8_RESUTIL_PROP_ITEM *, void *, BOOL, const void *, DWORD, BYTE *);
    DWORD  (WINAPI *ResUtilVerifyPrivatePropertyList)(const void *, DWORD);
    DWORD  (WINAPI *ResUtilPropertyListFromParameterBlock)(const P8_RESUTIL_PROP_ITEM *, void *, DWORD *, const BYTE *, DWORD *, DWORD *);
    DWORD  (WINAPI *ResUtilDupParameterBlock)(BYTE *, const BYTE *, const P8_RESUTIL_PROP_ITEM *);
    void   (WINAPI *ResUtilFreeParameterBlock)(BYTE *, const BYTE *, const P8_RESUTIL_PROP_ITEM *);
    WCHAR *(WINAPI *ResUtilDupString)(const WCHAR *);
    BOOL   (WINAPI *ResUtilIsPathValid)(const WCHAR *);

    /* loadperf */
    DWORD (WINAPI *LoadPerfCounterTextStringsW)(const WCHAR *, BOOL);
    DWORD (WINAPI *LoadPerfCounterTextStringsA)(const char *, BOOL);
    DWORD (WINAPI *UnloadPerfCounterTextStringsW)(const WCHAR *, BOOL);
    DWORD (WINAPI *UnloadPerfCounterTextStringsA)(const char *, BOOL);

    /* utildll */
    void         (WINAPI *CachedGetUserFromSid)(const void *, WCHAR *, ULONG *);
    const WCHAR *(WINAPI *StrConnectState)(ULONG, BOOL);
    const WCHAR *(WINAPI *StrProcessState)(ULONG);
    const WCHAR *(WINAPI *StrSdClass)(ULONG);
    const WCHAR *(WINAPI *StrSystemWaitReason)(ULONG);
    USHORT       (WINAPI *ElapsedTimeString)(const P8_ELAPSEDTIME *, BOOL, WCHAR *, USHORT);
    ULONG        (WINAPI *CalculateDiffTime)(ULONG, ULONG);
    ULONG        (WINAPI *CalculateElapsedTime)(const FILETIME *, const FILETIME *, P8_ELAPSEDTIME *);
    INT          (WINAPI *CompareElapsedTime)(const P8_ELAPSEDTIME *, const P8_ELAPSEDTIME *, BOOL);
    const WCHAR *(WINAPI *GetUnknownString)(void);
    HRESULT      (WINAPI *FormDecoratedAsyncDeviceName)(WCHAR *, DWORD, const void *);
    void         (WINAPI *ParseDecoratedAsyncDeviceName)(const WCHAR *, void *);
} p8_api_t;

static p8_api_t g_api;
static WCHAR    g_tmp_dir[MAX_PATH];
static char     g_tmp_dir_a[MAX_PATH];
static int      g_mapi_client_reg = 0;
static int      g_mapi_avail      = 0;
static HRESULT  g_mapi_init_hr    = E_FAIL;

/* Probe HKCU/HKLM\SOFTWARE\Clients\Mail before calling MAPIInitialize:
 * Windows' inbox mapi32.dll stub pops a blocking modal dialog ("no default
 * mail client") on headless Win11 even when MAPI_NT_SERVICE is passed. */
static int mapi_client_in_root(HKEY root) {
    HKEY hMail = NULL;
    if (RegOpenKeyExW(root, L"SOFTWARE\\Clients\\Mail", 0, KEY_READ, &hMail) != ERROR_SUCCESS)
        return 0;
    WCHAR client[128] = { 0 };
    DWORD type = 0, cb = sizeof(client) - sizeof(WCHAR);
    LONG rc = RegQueryValueExW(hMail, NULL, NULL, &type, (BYTE *)client, &cb);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || !client[0]) {
        RegCloseKey(hMail);
        return 0;
    }
    HKEY hCli = NULL;
    int has_dll = 0;
    if (RegOpenKeyExW(hMail, client, 0, KEY_READ, &hCli) == ERROR_SUCCESS) {
        static const WCHAR *const kVals[2] = { L"DLLPathEx", L"DLLPath" };
        for (int i = 0; i < 2; i++) {
            WCHAR dll[MAX_PATH] = { 0 };
            DWORD dt = 0, dcb = sizeof(dll) - sizeof(WCHAR);
            if (RegQueryValueExW(hCli, kVals[i], NULL, &dt, (BYTE *)dll, &dcb) == ERROR_SUCCESS &&
                (dt == REG_SZ || dt == REG_EXPAND_SZ) && dll[0]) {
                const WCHAR *base = wcsrchr(dll, L'\\');
                base = base ? (base + 1) : dll;
                if (_wcsicmp(base, L"mapi32.dll") != 0 && _wcsicmp(base, L"mapistub.dll") != 0) {
                    has_dll = 1;
                    break;
                }
            }
        }
        RegCloseKey(hCli);
    }
    RegCloseKey(hMail);
    return has_dll;
}

static int mapi_has_registered_client(void) {
    return mapi_client_in_root(HKEY_CURRENT_USER) || mapi_client_in_root(HKEY_LOCAL_MACHINE);
}

static void *gpa2(HMODULE m, const char *n1, const char *n2) {
    if (!m) return NULL;
    void *p = (void *)GetProcAddress(m, n1);
    if (!p && n2) p = (void *)GetProcAddress(m, n2);
    return p;
}

#define LOAD(mod, field, sym) \
    do { if (mod) *(void **)&g_api.field = (void *)GetProcAddress((mod), (sym)); } while (0)
#define LOAD2(mod, field, s1, s2) \
    do { if (mod) *(void **)&g_api.field = gpa2((mod), (s1), (s2)); } while (0)

static void init_apis(void) {
    memset(&g_api, 0, sizeof(g_api));
    HMODULE h_dhcp  = LoadLibraryA("dhcpcsvc.dll");
    HMODULE h_dhcp6 = LoadLibraryA("dhcpcsvc6.dll");
    HMODULE h_dsapi = LoadLibraryA("dhcpsapi.dll");
    HMODULE h_net   = LoadLibraryA("netapi32.dll");
    HMODULE h_jsp   = LoadLibraryA("jsproxy.dll");
    HMODULE h_fwp   = LoadLibraryA("fwpuclnt.dll");
    HMODULE h_nsi   = LoadLibraryA("nsi.dll");
    HMODULE h_bth   = LoadLibraryA("bluetoothapis.dll");
    if (!h_bth) h_bth = LoadLibraryA("bthprops.cpl");
    HMODULE h_tapi  = LoadLibraryA("tapi32.dll");
    HMODULE h_ads   = LoadLibraryA("activeds.dll");
    HMODULE h_ldpc  = LoadLibraryA("adsldpc.dll");
    HMODULE h_mapi  = LoadLibraryA("mapi32.dll");
    HMODULE h_ru    = LoadLibraryA("resutils.dll");
    HMODULE h_lp    = LoadLibraryA("loadperf.dll");
    HMODULE h_util  = LoadLibraryA("utildll.dll");

    LOAD(h_dhcp, DhcpCApiInitialize, "DhcpCApiInitialize");
    LOAD(h_dhcp, DhcpCApiCleanup, "DhcpCApiCleanup");
    LOAD(h_dhcp, DhcpRequestParams, "DhcpRequestParams");
    LOAD(h_dhcp, DhcpUndoRequestParams, "DhcpUndoRequestParams");
    LOAD(h_dhcp, McastApiStartup, "McastApiStartup");
    LOAD(h_dhcp, McastApiCleanup, "McastApiCleanup");
    LOAD(h_dhcp6, Dhcpv6CApiInitialize, "Dhcpv6CApiInitialize");
    LOAD(h_dhcp6, Dhcpv6CApiCleanup, "Dhcpv6CApiCleanup");

    LOAD(h_dsapi, DhcpGetVersion, "DhcpGetVersion");
    LOAD(h_dsapi, DhcpRpcFreeMemory, "DhcpRpcFreeMemory");
    LOAD(h_dsapi, DhcpGetThreadOptions, "DhcpGetThreadOptions");
    LOAD(h_dsapi, DhcpSetThreadOptions, "DhcpSetThreadOptions");

    LOAD(h_net, NetApiBufferAllocate, "NetApiBufferAllocate");
    LOAD(h_net, NetApiBufferSize, "NetApiBufferSize");
    LOAD(h_net, NetApiBufferReallocate, "NetApiBufferReallocate");
    LOAD(h_net, NetApiBufferFree, "NetApiBufferFree");
    LOAD(h_net, NetValidateName, "NetValidateName");
    LOAD(h_net, NetGetJoinInformation, "NetGetJoinInformation");
    LOAD(h_net, NetpwNameValidate, "NetpwNameValidate");
    LOAD(h_net, NetpwPathType, "NetpwPathType");

    /* Resolve TransmitFile & TransmitPackets via standard Winsock extension ioctl */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != INVALID_SOCKET) {
        DWORD br = 0;
        GUID g_tf = K_WSAID_TRANSMITFILE;
        GUID g_tp = K_WSAID_TRANSMITPACKETS;
        WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tf, sizeof(g_tf),
                 &g_api.TransmitFile, sizeof(g_api.TransmitFile), &br, NULL, NULL);
        WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tp, sizeof(g_tp),
                 &g_api.TransmitPackets, sizeof(g_api.TransmitPackets), &br, NULL, NULL);
        closesocket(s);
    }

    LOAD(h_jsp, InternetInitializeAutoProxyDll, "InternetInitializeAutoProxyDll");
    LOAD(h_jsp, InternetDeInitializeAutoProxyDll, "InternetDeInitializeAutoProxyDll");
    LOAD(h_jsp, InternetGetProxyInfo, "InternetGetProxyInfo");

    LOAD(h_fwp, FwpmEngineOpen0, "FwpmEngineOpen0");
    LOAD(h_fwp, FwpmEngineClose0, "FwpmEngineClose0");
    LOAD(h_fwp, FwpmFreeMemory0, "FwpmFreeMemory0");
    LOAD(h_fwp, FwpmTransactionBegin0, "FwpmTransactionBegin0");
    LOAD(h_fwp, FwpmTransactionAbort0, "FwpmTransactionAbort0");
    LOAD(h_fwp, FwpmLayerGetByKey0, "FwpmLayerGetByKey0");
    LOAD(h_fwp, FwpmLayerGetById0, "FwpmLayerGetById0");
    LOAD(h_fwp, FwpmProviderAdd0, "FwpmProviderAdd0");
    LOAD(h_fwp, FwpmProviderGetByKey0, "FwpmProviderGetByKey0");
    LOAD(h_fwp, FwpmProviderDeleteByKey0, "FwpmProviderDeleteByKey0");
    LOAD(h_fwp, FwpmSubLayerAdd0, "FwpmSubLayerAdd0");
    LOAD(h_fwp, FwpmSubLayerDeleteByKey0, "FwpmSubLayerDeleteByKey0");
    LOAD(h_fwp, FwpmFilterAdd0, "FwpmFilterAdd0");
    LOAD(h_fwp, FwpmFilterGetByKey0, "FwpmFilterGetByKey0");
    LOAD(h_fwp, FwpmFilterDeleteByKey0, "FwpmFilterDeleteByKey0");
    LOAD(h_fwp, FwpmFilterCreateEnumHandle0, "FwpmFilterCreateEnumHandle0");
    LOAD(h_fwp, FwpmFilterEnum0, "FwpmFilterEnum0");
    LOAD(h_fwp, FwpmFilterDestroyEnumHandle0, "FwpmFilterDestroyEnumHandle0");

    LOAD(h_nsi, NsiGetParameter, "NsiGetParameter");
    LOAD(h_nsi, NsiGetAllParameters, "NsiGetAllParameters");
    LOAD(h_nsi, NsiEnumerateObjectsAllParameters, "NsiEnumerateObjectsAllParameters");
    LOAD(h_nsi, NsiFreeTable, "NsiFreeTable");

    LOAD(h_bth, BluetoothFindFirstRadio, "BluetoothFindFirstRadio");
    LOAD(h_bth, BluetoothFindRadioClose, "BluetoothFindRadioClose");
    LOAD(h_bth, BluetoothGetRadioInfo, "BluetoothGetRadioInfo");
    LOAD(h_bth, BluetoothIsDiscoverable, "BluetoothIsDiscoverable");
    LOAD(h_bth, BluetoothIsConnectable, "BluetoothIsConnectable");
    LOAD(h_bth, BluetoothSdpGetElementData, "BluetoothSdpGetElementData");

    LOAD(h_tapi, lineInitializeExW, "lineInitializeExW");
    LOAD(h_tapi, lineShutdown, "lineShutdown");
    LOAD(h_tapi, lineTranslateAddressW, "lineTranslateAddressW");
    LOAD(h_tapi, lineGetCountryW, "lineGetCountryW");

    LOAD(h_ads, ADsEncodeBinaryData, "ADsEncodeBinaryData");
    LOAD(h_ads, ADsDecodeBinaryData, "ADsDecodeBinaryData");
    LOAD(h_ads, AllocADsMem, "AllocADsMem");
    LOAD(h_ads, ReallocADsMem, "ReallocADsMem");
    LOAD(h_ads, FreeADsMem, "FreeADsMem");
    LOAD(h_ads, AllocADsStr, "AllocADsStr");
    LOAD(h_ads, ReallocADsStr, "ReallocADsStr");
    LOAD(h_ads, FreeADsStr, "FreeADsStr");
    LOAD(h_ads, ADsBuildVarArrayStr, "ADsBuildVarArrayStr");
    LOAD(h_ads, ADsBuildVarArrayInt, "ADsBuildVarArrayInt");
    LOAD(h_ads, ADsOpenObject, "ADsOpenObject");
    LOAD(h_ads, ADsGetObject, "ADsGetObject");
    LOAD(h_ads, ADsSetLastError, "ADsSetLastError");
    LOAD(h_ads, ADsGetLastError, "ADsGetLastError");

    LOAD(h_ldpc, LdpcEncodeBinaryData, "ADsEncodeBinaryData");
    LOAD(h_ldpc, LdpcDecodeBinaryData, "ADsDecodeBinaryData");
    LOAD(h_ldpc, LdpcAllocADsMem, "AllocADsMem");
    LOAD(h_ldpc, LdpcFreeADsMem, "FreeADsMem");

    LOAD2(h_mapi, MAPIInitialize, "MAPIInitialize", "MAPIInitialize@4");
    LOAD2(h_mapi, MAPIUninitialize, "MAPIUninitialize", "MAPIUninitialize@0");
    LOAD2(h_mapi, MAPIAllocateBuffer, "MAPIAllocateBuffer", "MAPIAllocateBuffer@8");
    LOAD2(h_mapi, MAPIAllocateMore, "MAPIAllocateMore", "MAPIAllocateMore@12");
    LOAD2(h_mapi, MAPIFreeBuffer, "MAPIFreeBuffer", "MAPIFreeBuffer@4");
    LOAD2(h_mapi, ScInitMapiUtil, "ScInitMapiUtil@4", "ScInitMapiUtil");
    LOAD2(h_mapi, DeinitMapiUtil, "DeinitMapiUtil@0", "DeinitMapiUtil");
    LOAD2(h_mapi, OpenStreamOnFile, "OpenStreamOnFile", "OpenStreamOnFile@24");
    LOAD2(h_mapi, HexFromBin, "HexFromBin@12", "HexFromBin");
    LOAD2(h_mapi, FBinFromHex, "FBinFromHex@8", "FBinFromHex");
    LOAD2(h_mapi, FEqualNames, "FEqualNames@8", "FEqualNames");

    LOAD(h_ru, ResUtilFindDwordProperty, "ResUtilFindDwordProperty");
    LOAD(h_ru, ResUtilFindSzProperty, "ResUtilFindSzProperty");
    LOAD(h_ru, ResUtilFindBinaryProperty, "ResUtilFindBinaryProperty");
    LOAD(h_ru, ResUtilFindLongProperty, "ResUtilFindLongProperty");
    LOAD(h_ru, ResUtilVerifyPropertyTable, "ResUtilVerifyPropertyTable");
    LOAD(h_ru, ResUtilVerifyPrivatePropertyList, "ResUtilVerifyPrivatePropertyList");
    LOAD(h_ru, ResUtilPropertyListFromParameterBlock, "ResUtilPropertyListFromParameterBlock");
    LOAD(h_ru, ResUtilDupParameterBlock, "ResUtilDupParameterBlock");
    LOAD(h_ru, ResUtilFreeParameterBlock, "ResUtilFreeParameterBlock");
    LOAD(h_ru, ResUtilDupString, "ResUtilDupString");
    LOAD(h_ru, ResUtilIsPathValid, "ResUtilIsPathValid");

    LOAD(h_lp, LoadPerfCounterTextStringsW, "LoadPerfCounterTextStringsW");
    LOAD(h_lp, LoadPerfCounterTextStringsA, "LoadPerfCounterTextStringsA");
    LOAD(h_lp, UnloadPerfCounterTextStringsW, "UnloadPerfCounterTextStringsW");
    LOAD(h_lp, UnloadPerfCounterTextStringsA, "UnloadPerfCounterTextStringsA");

    LOAD(h_util, CachedGetUserFromSid, "CachedGetUserFromSid");
    LOAD(h_util, StrConnectState, "StrConnectState");
    LOAD(h_util, StrProcessState, "StrProcessState");
    LOAD(h_util, StrSdClass, "StrSdClass");
    LOAD(h_util, StrSystemWaitReason, "StrSystemWaitReason");
    LOAD(h_util, ElapsedTimeString, "ElapsedTimeString");
    LOAD(h_util, CalculateDiffTime, "CalculateDiffTime");
    LOAD(h_util, CalculateElapsedTime, "CalculateElapsedTime");
    LOAD(h_util, CompareElapsedTime, "CompareElapsedTime");
    LOAD(h_util, GetUnknownString, "GetUnknownString");
    LOAD(h_util, FormDecoratedAsyncDeviceName, "FormDecoratedAsyncDeviceName");
    LOAD(h_util, ParseDecoratedAsyncDeviceName, "ParseDecoratedAsyncDeviceName");
}

/* =========================================================================
 * Shared Small Helpers
 * ========================================================================= */

static uint64_t hash_wstr(const WCHAR *s) {
    if (!s) return 0;
    return sf_hash_bytes(s, wcslen(s) * sizeof(WCHAR));
}

static uint64_t hash_astr(const char *s) {
    if (!s) return 0;
    return sf_hash_bytes(s, strlen(s));
}

static void fill_pattern(BYTE *p, size_t n, uint32_t tag) {
    for (size_t i = 0; i < n; i++)
        p[i] = (BYTE)((tag * 31u + (uint32_t)i * 17u + 0x5Au) & 0xFFu);
}

static int make_loopback_tcp_pair(SOCKET *s_cli, SOCKET *s_srv) {
    *s_cli = INVALID_SOCKET;
    *s_srv = INVALID_SOCKET;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = (int)sizeof(sa);
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(ls, 2) != 0 ||
        getsockname(ls, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(c, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(c);
        closesocket(ls);
        return 0;
    }
    SOCKET a = accept(ls, NULL, NULL);
    closesocket(ls);
    if (a == INVALID_SOCKET) { closesocket(c); return 0; }
    DWORD tmo = 1000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo));
    setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo));
    *s_cli = c;
    *s_srv = a;
    return 1;
}

static int write_temp_file_a(const char *name, const void *data, DWORD len, char *out_path, size_t cap) {
    int n = snprintf(out_path, cap, "%s\\%s", g_tmp_dir_a, name);
    if (n <= 0 || (size_t)n >= cap) return 0;
    HANDLE h = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

/* =========================================================================
 * POOL 1: net_dhcp
 *   dhcpcsvc, dhcpsapi, netapi32_ext, netprofm, ws2_32_ext, jsproxy
 * ========================================================================= */

static const char K_PAC_DIRECT[] =
    "function FindProxyForURL(url, host) { return \"DIRECT\"; }";

static const char K_PAC_RULES[] =
    "function FindProxyForURL(url, host) {"
    " if (isPlainHostName(host) || dnsDomainIs(host, \".local\")) return \"DIRECT\";"
    " if (shExpMatch(url, \"http://*.test/*\")) return \"PROXY 127.0.0.1:8080\";"
    " return \"PROXY 127.0.0.1:3128; DIRECT\"; }";

static void net_dhcp_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. dhcpcsvc / dhcpcsvc6 / Mcast */
    if (g_api.DhcpCApiInitialize && g_api.DhcpCApiCleanup) {
        DWORD ver = 0, exc = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_init_null");
        sf_gle_arm();
        DWORD r = 0, gle = 0;
        SF_TRY { r = g_api.DhcpCApiInitialize(NULL); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        gle = sf_gle_read();
        if (r == 0 && !exc) g_api.DhcpCApiCleanup();
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_init_null", (int64_t)r, gle, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_init_ok");
        sf_gle_arm();
        r = g_api.DhcpCApiInitialize(&ver);
        gle = sf_gle_read();
        if (r == 0) g_api.DhcpCApiCleanup();
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_init_ok", (int64_t)r, gle, "ver=%lu", (unsigned long)ver);
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcp_init_null", 0, 0, "skip=1");
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcp_init_ok", 0, 0, "skip=1");
    }

    if (g_api.DhcpRequestParams) {
        P8_DHCPCAPI_PARAMS_ARRAY empty = { 0, NULL };
        BYTE buf[64];
        DWORD sz = sizeof(buf), exc = 0, r = 0;
        WCHAR bad_adp[] = L"NonExistentAdapter_p8r7";

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_req_badflags");
        sf_gle_arm();
        SF_TRY {
            r = g_api.DhcpRequestParams(0xFFFFFFFFu, NULL, bad_adp, NULL, empty, empty, buf, &sz, NULL);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_req_badflags", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_req_nullsz");
        exc = 0; sf_gle_arm();
        SF_TRY {
            r = g_api.DhcpRequestParams(2 /* SYNCHRONOUS */, NULL, bad_adp, NULL, empty, empty, buf, NULL, NULL);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_req_nullsz", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_req_resv");
        exc = 0; sz = sizeof(buf); sf_gle_arm();
        SF_TRY {
            r = g_api.DhcpRequestParams(2, (void *)(uintptr_t)1, bad_adp, NULL, empty, empty, buf, &sz, NULL);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_req_resv", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_req_noadp");
        exc = 0; sz = sizeof(buf); sf_gle_arm();
        SF_TRY {
            r = g_api.DhcpRequestParams(2, NULL, bad_adp, NULL, empty, empty, buf, &sz, NULL);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_req_noadp", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcp_req", 0, 0, "skip=1");
    }

    if (g_api.DhcpUndoRequestParams) {
        DWORD exc = 0, r = 0;
        WCHAR rid[] = L"ReqId_p8r7";
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_undo_null");
        sf_gle_arm();
        SF_TRY { r = g_api.DhcpUndoRequestParams(0, NULL, NULL, NULL); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_undo_null", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcp_undo_flags");
        exc = 0; sf_gle_arm();
        SF_TRY { r = g_api.DhcpUndoRequestParams(1, NULL, NULL, rid); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcp_undo_flags", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcp_undo_null", 0, 0, "skip=1");
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcp_undo_flags", 0, 0, "skip=1");
    }

    if (g_api.Dhcpv6CApiInitialize && g_api.Dhcpv6CApiCleanup) {
        DWORD v6 = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcpv6_init");
        sf_gle_arm();
        g_api.Dhcpv6CApiInitialize(&v6);
        DWORD gle = sf_gle_read();
        g_api.Dhcpv6CApiCleanup();
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcpv6_init", (int64_t)v6, gle, "ok=1");
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcpv6_init", 0, 0, "skip=1");
    }

    if (g_api.McastApiStartup && g_api.McastApiCleanup) {
        DWORD mv = 1;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "mcast_init");
        sf_gle_arm();
        DWORD r = g_api.McastApiStartup(&mv);
        DWORD gle = sf_gle_read();
        if (r == 0) g_api.McastApiCleanup();
        sf_log_step(cfg, "net_dhcp", 0, step, "mcast_init", (int64_t)r, gle, "ver=%lu", (unsigned long)mv);
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "mcast_init", 0, 0, "skip=1");
    }

    /* 2. dhcpsapi (optional on Win11 desktop) */
    if (g_api.DhcpRpcFreeMemory && g_api.DhcpGetVersion) {
        DWORD exc = 0, r = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcps_free_null");
        sf_gle_arm();
        SF_TRY { g_api.DhcpRpcFreeMemory(NULL); } SF_CATCH(exc) {} SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcps_free_null", 0, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcps_ver_null");
        exc = 0; sf_gle_arm();
        SF_TRY { r = g_api.DhcpGetVersion(NULL, NULL, NULL); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "dhcps_ver_null", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        if (g_api.DhcpSetThreadOptions && g_api.DhcpGetThreadOptions) {
            DWORD opts = 0;
            volatile DWORD r3 = 0, exc3 = 0;
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "dhcps_topts");
            sf_gle_arm();
            DWORD r1 = g_api.DhcpSetThreadOptions(0, NULL);
            DWORD r2 = g_api.DhcpGetThreadOptions(&opts, NULL);
            DWORD gle = sf_gle_read();
            SF_TRY { r3 = g_api.DhcpGetThreadOptions(NULL, NULL); } SF_CATCH(exc3) { r3 = (DWORD)-1; } SF_TRY_END;
            sf_log_step(cfg, "net_dhcp", 0, step, "dhcps_topts", (int64_t)r2, gle,
                        "r1=%lu,r3=%lu,o=%lu,seh=%08lx", (unsigned long)r1, (unsigned long)r3,
                        (unsigned long)opts, (unsigned long)exc3);
        } else {
            sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcps_topts", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcps_free_null", 0, 0, "skip=1");
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcps_ver_null", 0, 0, "skip=1");
        sf_log_step(cfg, "net_dhcp", 0, ++step, "dhcps_topts", 0, 0, "skip=1");
    }

    /* 3. netapi32 / netapi32_ext */
    if (g_api.NetApiBufferAllocate && g_api.NetApiBufferSize &&
        g_api.NetApiBufferReallocate && g_api.NetApiBufferFree) {
        LPVOID p = NULL;
        DWORD sz = 0, exc = 0, r = 0;

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netbuf_alloc_null");
        sf_gle_arm();
        SF_TRY { r = g_api.NetApiBufferAllocate(64, NULL); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "netbuf_alloc_null", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netbuf_alloc_zero");
        sf_gle_arm();
        r = g_api.NetApiBufferAllocate(0, &p);
        DWORD gle = sf_gle_read();
        DWORD rs = (r == 0 && p) ? g_api.NetApiBufferSize(p, &sz) : (DWORD)-1;
        DWORD rf = (r == 0 && p) ? g_api.NetApiBufferFree(p) : (DWORD)-1;
        sf_log_step(cfg, "net_dhcp", 0, step, "netbuf_alloc_zero", (int64_t)r, gle,
                    "rs=%lu,sz=%lu,rf=%lu", (unsigned long)rs, (unsigned long)sz, (unsigned long)rf);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netbuf_free_null");
        sf_gle_arm();
        r = g_api.NetApiBufferFree(NULL);
        sf_log_step(cfg, "net_dhcp", 0, step, "netbuf_free_null", (int64_t)r, sf_gle_read(), "ok=1");

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netbuf_size_null");
        exc = 0; sf_gle_arm();
        SF_TRY { r = g_api.NetApiBufferSize(NULL, &sz); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "netbuf_size_null", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netbuf_realloc_null");
        p = NULL; sf_gle_arm();
        r = g_api.NetApiBufferReallocate(NULL, 48, &p);
        gle = sf_gle_read();
        if (r == 0 && p) {
            g_api.NetApiBufferSize(p, &sz);
            g_api.NetApiBufferFree(p);
        }
        sf_log_step(cfg, "net_dhcp", 0, step, "netbuf_realloc_null", (int64_t)r, gle, "sz=%lu", (unsigned long)sz);
    } else {
        for (int i = 0; i < 5; i++) sf_log_step(cfg, "net_dhcp", 0, ++step, "netbuf", 0, 0, "skip=1");
    }

    if (g_api.NetValidateName) {
        static const struct { const WCHAR *nm; DWORD ty; } kValCases[] = {
            { NULL, 1 },
            { L"P8R7HOST", 1 },
            { L"BAD/HOST", 1 },
            { L"WORKGRP", 2 },
            { L"host.example.local", 5 },
            { L"P8R7HOST", 99 },
        };
        for (size_t i = 0; i < sizeof(kValCases) / sizeof(kValCases[0]); i++) {
            DWORD exc = 0, r = 0;
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "net_valname");
            sf_gle_arm();
            SF_TRY {
                r = g_api.NetValidateName(NULL, kValCases[i].nm, NULL, NULL, kValCases[i].ty);
            } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
            sf_log_step(cfg, "net_dhcp", 0, step, "net_valname", (int64_t)r, sf_gle_read(),
                        "i=%u,seh=%08lx", (unsigned)i, (unsigned long)exc);
        }
    } else {
        for (int i = 0; i < 6; i++) sf_log_step(cfg, "net_dhcp", 0, ++step, "net_valname", 0, 0, "skip=1");
    }

    if (g_api.NetpwNameValidate && g_api.NetpwPathType) {
        DWORD pt = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "netpw_val");
        sf_gle_arm();
        DWORD r1 = g_api.NetpwNameValidate(L"VALIDUSER", 1 /* USER */, 0);
        DWORD r2 = g_api.NetpwNameValidate(L"BAD/USER", 1, 0);
        DWORD r3 = g_api.NetpwPathType(L"\\\\server\\share", &pt, 0);
        DWORD r4 = g_api.NetpwPathType(L"C:\\temp\\a.txt", &pt, 0);
        sf_log_step(cfg, "net_dhcp", 0, step, "netpw_val", (int64_t)r1, sf_gle_read(),
                    "r2=%lu,r3=%lu,r4=%lu", (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "netpw_val", 0, 0, "skip=1");
    }

    if (g_api.NetGetJoinInformation && g_api.NetApiBufferFree) {
        LPWSTR jname = NULL;
        int jstat = -1;
        DWORD exc = 0, r = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "net_join_null");
        sf_gle_arm();
        SF_TRY { r = g_api.NetGetJoinInformation(NULL, NULL, &jstat); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "net_join_null", (int64_t)r, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "net_join_ok");
        sf_gle_arm();
        r = g_api.NetGetJoinInformation(NULL, &jname, &jstat);
        DWORD gle = sf_gle_read();
        int has_name = (jname != NULL && jname[0] != 0) ? 1 : 0;
        if (jname) g_api.NetApiBufferFree(jname);
        /* Do NOT log host workgroup/domain name or status enum (host-dependent) */
        sf_log_step(cfg, "net_dhcp", 0, step, "net_join_ok", (int64_t)r, gle,
                    "nm=%d,st_ok=%d", has_name, (jstat >= 0 && jstat <= 3) ? 1 : 0);
    } else {
        sf_log_step(cfg, "net_dhcp", 0, ++step, "net_join_null", 0, 0, "skip=1");
        sf_log_step(cfg, "net_dhcp", 0, ++step, "net_join_ok", 0, 0, "skip=1");
    }

    /* 4. netprofm (CLSID_NetworkListManager read-only QI/boundary) */
    {
        void *nlm = NULL;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "nlm_cocreate");
        HRESULT hr = CoCreateInstance(&K_CLSID_NetworkListManager, NULL, CLSCTX_ALL,
                                      &K_IID_INetworkListManager, &nlm);
        sf_log_step(cfg, "net_dhcp", 0, step, "nlm_cocreate", (int64_t)(uint32_t)hr, 0, "ok=%d", nlm ? 1 : 0);
        if (SUCCEEDED(hr) && nlm) {
            void *qi_u = NULL, *qi_cpc = NULL, *qi_bad = NULL;
            HRESULT q1 = VSLOT(nlm, 0, HRESULT (WINAPI *)(void *, const GUID *, void **))(nlm, &IID_IUnknown, &qi_u);
            HRESULT q2 = VSLOT(nlm, 0, HRESULT (WINAPI *)(void *, const GUID *, void **))(nlm, &K_IID_IConnPtContainer, &qi_cpc);
            HRESULT q3 = VSLOT(nlm, 0, HRESULT (WINAPI *)(void *, const GUID *, void **))(nlm, &K_IID_Bogus, &qi_bad);
            if (qi_u) VSLOT(qi_u, 2, ULONG (WINAPI *)(void *))(qi_u);
            if (qi_cpc) VSLOT(qi_cpc, 2, ULONG (WINAPI *)(void *))(qi_cpc);
            if (qi_bad) VSLOT(qi_bad, 2, ULONG (WINAPI *)(void *))(qi_bad);
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "nlm_qi");
            sf_log_step(cfg, "net_dhcp", 0, step, "nlm_qi", (int64_t)(uint32_t)q3, 0,
                        "q1=%08lx,q2=%08lx", (unsigned long)q1, (unsigned long)q2);

            volatile HRESULT b1 = E_FAIL, b2 = E_FAIL, b3 = E_FAIL, b4 = E_FAIL;
            volatile DWORD exc = 0;
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "nlm_nulls");
            SF_TRY {
                b1 = VSLOT(nlm, 12, HRESULT (WINAPI *)(void *, VARIANT_BOOL *))(nlm, NULL);
                b2 = VSLOT(nlm, 11, HRESULT (WINAPI *)(void *, VARIANT_BOOL *))(nlm, NULL);
                b3 = VSLOT(nlm, 13, HRESULT (WINAPI *)(void *, int *))(nlm, NULL);
                b4 = VSLOT(nlm, 7, HRESULT (WINAPI *)(void *, int, void **))(nlm, 3, NULL);
            } SF_CATCH(exc) {} SF_TRY_END;
            sf_log_step(cfg, "net_dhcp", 0, step, "nlm_nulls", (int64_t)(uint32_t)b1, 0,
                        "b2=%08lx,b3=%08lx,b4=%08lx,seh=%08lx",
                        (unsigned long)b2, (unsigned long)b3, (unsigned long)b4, (unsigned long)exc);

            void *en = NULL;
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "nlm_enum");
            HRESULT he = VSLOT(nlm, 7, HRESULT (WINAPI *)(void *, int, void **))(nlm, 3 /* ALL */, &en);
            HRESULT hr_rst = E_FAIL, hr_skp = E_FAIL, hr_cln = E_FAIL;
            if (SUCCEEDED(he) && en) {
                void *cl = NULL;
                hr_rst = VSLOT(en, 10, HRESULT (WINAPI *)(void *))(en);
                hr_skp = VSLOT(en, 9, HRESULT (WINAPI *)(void *, ULONG))(en, 0);
                hr_cln = VSLOT(en, 11, HRESULT (WINAPI *)(void *, void **))(en, &cl);
                if (cl) VSLOT(cl, 2, ULONG (WINAPI *)(void *))(cl);
                VSLOT(en, 2, ULONG (WINAPI *)(void *))(en);
            }
            sf_log_step(cfg, "net_dhcp", 0, step, "nlm_enum", (int64_t)(uint32_t)he, 0,
                        "rst=%08lx,skp=%08lx,cln=%08lx",
                        (unsigned long)hr_rst, (unsigned long)hr_skp, (unsigned long)hr_cln);
            VSLOT(nlm, 2, ULONG (WINAPI *)(void *))(nlm);
        } else {
            sf_log_step(cfg, "net_dhcp", 0, ++step, "nlm_qi", 0, 0, "skip=1");
            sf_log_step(cfg, "net_dhcp", 0, ++step, "nlm_nulls", 0, 0, "skip=1");
            sf_log_step(cfg, "net_dhcp", 0, ++step, "nlm_enum", 0, 0, "skip=1");
        }
    }

    /* 5. ws2_32_ext (WSAEnumProtocolsW, WSADuplicateSocketW, TransmitFile, TransmitPackets, WSAEvent) */
    {
        DWORD blen = 0, exc = 0;
        int rc = 0;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_enum_null");
        sf_gle_arm();
        SF_TRY { rc = WSAEnumProtocolsW(NULL, NULL, NULL); } SF_CATCH(exc) { rc = -99; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_enum_null", rc, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_enum_small");
        blen = 16;
        WSAPROTOCOL_INFOW small_buf[1];
        sf_gle_arm();
        rc = WSAEnumProtocolsW(NULL, small_buf, &blen);
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_enum_small", rc, sf_gle_read(), "need=%d", blen > 16 ? 1 : 0);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_enum_tcp");
        int protos[2] = { IPPROTO_TCP, 0 };
        DWORD qlen = 0;
        WSAEnumProtocolsW(protos, NULL, &qlen);
        int ok_tcp = 0;
        if (qlen > 0 && qlen < 65536) {
            WSAPROTOCOL_INFOW *pbuf = (WSAPROTOCOL_INFOW *)calloc(1, qlen);
            if (pbuf) {
                sf_gle_arm();
                rc = WSAEnumProtocolsW(protos, pbuf, &qlen);
                ok_tcp = (rc >= 1) ? 1 : 0;
                free(pbuf);
            }
        }
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_enum_tcp", ok_tcp, 0, "ok=%d", ok_tcp);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_dup_inv");
        WSAPROTOCOL_INFOW pi;
        memset(&pi, 0, sizeof(pi));
        sf_gle_arm();
        rc = WSADuplicateSocketW(INVALID_SOCKET, GetCurrentProcessId(), &pi);
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_dup_inv", rc, sf_gle_read(), "ok=1");

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_dup_null");
        SOCKET s_tmp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        exc = 0; sf_gle_arm();
        SF_TRY { rc = WSADuplicateSocketW(s_tmp, GetCurrentProcessId(), NULL); } SF_CATCH(exc) { rc = -99; } SF_TRY_END;
        DWORD dup_gle = sf_gle_read();
        if (s_tmp != INVALID_SOCKET) closesocket(s_tmp);
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_dup_null", rc, dup_gle, "seh=%08lx", (unsigned long)exc);

        if (g_api.TransmitFile) {
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_tf_inv");
            sf_gle_arm();
            BOOL ok = g_api.TransmitFile(INVALID_SOCKET, NULL, 0, 0, NULL, NULL, 0);
            sf_log_step(cfg, "net_dhcp", 0, step, "wsa_tf_inv", ok ? 1 : 0, sf_gle_read(), "ok=1");
        } else {
            sf_log_step(cfg, "net_dhcp", 0, ++step, "wsa_tf_inv", 0, 0, "skip=1");
        }

        if (g_api.TransmitPackets) {
            sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_tp_inv");
            sf_gle_arm();
            BOOL ok = g_api.TransmitPackets(INVALID_SOCKET, NULL, 1, 0, NULL, 0);
            sf_log_step(cfg, "net_dhcp", 0, step, "wsa_tp_inv", ok ? 1 : 0, sf_gle_read(), "ok=1");
        } else {
            sf_log_step(cfg, "net_dhcp", 0, ++step, "wsa_tp_inv", 0, 0, "skip=1");
        }

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "wsa_ev_inv");
        WSANETWORKEVENTS nev;
        sf_gle_arm();
        int r1 = WSAEventSelect(INVALID_SOCKET, NULL, FD_READ);
        int r2 = WSAEnumNetworkEvents(INVALID_SOCKET, NULL, &nev);
        sf_log_step(cfg, "net_dhcp", 0, step, "wsa_ev_inv", r1, sf_gle_read(), "r2=%d", r2);
    }

    /* 6. jsproxy */
    if (g_api.InternetInitializeAutoProxyDll && g_api.InternetDeInitializeAutoProxyDll && g_api.InternetGetProxyInfo) {
        volatile DWORD exc = 0;
        volatile BOOL ok = FALSE;
        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "jsp_init_null");
        sf_gle_arm();
        SF_TRY { ok = g_api.InternetInitializeAutoProxyDll(0, NULL, NULL, NULL, NULL); } SF_CATCH(exc) { ok = -1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "jsp_init_null", ok, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "jsp_init_badsz");
        P8_AUTOPROXY_SCRIPT_BUFFER sb;
        sb.dwStructSize = 4;
        sb.lpszScriptBuffer = (char *)K_PAC_DIRECT;
        sb.dwScriptBufferSize = (DWORD)strlen(K_PAC_DIRECT);
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.InternetInitializeAutoProxyDll(0, NULL, NULL, NULL, &sb); } SF_CATCH(exc) { ok = -1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "jsp_init_badsz", ok, sf_gle_read(), "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "jsp_eval_file");
        char pac_path[MAX_PATH];
        ok = FALSE;
        uint64_t h1 = 0, h2 = 0;
        if (write_temp_file_a("s1.pac", K_PAC_RULES, (DWORD)strlen(K_PAC_RULES), pac_path, sizeof(pac_path))) {
            sf_gle_arm();
            ok = g_api.InternetInitializeAutoProxyDll(0, pac_path, NULL, NULL, NULL);
            if (ok) {
                char *px = NULL;
                DWORD plen = 0;
                char host1[] = "a.test";
                char host2[] = "box.local";
                if (g_api.InternetGetProxyInfo("http://a.test/x", 15, host1, 6, &px, &plen) && px) {
                    h1 = hash_astr(px);
                    GlobalFree(px);
                    px = NULL;
                }
                if (g_api.InternetGetProxyInfo("http://box.local/", 17, host2, 9, &px, &plen) && px) {
                    h2 = hash_astr(px);
                    GlobalFree(px);
                }
                g_api.InternetDeInitializeAutoProxyDll(NULL, 0);
            }
            DeleteFileA(pac_path);
        }
        sf_log_step(cfg, "net_dhcp", 0, step, "jsp_eval_file", ok ? 1 : 0, 0,
                    "h1=%016llx,h2=%016llx", (unsigned long long)h1, (unsigned long long)h2);

        sf_set_ctx(cfg, "net_dhcp", 0, ++step, "jsp_get_null");
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.InternetGetProxyInfo(NULL, 0, NULL, 0, NULL, NULL); } SF_CATCH(exc) { ok = -1; } SF_TRY_END;
        sf_log_step(cfg, "net_dhcp", 0, step, "jsp_get_null", ok, sf_gle_read(), "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, "net_dhcp", 0, ++step, "jsp", 0, 0, "skip=1");
    }
}

static void net_dhcp_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x11007701ULL);

    LPVOID nbufs[4] = { NULL, NULL, NULL, NULL };
    DWORD  nsz[4]   = { 0, 0, 0, 0 };
    WSAEVENT evs[2] = { WSA_INVALID_EVENT, WSA_INVALID_EVENT };
    char xmit_path[MAX_PATH];
    xmit_path[0] = '\0';
    int xmit_ready = 0;
    if (seed <= 4 && g_api.TransmitFile) {
        BYTE xpayload[48];
        fill_pattern(xpayload, sizeof(xpayload), (uint32_t)seed ^ 0x5A5Au);
        xmit_ready = write_temp_file_a("tf.bin", xpayload, sizeof(xpayload), xmit_path, sizeof(xmit_path));
    }

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        uint32_t slot = sf_rng_u32(&rng) & 3u;
        uint32_t arg = sf_rng_u32(&rng);

        switch (op) {
        case 0: { /* NetApiBuffer alloc / size / realloc */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "netbuf_mut");
            if (!g_api.NetApiBufferAllocate || !g_api.NetApiBufferSize || !g_api.NetApiBufferReallocate) {
                sf_log_step(cfg, "net_dhcp", seed, step, "netbuf_mut", 0, 0, "skip=1");
                break;
            }
            DWORD want = 16u + (arg % 512u);
            DWORD r = 0, got_sz = 0;
            uint64_t h = 0;
            if (!nbufs[slot]) {
                r = g_api.NetApiBufferAllocate(want, &nbufs[slot]);
                if (r == 0 && nbufs[slot]) {
                    fill_pattern((BYTE *)nbufs[slot], want, arg);
                    nsz[slot] = want;
                    g_api.NetApiBufferSize(nbufs[slot], &got_sz);
                    h = sf_hash_bytes(nbufs[slot], want);
                }
            } else {
                LPVOID np = NULL;
                DWORD old = nsz[slot];
                r = g_api.NetApiBufferReallocate(nbufs[slot], want, &np);
                if (r == 0 && np) {
                    nbufs[slot] = np;
                    DWORD keep = old < want ? old : want;
                    h = sf_hash_bytes(nbufs[slot], keep);
                    if (want > old) fill_pattern((BYTE *)nbufs[slot] + old, want - old, arg);
                    nsz[slot] = want;
                    g_api.NetApiBufferSize(nbufs[slot], &got_sz);
                }
            }
            sf_log_step(cfg, "net_dhcp", seed, step, "netbuf_mut", (int64_t)r, 0,
                        "sz=%d,h=%016llx", (got_sz >= nsz[slot]) ? 1 : 0, (unsigned long long)h);
            break;
        }
        case 1: { /* NetApiBuffer free */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "netbuf_free");
            if (!g_api.NetApiBufferFree) {
                sf_log_step(cfg, "net_dhcp", seed, step, "netbuf_free", 0, 0, "skip=1");
                break;
            }
            DWORD r = g_api.NetApiBufferFree(nbufs[slot]);
            nbufs[slot] = NULL;
            nsz[slot] = 0;
            sf_log_step(cfg, "net_dhcp", seed, step, "netbuf_free", (int64_t)r, 0, "s=%u", slot);
            break;
        }
        case 2: { /* Loopback WSADuplicateSocketW + WSASocketW + send/recv */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "ws2_dupsock");
            SOCKET sc = INVALID_SOCKET, ss = INVALID_SOCKET;
            int ok = 0;
            uint64_t h = 0;
            if (make_loopback_tcp_pair(&sc, &ss)) {
                WSAPROTOCOL_INFOW pi;
                memset(&pi, 0, sizeof(pi));
                if (WSADuplicateSocketW(sc, GetCurrentProcessId(), &pi) == 0) {
                    SOCKET dup = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                                            &pi, 0, WSA_FLAG_OVERLAPPED);
                    if (dup != INVALID_SOCKET) {
                        BYTE msg[32], rx[32];
                        fill_pattern(msg, sizeof(msg), arg);
                        int sn = send(dup, (const char *)msg, (int)sizeof(msg), 0);
                        int rn = (sn == (int)sizeof(msg)) ? recv(ss, (char *)rx, (int)sizeof(rx), 0) : -1;
                        if (rn == (int)sizeof(rx)) {
                            h = sf_hash_bytes(rx, (size_t)rn);
                            ok = 1;
                        }
                        closesocket(dup);
                    }
                }
                closesocket(sc);
                closesocket(ss);
            }
            sf_log_step(cfg, "net_dhcp", seed, step, "ws2_dupsock", ok, 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 3: { /* Loopback TransmitFile (bounded to seed <= 4, reusing 1 pre-created file/seed) */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "ws2_xmitfile");
            if (seed > 4 || !g_api.TransmitFile) {
                sf_log_step(cfg, "net_dhcp", seed, step, "ws2_xmitfile", 0, 0, "skip=1");
                break;
            }
            SOCKET sc = INVALID_SOCKET, ss = INVALID_SOCKET;
            int ok = 0;
            uint64_t h = 0;
            if (xmit_ready && make_loopback_tcp_pair(&sc, &ss)) {
                HANDLE hf = CreateFileA(xmit_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    if (g_api.TransmitFile(sc, hf, 48, 0, NULL, NULL, 0)) {
                        BYTE rx[48];
                        int got = 0;
                        while (got < (int)sizeof(rx)) {
                            int n = recv(ss, (char *)rx + got, (int)sizeof(rx) - got, 0);
                            if (n <= 0) break;
                            got += n;
                        }
                        if (got == (int)sizeof(rx)) {
                            h = sf_hash_bytes(rx, (size_t)got);
                            ok = 1;
                        }
                    }
                    CloseHandle(hf);
                }
                closesocket(sc);
                closesocket(ss);
            }
            sf_log_step(cfg, "net_dhcp", seed, step, "ws2_xmitfile", ok, 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 4: { /* WSAEvent lifecycle */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "wsa_event");
            uint32_t es = slot & 1u;
            DWORD wr = 0;
            if (evs[es] == WSA_INVALID_EVENT) {
                evs[es] = WSACreateEvent();
                if (evs[es] != WSA_INVALID_EVENT) {
                    WSASetEvent(evs[es]);
                    wr = WSAWaitForMultipleEvents(1, &evs[es], FALSE, 0, FALSE);
                    WSAResetEvent(evs[es]);
                }
            } else {
                wr = WSAWaitForMultipleEvents(1, &evs[es], FALSE, 0, FALSE);
                WSACloseEvent(evs[es]);
                evs[es] = WSA_INVALID_EVENT;
            }
            sf_log_step(cfg, "net_dhcp", seed, step, "wsa_event", (int64_t)wr, 0, "s=%u", es);
            break;
        }
        case 5: { /* jsproxy fast local invalid-arg probe (init/deinit already tested in Stage 1 + 3A) */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "jsp_cycle");
            if (!g_api.InternetGetProxyInfo) {
                sf_log_step(cfg, "net_dhcp", seed, step, "jsp_cycle", 0, 0, "skip=1");
                break;
            }
            volatile BOOL ok = FALSE;
            volatile DWORD exc = 0;
            uint32_t sub = arg % 3u;
            char *volatile px = NULL;
            DWORD plen = 0;
            char hbuf[] = "a.test";
            SF_TRY {
                char *lpx = NULL;
                if (sub == 0)
                    ok = g_api.InternetGetProxyInfo(NULL, 0, hbuf, 6, &lpx, &plen);
                else if (sub == 1)
                    ok = g_api.InternetGetProxyInfo("http://a.test/", 14, NULL, 0, &lpx, &plen);
                else
                    ok = g_api.InternetGetProxyInfo(NULL, 0, NULL, 0, NULL, NULL);
                px = lpx;
            } SF_CATCH(exc) { ok = -1; } SF_TRY_END;
            if (px) GlobalFree(px);
            sf_log_step(cfg, "net_dhcp", seed, step, "jsp_cycle", ok ? 1 : 0, 0,
                        "sub=%u,seh=%08lx", (unsigned)sub, (unsigned long)exc);
            break;
        }
        default: { /* pure in-process netapi name/path validation (zero wkssvc/DHCP RPC waits; Stage 1 covers NetValidateName/Dhcp) */
            sf_set_ctx(cfg, "net_dhcp", seed, step, "dhcp_netval");
            DWORD r1 = 0, r2 = 0, pt = 0;
            if (g_api.NetpwNameValidate) {
                static const WCHAR *const kPwNms[4] = { L"NODE01", L"BAD*NAME", L"USER_42", L"BAD/USER" };
                r1 = g_api.NetpwNameValidate((WCHAR *)kPwNms[arg & 3u], 4 /* COMPUTER */, 0);
            }
            if (g_api.NetpwPathType) {
                static const WCHAR *const kPaths[4] = { L"\\\\srv\\share", L"C:\\dir\\f.txt", L"bad::path", L"\\\\s\\a\\b" };
                r2 = g_api.NetpwPathType((WCHAR *)kPaths[(arg >> 2) & 3u], &pt, 0);
            }
            sf_log_step(cfg, "net_dhcp", seed, step, "dhcp_netval", (int64_t)r1, 0,
                        "r2=%lu,pt=%lx", (unsigned long)r2, (unsigned long)pt);
            break;
        }
        }
    }

    /* Clean per-seed teardown (0 leaks) */
    if (xmit_ready) DeleteFileA(xmit_path);
    for (int i = 0; i < 4; i++) {
        if (nbufs[i] && g_api.NetApiBufferFree) g_api.NetApiBufferFree(nbufs[i]);
    }
    for (int i = 0; i < 2; i++) {
        if (evs[i] != WSA_INVALID_EVENT) WSACloseEvent(evs[i]);
    }
}

static void net_dhcp_stage3a(sf_config_t *cfg) {
    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint32_t step = 3000u;
        sf_rng_t rng;
        sf_rng_seed(&rng, (cfg->seed_start + s) ^ 0x3A117701ULL);

        /* Mutated PAC JS scripts (bounded 1/seed to avoid WinHTTP/JScript teardown churn) */
        for (int m = 0; m < 1; m++) {
            uint8_t buf[384];
            size_t len = strlen(K_PAC_RULES);
            memcpy(buf, K_PAC_RULES, len);
            len = sf_mutate_blob(&rng, buf, len, sizeof(buf) - 1);
            buf[len] = '\0';

            sf_set_ctx(cfg, "net_dhcp", cfg->seed_start + s, ++step, "pac_mut");
            if (!g_api.InternetInitializeAutoProxyDll || !g_api.InternetGetProxyInfo || !g_api.InternetDeInitializeAutoProxyDll) {
                sf_log_step(cfg, "net_dhcp", cfg->seed_start + s, step, "pac_mut", 0, 0, "skip=1");
                continue;
            }
            char ppath[MAX_PATH];
            volatile BOOL ok_i = FALSE, ok_g = FALSE, pac_inited = FALSE;
            volatile uint64_t h = 0;
            volatile DWORD exc = 0;
            if (write_temp_file_a("mut.pac", buf, (DWORD)len, ppath, sizeof(ppath))) {
                SF_TRY {
                    ok_i = g_api.InternetInitializeAutoProxyDll(0, ppath, NULL, NULL, NULL);
                    if (ok_i) {
                        pac_inited = TRUE;
                        char *px = NULL;
                        DWORD plen = 0;
                        char host[] = "a.test";
                        ok_g = g_api.InternetGetProxyInfo("http://a.test/x", 15, host, 6, &px, &plen);
                        if (ok_g && px) {
                            h = hash_astr(px);
                            GlobalFree(px);
                        }
                    }
                } SF_CATCH(exc) { ok_i = -1; } SF_TRY_END;
                if (pac_inited) g_api.InternetDeInitializeAutoProxyDll(NULL, 0);
                DeleteFileA(ppath);
            }
            sf_log_step(cfg, "net_dhcp", cfg->seed_start + s, step, "pac_mut", ok_i, 0,
                        "g=%d,h=%016llx,seh=%08lx", ok_g ? 1 : 0, (unsigned long long)h, (unsigned long)exc);
        }

        /* Mutated NetpwNameValidate / NetpwPathType wide strings */
        {
            uint8_t raw[64];
            const char seed_s[] = "\\\\srv01\\share\\file.txt";
            size_t len = sizeof(seed_s) - 1;
            memcpy(raw, seed_s, len);
            len = sf_mutate_blob(&rng, raw, len, sizeof(raw) - 1);
            WCHAR wbuf[65];
            for (size_t i = 0; i < len; i++) wbuf[i] = (WCHAR)(raw[i] ? raw[i] : 'x');
            wbuf[len] = 0;

            sf_set_ctx(cfg, "net_dhcp", cfg->seed_start + s, ++step, "netpw_mut");
            if (g_api.NetpwNameValidate && g_api.NetpwPathType) {
                DWORD pt = 0;
                volatile DWORD exc = 0, r1 = 0, r2 = 0;
                SF_TRY {
                    r1 = g_api.NetpwNameValidate(wbuf, 4 /* COMPUTER */, 0);
                    r2 = g_api.NetpwPathType(wbuf, &pt, 0);
                } SF_CATCH(exc) { r1 = (DWORD)-1; } SF_TRY_END;
                sf_log_step(cfg, "net_dhcp", cfg->seed_start + s, step, "netpw_mut", (int64_t)r1, 0,
                            "r2=%lu,pt=%lx,seh=%08lx", (unsigned long)r2, (unsigned long)pt, (unsigned long)exc);
            } else {
                sf_log_step(cfg, "net_dhcp", cfg->seed_start + s, step, "netpw_mut", 0, 0, "skip=1");
            }
        }
    }
}

typedef struct { volatile LONG stop; int idx; } p8_mt_ctx_t;

static DWORD WINAPI net_dhcp_mt_worker(LPVOID arg) {
    p8_mt_ctx_t *c = (p8_mt_ctx_t *)arg;
    sf_rng_t r;
    sf_rng_seed(&r, 0x9100ULL + (uint64_t)c->idx);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        uint32_t v = sf_rng_u32(&r);
        if (g_api.NetApiBufferAllocate && g_api.NetApiBufferFree) {
            LPVOID p = NULL;
            if (g_api.NetApiBufferAllocate(32u + (v & 255u), &p) == 0 && p) {
                memset(p, (int)(v & 0xFFu), 32);
                g_api.NetApiBufferFree(p);
            }
        }
        if (g_api.NetpwNameValidate)
            g_api.NetpwNameValidate((WCHAR *)L"NODE01", 4 /* COMPUTER */, 0);
        if (g_api.NetpwPathType) {
            DWORD pt = 0;
            g_api.NetpwPathType((WCHAR *)L"\\\\srv\\share", &pt, 0);
        }
        WSAEVENT ev = WSACreateEvent();
        if (ev != WSA_INVALID_EVENT) {
            WSASetEvent(ev);
            WSACloseEvent(ev);
        }
    }
    return 0;
}

static void net_dhcp_stage3b(sf_config_t *cfg) {
    sf_set_ctx(cfg, "net_dhcp", 0, 9999, "mt_stress");
    p8_mt_ctx_t ctx[3] = { {0, 0}, {0, 1}, {0, 2} };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, net_dhcp_mt_worker, &ctx[i], 0, NULL);
    Sleep(150);
    for (int i = 0; i < 3; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "net_dhcp", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: fw_nsi
 *   fwpuclnt, hnetcfg, nsi, bluetooth_bth, tapi32
 * ========================================================================= */

static void fw_nsi_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. fwpuclnt (read-only / invalid-arg / dynamic permit-only; NEVER block or IPsec!) */
    if (g_api.FwpmEngineOpen0 && g_api.FwpmEngineClose0 && g_api.FwpmFreeMemory0) {
        volatile DWORD exc = 0, r = 0;
        HANDLE eng = NULL;

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwp_free_null");
        void *np = NULL;
        SF_TRY { g_api.FwpmFreeMemory0(NULL); g_api.FwpmFreeMemory0(&np); } SF_CATCH(exc) {} SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "fwp_free_null", 0, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwp_open_null");
        exc = 0;
        SF_TRY { r = g_api.FwpmEngineOpen0(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, NULL); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "fwp_open_null", (int64_t)(uint32_t)r, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwp_open_badflags");
        P8_FWPM_SESSION0 bs;
        memset(&bs, 0, sizeof(bs));
        bs.flags = 0x80000000u;
        r = g_api.FwpmEngineOpen0(NULL, 10, NULL, &bs, &eng);
        int has_eng = eng ? 1 : 0;
        if (eng) {
            g_api.FwpmEngineClose0(eng);
            eng = NULL;
        }
        sf_log_step(cfg, "fw_nsi", 0, step, "fwp_open_badflags", (int64_t)(uint32_t)r, 0, "eng=%d", has_eng);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwp_close_inv");
        volatile DWORD rc1 = 0, rc2 = 0, exc_cl = 0;
        SF_TRY {
            rc1 = g_api.FwpmEngineClose0(NULL);
            rc2 = g_api.FwpmEngineClose0((HANDLE)(uintptr_t)0x1234);
        } SF_CATCH(exc_cl) { rc2 = exc_cl; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "fwp_close_inv", (int64_t)(uint32_t)rc1, 0,
                    "r2=%08lx,seh=%08lx", (unsigned long)rc2, (unsigned long)exc_cl);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwp_dyn_layer");
        P8_FWPM_SESSION0 ds;
        memset(&ds, 0, sizeof(ds));
        ds.flags = 1u; /* FWPM_SESSION_FLAG_DYNAMIC */
        r = g_api.FwpmEngineOpen0(NULL, 10, NULL, &ds, &eng);
        DWORD r_lay = 0, r_bad = 0, r_tx = 0, r_ab = 0;
        UINT16 lid = 0;
        if (r == 0 && eng) {
            if (g_api.FwpmLayerGetByKey0 && g_api.FwpmLayerGetById0) {
                P8_FWPM_LAYER0 *lay = NULL;
                r_lay = g_api.FwpmLayerGetByKey0(eng, &K_FWPM_LAYER_CONNECT_V4, &lay);
                if (r_lay == 0 && lay) {
                    lid = lay->layerId;
                    g_api.FwpmFreeMemory0((void **)&lay);
                }
                r_bad = g_api.FwpmLayerGetById0(eng, 9999, &lay);
                if (lay) g_api.FwpmFreeMemory0((void **)&lay);
            }
            if (g_api.FwpmTransactionBegin0 && g_api.FwpmTransactionAbort0) {
                r_tx = g_api.FwpmTransactionBegin0(eng, 1u /* FWPM_TXN_READ_ONLY */);
                if (r_tx == 0) r_ab = g_api.FwpmTransactionAbort0(eng);
            }
            g_api.FwpmEngineClose0(eng);
        }
        sf_log_step(cfg, "fw_nsi", 0, step, "fwp_dyn_layer", (int64_t)(uint32_t)r, 0,
                    "rl=%08lx,lid=%u,rb=%08lx,tx=%08lx,ab=%08lx",
                    (unsigned long)r_lay, (unsigned)lid, (unsigned long)r_bad,
                    (unsigned long)r_tx, (unsigned long)r_ab);
    } else {
        for (int i = 0; i < 5; i++) sf_log_step(cfg, "fw_nsi", 0, ++step, "fwp", 0, 0, "skip=1");
    }

    /* 2. hnetcfg (INetFwPolicy2 read-only boundary + standalone INetFwRule/2 allow lifecycle) */
    {
        void *pol = NULL;
        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwpol_cocreate");
        HRESULT hr = CoCreateInstance(&K_CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER,
                                      &K_IID_INetFwPolicy2, &pol);
        sf_log_step(cfg, "fw_nsi", 0, step, "fwpol_cocreate", (int64_t)(uint32_t)hr, 0, "ok=%d", pol ? 1 : 0);
        if (SUCCEEDED(hr) && pol) {
            void *qi_bad = NULL;
            HRESULT qb = VSLOT(pol, 0, HRESULT (WINAPI *)(void *, const GUID *, void **))(pol, &K_IID_Bogus, &qi_bad);
            if (qi_bad) VSLOT(qi_bad, 2, ULONG (WINAPI *)(void *))(qi_bad);

            volatile HRESULT b1 = E_FAIL, b2 = E_FAIL, b3 = E_FAIL, b4 = E_FAIL;
            volatile DWORD exc = 0;
            sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwpol_nulls");
            SF_TRY {
                b1 = VSLOT(pol, 7, HRESULT (WINAPI *)(void *, LONG *))(pol, NULL);
                b2 = VSLOT(pol, 8, HRESULT (WINAPI *)(void *, LONG, VARIANT_BOOL *))(pol, 1, NULL);
                b3 = VSLOT(pol, 18, HRESULT (WINAPI *)(void *, void **))(pol, NULL);
                b4 = VSLOT(pol, 28, HRESULT (WINAPI *)(void *, LONG *))(pol, NULL);
            } SF_CATCH(exc) {} SF_TRY_END;
            sf_log_step(cfg, "fw_nsi", 0, step, "fwpol_nulls", (int64_t)(uint32_t)b1, 0,
                        "qb=%08lx,b2=%08lx,b3=%08lx,b4=%08lx,seh=%08lx",
                        (unsigned long)qb, (unsigned long)b2, (unsigned long)b3, (unsigned long)b4, (unsigned long)exc);

            void *rules = NULL;
            sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwrules_miss");
            HRESULT hr_r = VSLOT(pol, 18, HRESULT (WINAPI *)(void *, void **))(pol, &rules);
            HRESULT hr_it = E_FAIL;
            if (SUCCEEDED(hr_r) && rules) {
                BSTR miss = SysAllocString(L"NonExistentRule_p8r7_1440");
                void *r_out = NULL;
                hr_it = VSLOT(rules, 10, HRESULT (WINAPI *)(void *, BSTR, void **))(rules, miss, &r_out);
                if (r_out) VSLOT(r_out, 2, ULONG (WINAPI *)(void *))(r_out);
                SysFreeString(miss);
                VSLOT(rules, 2, ULONG (WINAPI *)(void *))(rules);
            }
            sf_log_step(cfg, "fw_nsi", 0, step, "fwrules_miss", (int64_t)(uint32_t)hr_r, 0,
                        "it=%08lx", (unsigned long)hr_it);
            VSLOT(pol, 2, ULONG (WINAPI *)(void *))(pol);
        } else {
            sf_log_step(cfg, "fw_nsi", 0, ++step, "fwpol_nulls", 0, 0, "skip=1");
            sf_log_step(cfg, "fw_nsi", 0, ++step, "fwrules_miss", 0, 0, "skip=1");
        }

        /* Standalone INetFwRule object (pure in-memory, never added to host firewall!) */
        void *rule = NULL;
        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "fwrule_props");
        hr = CoCreateInstance(&K_CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &K_IID_INetFwRule, &rule);
        if (SUCCEEDED(hr) && rule) {
            BSTR b_nm = SysAllocString(L"AllowP8R7");
            BSTR b_pt = SysAllocString(L"8080");
            HRESULT p1 = VSLOT(rule, 8, HRESULT (WINAPI *)(void *, BSTR))(rule, b_nm);
            HRESULT p2 = VSLOT(rule, 16, HRESULT (WINAPI *)(void *, LONG))(rule, 6 /* TCP */);
            HRESULT p3 = VSLOT(rule, 18, HRESULT (WINAPI *)(void *, BSTR))(rule, b_pt);
            HRESULT p4 = VSLOT(rule, 28, HRESULT (WINAPI *)(void *, LONG))(rule, 1 /* IN */);
            HRESULT p5 = VSLOT(rule, 42, HRESULT (WINAPI *)(void *, LONG))(rule, 1 /* ALLOW */);
            BSTR g_nm = NULL, g_pt = NULL;
            LONG g_pr = 0, g_act = 0;
            VSLOT(rule, 7, HRESULT (WINAPI *)(void *, BSTR *))(rule, &g_nm);
            VSLOT(rule, 15, HRESULT (WINAPI *)(void *, LONG *))(rule, &g_pr);
            VSLOT(rule, 17, HRESULT (WINAPI *)(void *, BSTR *))(rule, &g_pt);
            VSLOT(rule, 41, HRESULT (WINAPI *)(void *, LONG *))(rule, &g_act);
            uint64_t h = hash_wstr(g_nm) ^ hash_wstr(g_pt);
            if (g_nm) SysFreeString(g_nm);
            if (g_pt) SysFreeString(g_pt);
            SysFreeString(b_nm);
            SysFreeString(b_pt);
            void *r2 = NULL;
            HRESULT q2 = VSLOT(rule, 0, HRESULT (WINAPI *)(void *, const GUID *, void **))(rule, &K_IID_INetFwRule2, &r2);
            if (r2) VSLOT(r2, 2, ULONG (WINAPI *)(void *))(r2);
            volatile HRESULT gn = E_FAIL;
            volatile DWORD exc_gn = 0;
            SF_TRY { gn = VSLOT(rule, 7, HRESULT (WINAPI *)(void *, BSTR *))(rule, NULL); } SF_CATCH(exc_gn) { gn = E_FAIL; } SF_TRY_END;
            VSLOT(rule, 2, ULONG (WINAPI *)(void *))(rule);
            sf_log_step(cfg, "fw_nsi", 0, step, "fwrule_props", (int64_t)(uint32_t)(p1 | p2 | p3 | p4 | p5), 0,
                        "pr=%ld,act=%ld,q2=%08lx,gn=%08lx,h=%016llx,seh=%08lx",
                        (long)g_pr, (long)g_act, (unsigned long)q2, (unsigned long)gn,
                        (unsigned long long)h, (unsigned long)exc_gn);
        } else {
            sf_log_step(cfg, "fw_nsi", 0, step, "fwrule_props", (int64_t)(uint32_t)hr, 0, "skip=1");
        }
    }

    /* 3. nsi (safe boundary probes) */
    if (g_api.NsiGetParameter && g_api.NsiEnumerateObjectsAllParameters && g_api.NsiFreeTable) {
        P8_NPI_MODULEID bogus_mod;
        memset(&bogus_mod, 0, sizeof(bogus_mod));
        bogus_mod.Length = sizeof(bogus_mod);
        bogus_mod.Type = 1;
        bogus_mod.Guid = K_IID_Bogus;
        BYTE data[32];
        DWORD cnt = 0;
        volatile DWORD exc = 0, r = 0;

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "nsi_get_nullmod");
        SF_TRY { r = g_api.NsiGetParameter(1, NULL, 0, NULL, 0, 0, data, sizeof(data), 0); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "nsi_get_nullmod", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "nsi_get_bogus");
        exc = 0;
        SF_TRY { r = g_api.NsiGetParameter(1, &bogus_mod, 0xFFFF, NULL, 0, 0, data, sizeof(data), 0); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "nsi_get_bogus", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "nsi_enum_null");
        exc = 0;
        SF_TRY {
            r = g_api.NsiEnumerateObjectsAllParameters(1, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &cnt);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "nsi_enum_null", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "nsi_enum_bogus");
        exc = 0; cnt = 0;
        SF_TRY {
            r = g_api.NsiEnumerateObjectsAllParameters(1, 0, &bogus_mod, 0xFFFF, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &cnt);
        } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "nsi_enum_bogus", (int64_t)r, 0, "cnt=%lu,seh=%08lx", (unsigned long)cnt, (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "nsi_free_null");
        exc = 0;
        SF_TRY { g_api.NsiFreeTable(NULL, NULL, NULL, NULL); } SF_CATCH(exc) {} SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "nsi_free_null", 0, 0, "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 5; i++) sf_log_step(cfg, "fw_nsi", 0, ++step, "nsi", 0, 0, "skip=1");
    }

    /* 4. bluetooth_bth (NULL / invalid-handle boundary probes) */
    if (g_api.BluetoothFindFirstRadio && g_api.BluetoothGetRadioInfo && g_api.BluetoothFindRadioClose) {
        volatile DWORD exc = 0;
        HANDLE volatile hrad = NULL, hf = NULL;
        P8_BT_FIND_RADIO_PARAMS frp = { 0 };
        P8_BT_RADIO_INFO ri;
        memset(&ri, 0, sizeof(ri));

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "bth_find_null");
        sf_gle_arm();
        SF_TRY {
            HANDLE lrad = NULL;
            hf = g_api.BluetoothFindFirstRadio(NULL, &lrad);
            hrad = lrad;
        } SF_CATCH(exc) { hf = NULL; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        if (hrad) { CloseHandle(hrad); hrad = NULL; }
        if (hf) g_api.BluetoothFindRadioClose(hf);
        sf_log_step(cfg, "fw_nsi", 0, step, "bth_find_null", hf ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "bth_find_badsz");
        frp.dwSize = 999;
        exc = 0; sf_gle_arm();
        SF_TRY {
            HANDLE lrad = NULL;
            hf = g_api.BluetoothFindFirstRadio(&frp, &lrad);
            hrad = lrad;
        } SF_CATCH(exc) { hf = NULL; } SF_TRY_END;
        gle = sf_gle_read();
        if (hrad) { CloseHandle(hrad); hrad = NULL; }
        if (hf) g_api.BluetoothFindRadioClose(hf);
        sf_log_step(cfg, "fw_nsi", 0, step, "bth_find_badsz", hf ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "bth_info_null");
        volatile DWORD r1 = 0, r2 = 0, exc_bi = 0;
        sf_gle_arm();
        SF_TRY {
            r1 = g_api.BluetoothGetRadioInfo(NULL, NULL);
            ri.dwSize = 4;
            r2 = g_api.BluetoothGetRadioInfo(NULL, &ri);
        } SF_CATCH(exc_bi) { r1 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "bth_info_null", (int64_t)r1, sf_gle_read(),
                    "r2=%lu,seh=%08lx", (unsigned long)r2, (unsigned long)exc_bi);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "bth_info_inv");
        HANDLE bad_h = (HANDLE)(uintptr_t)0x1234;
        ri.dwSize = sizeof(ri);
        exc_bi = 0; sf_gle_arm();
        volatile BOOL c1 = FALSE, d1 = FALSE, d2 = FALSE;
        SF_TRY {
            r1 = g_api.BluetoothGetRadioInfo(bad_h, &ri);
            c1 = g_api.BluetoothFindRadioClose(NULL);
            d1 = g_api.BluetoothIsDiscoverable ? g_api.BluetoothIsDiscoverable(bad_h) : FALSE;
            d2 = g_api.BluetoothIsConnectable ? g_api.BluetoothIsConnectable(bad_h) : FALSE;
        } SF_CATCH(exc_bi) { r1 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "bth_info_inv", (int64_t)r1, 0,
                    "cl=%d,disc=%d,conn=%d,seh=%08lx", c1 ? 1 : 0, d1 ? 1 : 0, d2 ? 1 : 0, (unsigned long)exc_bi);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, "fw_nsi", 0, ++step, "bth", 0, 0, "skip=1");
    }

    /* 5. tapi32 (lineInitializeExW / lineShutdown / lineTranslateAddressW boundary probes) */
    if (g_api.lineInitializeExW && g_api.lineShutdown && g_api.lineTranslateAddressW) {
        P8_HLINEAPP app = 0;
        DWORD nd = 0, ver = 0x00020002u;
        volatile DWORD exc = 0;
        P8_LINEINITEXPARAMS lp;
        memset(&lp, 0, sizeof(lp));
        volatile LONG r = 0;

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "tapi_init_null");
        SF_TRY { r = g_api.lineInitializeExW(NULL, NULL, NULL, L"p8r7", &nd, &ver, &lp); } SF_CATCH(exc) { r = -1; } SF_TRY_END;
        sf_log_step(cfg, "fw_nsi", 0, step, "tapi_init_null", (int64_t)(uint32_t)r, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "tapi_init_small");
        lp.dwTotalSize = 4;
        lp.dwOptions = 2; /* USEEVENT */
        r = g_api.lineInitializeExW(&app, GetModuleHandleW(NULL), NULL, L"p8r7", &nd, &ver, &lp);
        sf_log_step(cfg, "fw_nsi", 0, step, "tapi_init_small", (int64_t)(uint32_t)r, 0, "ok=1");

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "tapi_shut_inv");
        LONG rs1 = g_api.lineShutdown(0);
        LONG rs2 = g_api.lineShutdown(0xDEADBEEFu);
        sf_log_step(cfg, "fw_nsi", 0, step, "tapi_shut_inv", (int64_t)(uint32_t)rs1, 0, "r2=%08lx", (unsigned long)rs2);

        sf_set_ctx(cfg, "fw_nsi", 0, ++step, "tapi_xlate_inv");
        P8_LINETRANSLATEOUTPUT xout;
        memset(&xout, 0, sizeof(xout));
        xout.dwTotalSize = sizeof(xout);
        r = g_api.lineTranslateAddressW(0, 0, 0x00020002u, L"+1 (425) 555-0100", 0, 0, &xout);
        LONG rc_c = 0;
        if (g_api.lineGetCountryW) {
            P8_LINECOUNTRYLIST cl;
            memset(&cl, 0, sizeof(cl));
            cl.dwTotalSize = sizeof(cl);
            rc_c = g_api.lineGetCountryW(1, 0x00020002u, &cl);
        }
        sf_log_step(cfg, "fw_nsi", 0, step, "tapi_xlate_inv", (int64_t)(uint32_t)r, 0, "ctry=%08lx", (unsigned long)rc_c);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, "fw_nsi", 0, ++step, "tapi", 0, 0, "skip=1");
    }
}

static void fw_nsi_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x22007702ULL);

    void *rules[4] = { NULL, NULL, NULL, NULL };
    P8_HLINEAPP tapi_app = 0;
    int tapi_init_failed = 0;
    LONG tapi_init_err = 0;
    HANDLE fwp_eng = NULL;
    int fwp_prov_added = 0, fwp_sub_added = 0, fwp_flt_added = 0;
    GUID prov_k = { 0x77020001u ^ (uint32_t)seed, 0x1440, 0x4f77, { 0x81,0x22,0x33,0x44,0x55,0x66,0x77,(BYTE)seed } };
    GUID sub_k  = { 0x77020002u ^ (uint32_t)seed, 0x1440, 0x4f77, { 0x82,0x22,0x33,0x44,0x55,0x66,0x77,(BYTE)seed } };
    GUID flt_k  = { 0x77020003u ^ (uint32_t)seed, 0x1440, 0x4f77, { 0x83,0x22,0x33,0x44,0x55,0x66,0x77,(BYTE)seed } };

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;
        uint32_t slot = sf_rng_u32(&rng) & 3u;
        uint32_t arg = sf_rng_u32(&rng);

        switch (op) {
        case 0: { /* Standalone INetFwRule create / mutate allow-only properties */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "fwrule_mut");
            if (!rules[slot]) {
                HRESULT hr = CoCreateInstance(&K_CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER,
                                              &K_IID_INetFwRule, &rules[slot]);
                sf_log_step(cfg, "fw_nsi", seed, step, "fwrule_mut", (int64_t)(uint32_t)hr, 0, "new=1");
            } else {
                static const WCHAR *const kPorts[4] = { L"80", L"443", L"8080-8090", L"*" };
                WCHAR nm[32];
                _snwprintf(nm, 32, L"Allow_%u_%u", (unsigned)slot, (unsigned)(arg & 0xFFu));
                BSTR bnm = SysAllocString(nm);
                BSTR bpt = SysAllocString(kPorts[arg & 3u]);
                HRESULT h1 = VSLOT(rules[slot], 8, HRESULT (WINAPI *)(void *, BSTR))(rules[slot], bnm);
                HRESULT h2 = VSLOT(rules[slot], 16, HRESULT (WINAPI *)(void *, LONG))(rules[slot], (arg & 4u) ? 6 : 17);
                HRESULT h3 = VSLOT(rules[slot], 18, HRESULT (WINAPI *)(void *, BSTR))(rules[slot], bpt);
                HRESULT h4 = VSLOT(rules[slot], 42, HRESULT (WINAPI *)(void *, LONG))(rules[slot], 1 /* ALLOW */);
                HRESULT h5 = VSLOT(rules[slot], 34, HRESULT (WINAPI *)(void *, VARIANT_BOOL))(rules[slot], (arg & 8u) ? VARIANT_TRUE : VARIANT_FALSE);
                BSTR gnm = NULL;
                VSLOT(rules[slot], 7, HRESULT (WINAPI *)(void *, BSTR *))(rules[slot], &gnm);
                uint64_t h = hash_wstr(gnm);
                if (gnm) SysFreeString(gnm);
                SysFreeString(bnm);
                SysFreeString(bpt);
                sf_log_step(cfg, "fw_nsi", seed, step, "fwrule_mut", (int64_t)(uint32_t)(h1 | h2 | h3 | h4 | h5), 0,
                            "h=%016llx", (unsigned long long)h);
            }
            break;
        }
        case 1: { /* Release INetFwRule slot */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "fwrule_rel");
            int had = rules[slot] ? 1 : 0;
            if (rules[slot]) {
                VSLOT(rules[slot], 2, ULONG (WINAPI *)(void *))(rules[slot]);
                rules[slot] = NULL;
            }
            sf_log_step(cfg, "fw_nsi", seed, step, "fwrule_rel", had, 0, "s=%u", slot);
            break;
        }
        case 2: { /* WFP dynamic session permit-only provider/sublayer/filter lifecycle */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "fwp_permit");
            if (!g_api.FwpmEngineOpen0 || !g_api.FwpmEngineClose0 || !g_api.FwpmProviderAdd0 ||
                !g_api.FwpmSubLayerAdd0 || !g_api.FwpmFilterAdd0 || !g_api.FwpmFilterDeleteByKey0 ||
                !g_api.FwpmProviderDeleteByKey0 || !g_api.FwpmSubLayerDeleteByKey0 ||
                !g_api.FwpmFilterCreateEnumHandle0 || !g_api.FwpmFilterEnum0 || !g_api.FwpmFilterDestroyEnumHandle0 ||
                !g_api.FwpmFreeMemory0) {
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", 0, 0, "skip=1");
                break;
            }
            DWORD r = 0;
            if (!fwp_eng) {
                P8_FWPM_SESSION0 ds;
                memset(&ds, 0, sizeof(ds));
                ds.flags = 1u; /* DYNAMIC */
                r = g_api.FwpmEngineOpen0(NULL, 10, NULL, &ds, &fwp_eng);
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", (int64_t)(uint32_t)r, 0, "op=open");
            } else if (!fwp_prov_added) {
                P8_FWPM_PROVIDER0 pr;
                memset(&pr, 0, sizeof(pr));
                pr.providerKey = prov_k;
                pr.displayData.name = (WCHAR *)L"P8R7DynProv";
                r = g_api.FwpmProviderAdd0(fwp_eng, &pr, NULL);
                DWORD rg = 0;
                if (r == 0) {
                    fwp_prov_added = 1;
                    if (g_api.FwpmProviderGetByKey0) {
                        P8_FWPM_PROVIDER0 *po = NULL;
                        rg = g_api.FwpmProviderGetByKey0(fwp_eng, &prov_k, &po);
                        if (po) g_api.FwpmFreeMemory0((void **)&po);
                    }
                }
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", (int64_t)(uint32_t)r, 0,
                            "op=prov,rg=%08lx", (unsigned long)rg);
            } else if (!fwp_sub_added) {
                P8_FWPM_SUBLAYER0 sl;
                memset(&sl, 0, sizeof(sl));
                sl.subLayerKey = sub_k;
                sl.displayData.name = (WCHAR *)L"P8R7DynSub";
                sl.providerKey = &prov_k;
                sl.weight = 100;
                r = g_api.FwpmSubLayerAdd0(fwp_eng, &sl, NULL);
                if (r == 0) fwp_sub_added = 1;
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", (int64_t)(uint32_t)r, 0, "op=sub");
            } else if (!fwp_flt_added) {
                P8_FWPM_FILTER0 flt;
                memset(&flt, 0, sizeof(flt));
                flt.filterKey = flt_k;
                flt.displayData.name = (WCHAR *)L"P8R7Permit";
                flt.providerKey = &prov_k;
                flt.layerKey = K_FWPM_LAYER_CONNECT_V4;
                flt.subLayerKey = sub_k;
                flt.weight.type = 0; /* FWP_EMPTY */
                flt.action.type = 0x1002u; /* FWP_ACTION_PERMIT */
                UINT64 fid = 0;
                r = g_api.FwpmFilterAdd0(fwp_eng, &flt, NULL, &fid);
                DWORD rf = 0;
                if (r == 0) {
                    fwp_flt_added = 1;
                    if (g_api.FwpmFilterGetByKey0) {
                        P8_FWPM_FILTER0 *fo = NULL;
                        rf = g_api.FwpmFilterGetByKey0(fwp_eng, &flt_k, &fo);
                        if (fo) g_api.FwpmFreeMemory0((void **)&fo);
                    }
                }
                /* Scoped enum by our unique providerKey -> deterministic count */
                UINT32 got = 0;
                HANDLE eh = NULL;
                P8_FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
                memset(&tmpl, 0, sizeof(tmpl));
                tmpl.providerKey = &prov_k;
                tmpl.layerKey = K_FWPM_LAYER_CONNECT_V4;
                tmpl.actionMask = 0xFFFFFFFFu;
                if (g_api.FwpmFilterCreateEnumHandle0(fwp_eng, &tmpl, &eh) == 0 && eh) {
                    P8_FWPM_FILTER0 **arr = NULL;
                    if (g_api.FwpmFilterEnum0(fwp_eng, eh, 8, &arr, &got) == 0 && arr)
                        g_api.FwpmFreeMemory0((void **)&arr);
                    g_api.FwpmFilterDestroyEnumHandle0(fwp_eng, eh);
                }
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", (int64_t)(uint32_t)r, 0,
                            "op=flt,rf=%08lx,n=%lu", (unsigned long)rf, (unsigned long)got);
            } else {
                DWORD rd = g_api.FwpmFilterDeleteByKey0(fwp_eng, &flt_k);
                fwp_flt_added = 0;
                sf_log_step(cfg, "fw_nsi", seed, step, "fwp_permit", (int64_t)(uint32_t)rd, 0, "op=dflt");
            }
            break;
        }
        case 3: { /* TAPI lineInitializeExW / lineTranslateAddressW / lineShutdown */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "tapi_cycle");
            if (!g_api.lineInitializeExW || !g_api.lineShutdown || !g_api.lineTranslateAddressW) {
                sf_log_step(cfg, "fw_nsi", seed, step, "tapi_cycle", 0, 0, "skip=1");
                break;
            }
            if (!tapi_app) {
                LONG r = tapi_init_err;
                if (!tapi_init_failed) {
                    DWORD nd = 0, ver = 0x00020002u;
                    P8_LINEINITEXPARAMS lp;
                    memset(&lp, 0, sizeof(lp));
                    lp.dwTotalSize = sizeof(lp);
                    lp.dwOptions = 2; /* USEEVENT */
                    r = g_api.lineInitializeExW(&tapi_app, GetModuleHandleW(NULL), NULL, L"p8r7", &nd, &ver, &lp);
                    if (r != 0 || !tapi_app) { tapi_init_failed = 1; tapi_init_err = r; }
                }
                sf_log_step(cfg, "fw_nsi", seed, step, "tapi_cycle", (int64_t)(uint32_t)r, 0, "op=init");
            } else if (arg & 1u) {
                static const WCHAR *const kPhones[3] = { L"+1 (425) 555-0100", L"+49 (30) 123456", L"555-0199" };
                BYTE xbuf[256];
                memset(xbuf, 0, sizeof(xbuf));
                P8_LINETRANSLATEOUTPUT *xo = (P8_LINETRANSLATEOUTPUT *)xbuf;
                xo->dwTotalSize = sizeof(xbuf);
                LONG r = g_api.lineTranslateAddressW(tapi_app, 0, 0x00020002u, kPhones[arg % 3u], 0, 0, xo);
                int ok_sz = (r == 0 && xo->dwUsedSize <= xo->dwTotalSize) ? 1 : 0;
                sf_log_step(cfg, "fw_nsi", seed, step, "tapi_cycle", (int64_t)(uint32_t)r, 0, "op=xlate,ok=%d", ok_sz);
            } else {
                LONG r = g_api.lineShutdown(tapi_app);
                tapi_app = 0;
                sf_log_step(cfg, "fw_nsi", seed, step, "tapi_cycle", (int64_t)(uint32_t)r, 0, "op=shut");
            }
            break;
        }
        case 4: { /* NSI invalid-key / bogus-module probes */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "nsi_probe");
            if (!g_api.NsiGetAllParameters) {
                sf_log_step(cfg, "fw_nsi", seed, step, "nsi_probe", 0, 0, "skip=1");
                break;
            }
            P8_NPI_MODULEID m;
            memset(&m, 0, sizeof(m));
            m.Length = sizeof(m);
            m.Type = (arg & 1u) ? 1u : 99u;
            m.Guid = K_IID_Bogus;
            BYTE rw[16], dyn[16];
            DWORD r = g_api.NsiGetAllParameters(1, &m, arg & 0xFu, NULL, 0, rw, sizeof(rw), dyn, sizeof(dyn), NULL, 0);
            sf_log_step(cfg, "fw_nsi", seed, step, "nsi_probe", (int64_t)r, 0, "t=%u", (unsigned)(arg & 0xFu));
            break;
        }
        default: { /* Bluetooth radio/SDP boundary probe */
            sf_set_ctx(cfg, "fw_nsi", seed, step, "bth_probe");
            if (!g_api.BluetoothSdpGetElementData) {
                sf_log_step(cfg, "fw_nsi", seed, step, "bth_probe", 0, 0, "skip=1");
                break;
            }
            BYTE sdp[6] = { 0x09, (BYTE)(arg >> 8), (BYTE)arg, 0, 0, 0 }; /* UINT16 */
            P8_SDP_ELEMENT_DATA el;
            memset(&el, 0, sizeof(el));
            DWORD r = g_api.BluetoothSdpGetElementData(sdp, 3, &el);
            sf_log_step(cfg, "fw_nsi", seed, step, "bth_probe", (int64_t)r, 0,
                        "ty=%lu,v=%u", (unsigned long)el.type, (unsigned)el.data.u16);
            break;
        }
        }
    }

    /* Clean per-seed teardown (0 leaks, 0 host residue) */
    for (int i = 0; i < 4; i++) {
        if (rules[i]) VSLOT(rules[i], 2, ULONG (WINAPI *)(void *))(rules[i]);
    }
    if (tapi_app && g_api.lineShutdown) g_api.lineShutdown(tapi_app);
    if (fwp_eng) {
        if (fwp_flt_added && g_api.FwpmFilterDeleteByKey0) g_api.FwpmFilterDeleteByKey0(fwp_eng, &flt_k);
        if (fwp_sub_added && g_api.FwpmSubLayerDeleteByKey0) g_api.FwpmSubLayerDeleteByKey0(fwp_eng, &sub_k);
        if (fwp_prov_added && g_api.FwpmProviderDeleteByKey0) g_api.FwpmProviderDeleteByKey0(fwp_eng, &prov_k);
        if (g_api.FwpmEngineClose0) g_api.FwpmEngineClose0(fwp_eng);
    }
}

static void fw_nsi_stage3a(sf_config_t *cfg) {
    static const BYTE kSdpSeed[] = {
        0x35, 0x0B,                   /* SEQ len 11 */
        0x19, 0x11, 0x01,             /* UUID16 0x1101 */
        0x09, 0x01, 0x00,             /* UINT16 0x0100 */
        0x25, 0x03, 'A', 'B', 'C'     /* STRING "ABC" */
    };

    P8_HLINEAPP app = 0;
    if (g_api.lineInitializeExW) {
        DWORD nd = 0, ver = 0x00020002u;
        P8_LINEINITEXPARAMS lp;
        memset(&lp, 0, sizeof(lp));
        lp.dwTotalSize = sizeof(lp);
        lp.dwOptions = 2;
        g_api.lineInitializeExW(&app, GetModuleHandleW(NULL), NULL, L"p8r7_3a", &nd, &ver, &lp);
    }

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint32_t step = 3000u;
        sf_rng_t rng;
        sf_rng_seed(&rng, (cfg->seed_start + s) ^ 0x3A227702ULL);

        /* Mutated Bluetooth SDP binary blobs */
        for (int m = 0; m < 3; m++) {
            uint8_t buf[64];
            size_t len = sizeof(kSdpSeed);
            memcpy(buf, kSdpSeed, len);
            len = sf_mutate_blob(&rng, buf, len, sizeof(buf));

            sf_set_ctx(cfg, "fw_nsi", cfg->seed_start + s, ++step, "sdp_mut");
            if (!g_api.BluetoothSdpGetElementData) {
                sf_log_step(cfg, "fw_nsi", cfg->seed_start + s, step, "sdp_mut", 0, 0, "skip=1");
                continue;
            }
            P8_SDP_ELEMENT_DATA el;
            memset(&el, 0, sizeof(el));
            volatile DWORD exc = 0, r = 0;
            SF_TRY { r = g_api.BluetoothSdpGetElementData(buf, (ULONG)len, &el); } SF_CATCH(exc) { r = (DWORD)-1; } SF_TRY_END;
            sf_log_step(cfg, "fw_nsi", cfg->seed_start + s, step, "sdp_mut", (int64_t)r, 0,
                        "ty=%lu,st=%lu,seh=%08lx", (unsigned long)el.type, (unsigned long)el.specificType, (unsigned long)exc);
        }

        /* Mutated TAPI phone address strings */
        {
            uint8_t raw[48];
            const char pseed[] = "+1 (425) 555-0100";
            size_t len = sizeof(pseed) - 1;
            memcpy(raw, pseed, len);
            len = sf_mutate_blob(&rng, raw, len, sizeof(raw) - 1);
            WCHAR waddr[49];
            for (size_t i = 0; i < len; i++) waddr[i] = (WCHAR)(raw[i] ? raw[i] : '0');
            waddr[len] = 0;

            sf_set_ctx(cfg, "fw_nsi", cfg->seed_start + s, ++step, "tapi_mut");
            if (app && g_api.lineTranslateAddressW) {
                BYTE xbuf[256];
                memset(xbuf, 0, sizeof(xbuf));
                P8_LINETRANSLATEOUTPUT *xo = (P8_LINETRANSLATEOUTPUT *)xbuf;
                xo->dwTotalSize = sizeof(xbuf);
                volatile DWORD exc = 0;
                volatile LONG r = 0;
                SF_TRY {
                    r = g_api.lineTranslateAddressW(app, 0, 0x00020002u, waddr, 0, 0, xo);
                } SF_CATCH(exc) { r = -1; } SF_TRY_END;
                sf_log_step(cfg, "fw_nsi", cfg->seed_start + s, step, "tapi_mut", (int64_t)(uint32_t)r, 0,
                            "seh=%08lx", (unsigned long)exc);
            } else {
                sf_log_step(cfg, "fw_nsi", cfg->seed_start + s, step, "tapi_mut", 0, 0, "skip=1");
            }
        }
    }

    if (app && g_api.lineShutdown) g_api.lineShutdown(app);
}

static DWORD WINAPI fw_nsi_mt_worker(LPVOID arg) {
    p8_mt_ctx_t *c = (p8_mt_ctx_t *)arg;
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    /* Keep mt_stress fast and in-process (avoid BFE/TapiSrv RPC saturation on Win11). */
    for (int it = 0; it < 64 && !InterlockedCompareExchange(&c->stop, 0, 0); it++) {
        void *rule = NULL;
        if (SUCCEEDED(CoCreateInstance(&K_CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &K_IID_INetFwRule, &rule)) && rule) {
            BSTR b = SysAllocString(L"MtRule");
            VSLOT(rule, 8, HRESULT (WINAPI *)(void *, BSTR))(rule, b);
            VSLOT(rule, 42, HRESULT (WINAPI *)(void *, LONG))(rule, 1 /* ALLOW */);
            SysFreeString(b);
            VSLOT(rule, 2, ULONG (WINAPI *)(void *))(rule);
        }
        if (g_api.BluetoothGetRadioInfo) {
            P8_BT_RADIO_INFO ri;
            memset(&ri, 0, sizeof(ri));
            ri.dwSize = sizeof(ri);
            g_api.BluetoothGetRadioInfo(NULL, &ri);
        }
    }
    if (SUCCEEDED(hr_co)) CoUninitialize();
    return 0;
}

static void fw_nsi_stage3b(sf_config_t *cfg) {
    sf_set_ctx(cfg, "fw_nsi", 0, 9999, "mt_stress");
    p8_mt_ctx_t ctx[3] = { {0, 0}, {0, 1}, {0, 2} };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, fw_nsi_mt_worker, &ctx[i], 0, NULL);
    Sleep(150);
    for (int i = 0; i < 3; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "fw_nsi", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: dir_mail
 *   activeds, p3_adsldpc, mapi32, resutils, loadperf, utildll
 * ========================================================================= */

static const P8_RESUTIL_PROP_ITEM K_RU_TBL[3] = {
    { (WCHAR *)L"Port", NULL, 2 /* DWORD */, 80, 1, 65535, 0, (DWORD)offsetof(P8_RU_PARAMS, dwPort) },
    { (WCHAR *)L"Host", NULL, 3 /* SZ */,     0, 0,     0, 0, (DWORD)offsetof(P8_RU_PARAMS, pszHost) },
    { NULL, NULL, 0, 0, 0, 0, 0, 0 }
};

/* Build a minimal valid CLUSPROP_LIST containing DWORD "Port"=8443, SZ "Host"="n1", BINARY "Bin"={1,2,3,4} */
static size_t build_clusprop_seed(uint8_t *out, size_t cap) {
    if (cap < 160) return 0;
    uint8_t *p = out;
    DWORD count = 3;
    memcpy(p, &count, 4); p += 4;

    /* Prop 1: Name="Port" (10B -> 12B), DWORD=8443 (4B), ENDMARK */
    static const WCHAR n1[] = L"Port";
    DWORD hdr[2];
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n1);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 12); memcpy(p, n1, sizeof(n1)); p += 12;
    hdr[0] = 0x00010002u; hdr[1] = 4;
    memcpy(p, hdr, 8); p += 8;
    DWORD v1 = 8443; memcpy(p, &v1, 4); p += 4;
    DWORD endm = 0; memcpy(p, &endm, 4); p += 4;

    /* Prop 2: Name="Host" (10B -> 12B), SZ="n1" (6B -> 8B), ENDMARK */
    static const WCHAR n2[] = L"Host", v2[] = L"n1";
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n2);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 12); memcpy(p, n2, sizeof(n2)); p += 12;
    hdr[0] = 0x00010003u; hdr[1] = sizeof(v2);
    memcpy(p, hdr, 8); p += 8;
    memset(p, 0, 8); memcpy(p, v2, sizeof(v2)); p += 8;
    memcpy(p, &endm, 4); p += 4;

    /* Prop 3: Name="Bin" (8B), BINARY={0xAA,0xBB,0xCC,0xDD} (4B), ENDMARK */
    static const WCHAR n3[] = L"Bin";
    static const BYTE v3[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    hdr[0] = 0x00040003u; hdr[1] = sizeof(n3);
    memcpy(p, hdr, 8); p += 8;
    memcpy(p, n3, sizeof(n3)); p += 8;
    hdr[0] = 0x00010001u; hdr[1] = 4;
    memcpy(p, hdr, 8); p += 8;
    memcpy(p, v3, 4); p += 4;
    memcpy(p, &endm, 4); p += 4;

    return (size_t)(p - out);
}

static void dir_mail_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. activeds & adsldpc */
    if (g_api.ADsEncodeBinaryData && g_api.ADsDecodeBinaryData && g_api.AllocADsMem &&
        g_api.ReallocADsMem && g_api.FreeADsMem && g_api.AllocADsStr && g_api.FreeADsStr) {
        volatile DWORD exc = 0;
        volatile HRESULT hr = E_FAIL;
        WCHAR *volatile enc = NULL;
        BYTE *dec = NULL;
        ULONG dlen = 0;

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ads_enc_null");
        SF_TRY {
            WCHAR *lenc = NULL;
            hr = g_api.ADsEncodeBinaryData(NULL, 4, &lenc);
            enc = lenc;
        } SF_CATCH(exc) { hr = E_FAIL; } SF_TRY_END;
        if (enc) { g_api.FreeADsMem(enc); enc = NULL; }
        sf_log_step(cfg, "dir_mail", 0, step, "ads_enc_null", (int64_t)(uint32_t)hr, 0, "seh=%08lx", (unsigned long)exc);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ads_encdec_ok");
        const BYTE raw[6] = { 0x00, 0x01, 0x41, 0x7F, 0x80, 0xFF };
        WCHAR *enc2 = NULL;
        hr = g_api.ADsEncodeBinaryData(raw, sizeof(raw), &enc2);
        uint64_t he = hash_wstr(enc2), hd = 0;
        HRESULT hr2 = (SUCCEEDED(hr) && enc2) ? g_api.ADsDecodeBinaryData(enc2, &dec, &dlen) : E_FAIL;
        if (SUCCEEDED(hr2) && dec) {
            hd = sf_hash_bytes(dec, dlen);
            g_api.FreeADsMem(dec);
        }
        if (enc2) g_api.FreeADsMem(enc2);
        sf_log_step(cfg, "dir_mail", 0, step, "ads_encdec_ok", (int64_t)(uint32_t)hr, 0,
                    "hr2=%08lx,dl=%lu,he=%016llx,hd=%016llx",
                    (unsigned long)hr2, (unsigned long)dlen, (unsigned long long)he, (unsigned long long)hd);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ads_mem_str");
        void *m = g_api.AllocADsMem(32);
        if (m) fill_pattern((BYTE *)m, 32, 7);
        void *m2 = m ? g_api.ReallocADsMem(m, 32, 64) : NULL;
        uint64_t hm = m2 ? sf_hash_bytes(m2, 32) : 0;
        BOOL fm = g_api.FreeADsMem(m2 ? m2 : m);
        WCHAR *s = g_api.AllocADsStr(L"TitaniaADs");
        uint64_t hs = hash_wstr(s);
        BOOL fs = g_api.FreeADsStr(s);
        sf_log_step(cfg, "dir_mail", 0, step, "ads_mem_str", (fm && fs) ? 1 : 0, 0,
                    "hm=%016llx,hs=%016llx", (unsigned long long)hm, (unsigned long long)hs);
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, "dir_mail", 0, ++step, "ads", 0, 0, "skip=1");
    }

    if (g_api.ADsBuildVarArrayStr && g_api.ADsBuildVarArrayInt) {
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        WCHAR *arr[2] = { (WCHAR *)L"one", (WCHAR *)L"two" };
        DWORD nums[3] = { 10, 20, 30 };
        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ads_vararr");
        HRESULT h1 = g_api.ADsBuildVarArrayStr(arr, 2, &v1);
        HRESULT h2 = g_api.ADsBuildVarArrayInt(nums, 3, &v2);
        volatile HRESULT h3 = E_FAIL;
        volatile DWORD exc_va = 0;
        SF_TRY { h3 = g_api.ADsBuildVarArrayStr(NULL, 0, NULL); } SF_CATCH(exc_va) { h3 = E_FAIL; } SF_TRY_END;
        WORD vt1 = v1.vt, vt2 = v2.vt;
        VariantClear(&v1); VariantClear(&v2);
        sf_log_step(cfg, "dir_mail", 0, step, "ads_vararr", (int64_t)(uint32_t)(h1 | h2), 0,
                    "vt1=%u,vt2=%u,h3=%08lx,seh=%08lx", (unsigned)vt1, (unsigned)vt2,
                    (unsigned long)h3, (unsigned long)exc_va);
    } else {
        sf_log_step(cfg, "dir_mail", 0, ++step, "ads_vararr", 0, 0, "skip=1");
    }

    if (g_api.ADsOpenObject && g_api.ADsGetObject) {
        void *obj = NULL;
        volatile DWORD exc = 0;
        volatile HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ads_open_inv");
        SF_TRY {
            h1 = g_api.ADsOpenObject(NULL, NULL, NULL, 0, &IID_IUnknown, &obj);
            h2 = g_api.ADsOpenObject(L"NoColonPath", NULL, NULL, 0, &IID_IUnknown, &obj);
            h3 = g_api.ADsGetObject(L"BogusProv://missing", &IID_IUnknown, &obj);
        } SF_CATCH(exc) {} SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "ads_open_inv", (int64_t)(uint32_t)h1, 0,
                    "h2=%08lx,h3=%08lx,seh=%08lx", (unsigned long)h2, (unsigned long)h3, (unsigned long)exc);
    } else {
        sf_log_step(cfg, "dir_mail", 0, ++step, "ads_open_inv", 0, 0, "skip=1");
    }

    if (g_api.LdpcEncodeBinaryData && g_api.LdpcDecodeBinaryData && g_api.LdpcAllocADsMem && g_api.LdpcFreeADsMem) {
        const BYTE b[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR *e = NULL;
        BYTE *d = NULL;
        ULONG dl = 0;
        sf_set_ctx(cfg, "dir_mail", 0, ++step, "adsldpc_rt");
        HRESULT h1 = g_api.LdpcEncodeBinaryData(b, 4, &e);
        HRESULT h2 = (SUCCEEDED(h1) && e) ? g_api.LdpcDecodeBinaryData(e, &d, &dl) : E_FAIL;
        uint64_t hd = (SUCCEEDED(h2) && d) ? sf_hash_bytes(d, dl) : 0;
        if (d) g_api.LdpcFreeADsMem(d);
        if (e) g_api.LdpcFreeADsMem(e);
        sf_log_step(cfg, "dir_mail", 0, step, "adsldpc_rt", (int64_t)(uint32_t)h1, 0,
                    "h2=%08lx,hd=%016llx", (unsigned long)h2, (unsigned long long)hd);
    } else {
        sf_log_step(cfg, "dir_mail", 0, ++step, "adsldpc_rt", 0, 0, "skip=1");
    }

    /* 2. mapi32 (initialized once in main only when a real MAPI client is registered) */
    if (g_api.MAPIInitialize && g_api.MAPIUninitialize) {
        sf_set_ctx(cfg, "dir_mail", 0, ++step, "mapi_init");
        if (g_mapi_client_reg) {
            sf_log_step(cfg, "dir_mail", 0, step, "mapi_init", (int64_t)(uint32_t)g_mapi_init_hr, 0, "av=%d", g_mapi_avail);
        } else {
            sf_log_step(cfg, "dir_mail", 0, step, "mapi_init", 0, 0, "skip=1");
        }

        if (g_mapi_avail && g_api.MAPIAllocateBuffer && g_api.MAPIAllocateMore && g_api.MAPIFreeBuffer) {
            void *b1 = NULL, *b2 = NULL;
            sf_set_ctx(cfg, "dir_mail", 0, ++step, "mapi_alloc");
            LONG s1 = g_api.MAPIAllocateBuffer(64, &b1);
            LONG s2 = (s1 == 0 && b1) ? g_api.MAPIAllocateMore(32, b1, &b2) : -1;
            volatile LONG s3 = -1;
            volatile DWORD exc_ma = 0;
            SF_TRY { s3 = g_api.MAPIAllocateBuffer(64, NULL); } SF_CATCH(exc_ma) { s3 = -1; } SF_TRY_END;
            ULONG f1 = b1 ? g_api.MAPIFreeBuffer(b1) : 1;
            ULONG f0 = g_api.MAPIFreeBuffer(NULL);
            sf_log_step(cfg, "dir_mail", 0, step, "mapi_alloc", (int64_t)(uint32_t)s1, 0,
                        "s2=%08lx,s3=%08lx,f1=%lu,f0=%lu,seh=%08lx",
                        (unsigned long)s2, (unsigned long)s3, (unsigned long)f1,
                        (unsigned long)f0, (unsigned long)exc_ma);
        } else {
            sf_log_step(cfg, "dir_mail", 0, ++step, "mapi_alloc", 0, 0, "skip=1");
        }

        if (g_mapi_avail && g_api.ScInitMapiUtil && g_api.DeinitMapiUtil) {
            sf_set_ctx(cfg, "dir_mail", 0, ++step, "mapi_util");
            LONG s_ok = g_api.ScInitMapiUtil(0);
            LONG s_bad = g_api.ScInitMapiUtil(1);
            if (s_ok == 0) g_api.DeinitMapiUtil();
            sf_log_step(cfg, "dir_mail", 0, step, "mapi_util", (int64_t)(uint32_t)s_ok, 0,
                        "bad=%08lx", (unsigned long)s_bad);
        } else {
            sf_log_step(cfg, "dir_mail", 0, ++step, "mapi_util", 0, 0, "skip=1");
        }

        if (g_mapi_avail && g_api.OpenStreamOnFile && g_api.MAPIAllocateBuffer && g_api.MAPIFreeBuffer) {
            sf_set_ctx(cfg, "dir_mail", 0, ++step, "mapi_stream");
            void *stm = NULL;
            volatile HRESULT h_null = E_FAIL;
            volatile DWORD exc_ms = 0;
            SF_TRY {
                h_null = g_api.OpenStreamOnFile((void *)g_api.MAPIAllocateBuffer, (void *)g_api.MAPIFreeBuffer,
                                                0, "a.tmp", NULL, NULL);
            } SF_CATCH(exc_ms) { h_null = E_FAIL; } SF_TRY_END;
            char fpath[MAX_PATH];
            HRESULT h_ok = E_FAIL;
            uint64_t h = 0;
            if (write_temp_file_a("mapi_s1.bin", "HelloMapi", 9, fpath, sizeof(fpath))) {
                h_ok = g_api.OpenStreamOnFile((void *)g_api.MAPIAllocateBuffer, (void *)g_api.MAPIFreeBuffer,
                                              0, fpath, NULL, &stm);
                if (SUCCEEDED(h_ok) && stm) {
                    char rb[16] = { 0 };
                    ULONG got = 0;
                    VSLOT(stm, 3, HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *))(stm, rb, 9, &got);
                    h = sf_hash_bytes(rb, got);
                    VSLOT(stm, 2, ULONG (WINAPI *)(void *))(stm);
                }
                DeleteFileA(fpath);
            }
            sf_log_step(cfg, "dir_mail", 0, step, "mapi_stream", (int64_t)(uint32_t)h_ok, 0,
                        "hn=%08lx,h=%016llx,seh=%08lx", (unsigned long)h_null,
                        (unsigned long long)h, (unsigned long)exc_ms);
        } else {
            sf_log_step(cfg, "dir_mail", 0, ++step, "mapi_stream", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, "dir_mail", 0, ++step, "mapi", 0, 0, "skip=1");
    }

    /* 3. resutils (optional on Win11 desktop) */
    if (g_api.ResUtilFindDwordProperty && g_api.ResUtilFindSzProperty &&
        g_api.ResUtilFindBinaryProperty && g_api.ResUtilVerifyPropertyTable &&
        g_api.ResUtilVerifyPrivatePropertyList && g_api.ResUtilIsPathValid) {
        uint8_t plist[192];
        size_t plen = build_clusprop_seed(plist, sizeof(plist));
        DWORD dv = 0, bsz = 0;
        WCHAR *szp = NULL;
        BYTE *bp = NULL;

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ru_find_ok");
        DWORD r1 = g_api.ResUtilFindDwordProperty(plist, (DWORD)plen, L"Port", &dv);
        DWORD r2 = g_api.ResUtilFindSzProperty(plist, (DWORD)plen, L"Host", &szp);
        DWORD r3 = g_api.ResUtilFindBinaryProperty(plist, (DWORD)plen, L"Bin", &bp, &bsz);
        DWORD r4 = g_api.ResUtilFindDwordProperty(plist, (DWORD)plen, L"Missing", &dv);
        uint64_t h = hash_wstr(szp) ^ (bp ? sf_hash_bytes(bp, bsz) : 0);
        if (szp) LocalFree(szp);
        if (bp) LocalFree(bp);
        sf_log_step(cfg, "dir_mail", 0, step, "ru_find_ok", (int64_t)r1, 0,
                    "dv=%lu,r2=%lu,r3=%lu,r4=%lu,h=%016llx",
                    (unsigned long)dv, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4, (unsigned long long)h);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ru_verify");
        P8_RU_PARAMS pout = { 0, NULL };
        DWORD rv1 = g_api.ResUtilVerifyPrivatePropertyList(plist, (DWORD)plen);
        DWORD rv2 = g_api.ResUtilVerifyPrivatePropertyList(plist, 2);
        DWORD rv3 = g_api.ResUtilVerifyPropertyTable(K_RU_TBL, NULL, TRUE, plist, (DWORD)plen, (BYTE *)&pout);
        uint64_t hv = hash_wstr(pout.pszHost);
        if (pout.pszHost) LocalFree(pout.pszHost);
        volatile DWORD rv4 = 0, exc_rv = 0;
        SF_TRY { rv4 = g_api.ResUtilVerifyPropertyTable(NULL, NULL, FALSE, plist, (DWORD)plen, NULL); } SF_CATCH(exc_rv) { rv4 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "ru_verify", (int64_t)rv1, 0,
                    "v2=%lu,v3=%lu,v4=%lu,p=%lu,hv=%016llx,seh=%08lx",
                    (unsigned long)rv2, (unsigned long)rv3, (unsigned long)rv4,
                    (unsigned long)pout.dwPort, (unsigned long long)hv, (unsigned long)exc_rv);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "ru_path");
        BOOL p1 = g_api.ResUtilIsPathValid(L"C:\\Valid\\Path");
        BOOL p2 = g_api.ResUtilIsPathValid(L"C:\\Bad<Path>");
        volatile BOOL p3 = FALSE;
        volatile DWORD exc_rp = 0;
        SF_TRY { p3 = g_api.ResUtilIsPathValid(NULL); } SF_CATCH(exc_rp) { p3 = FALSE; } SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "ru_path", p1 ? 1 : 0, 0,
                    "p2=%d,p3=%d,seh=%08lx", p2 ? 1 : 0, p3 ? 1 : 0, (unsigned long)exc_rp);
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, "dir_mail", 0, ++step, "ru", 0, 0, "skip=1");
    }

    /* 4. loadperf (safe invalid-arg / nonexistent-file probes only, quiet=TRUE) */
    if (g_api.LoadPerfCounterTextStringsW && g_api.UnloadPerfCounterTextStringsW &&
        g_api.LoadPerfCounterTextStringsA && g_api.UnloadPerfCounterTextStringsA) {
        volatile DWORD exc = 0, r1 = 0, r2 = 0;
        sf_set_ctx(cfg, "dir_mail", 0, ++step, "lp_null");
        SF_TRY {
            r1 = g_api.LoadPerfCounterTextStringsW(NULL, TRUE);
            r2 = g_api.UnloadPerfCounterTextStringsW(NULL, TRUE);
        } SF_CATCH(exc) { r1 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "lp_null", (int64_t)r1, 0,
                    "r2=%lu,seh=%08lx", (unsigned long)r2, (unsigned long)exc);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "lp_missing");
        exc = 0; r1 = 0; r2 = 0;
        SF_TRY {
            r1 = g_api.LoadPerfCounterTextStringsW(L"lodctr Z:\\nonexistent_p8r7_1440.ini", TRUE);
            r2 = g_api.UnloadPerfCounterTextStringsW(L"unlodctr NonExistentSvc_p8r7_1440", TRUE);
        } SF_CATCH(exc) { r1 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "lp_missing", (int64_t)r1, 0,
                    "r2=%lu,seh=%08lx", (unsigned long)r2, (unsigned long)exc);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "lp_ansi");
        exc = 0; r1 = 0; r2 = 0;
        SF_TRY {
            r1 = g_api.LoadPerfCounterTextStringsA("", TRUE);
            r2 = g_api.UnloadPerfCounterTextStringsA("", TRUE);
        } SF_CATCH(exc) { r1 = (DWORD)-1; } SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "lp_ansi", (int64_t)r1, 0,
                    "r2=%lu,seh=%08lx", (unsigned long)r2, (unsigned long)exc);
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, "dir_mail", 0, ++step, "lp", 0, 0, "skip=1");
    }

    /* 5. utildll */
    if (g_api.CachedGetUserFromSid && g_api.StrConnectState && g_api.ElapsedTimeString &&
        g_api.CompareElapsedTime) {
        const BYTE sys_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
        WCHAR ubuf[128] = { 0 };
        ULONG ucch = 128;
        volatile DWORD exc1 = 0, exc2 = 0;

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "util_sid");
        SF_TRY { g_api.CachedGetUserFromSid(sys_sid, ubuf, &ucch); } SF_CATCH(exc1) {} SF_TRY_END;
        int got_sys = (ucch > 0 && ubuf[0] != 0) ? 1 : 0;
        ULONG bad_cch = 128;
        SF_TRY { g_api.CachedGetUserFromSid(NULL, ubuf, &bad_cch); } SF_CATCH(exc2) {} SF_TRY_END;
        sf_log_step(cfg, "dir_mail", 0, step, "util_sid", got_sys, 0,
                    "bad=%lu,seh1=%08lx,seh2=%08lx", (unsigned long)bad_cch,
                    (unsigned long)exc1, (unsigned long)exc2);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "util_strs");
        uint64_t h = hash_wstr(g_api.StrConnectState(0, FALSE)) ^
                     hash_wstr(g_api.StrConnectState(4, TRUE)) ^
                     hash_wstr(g_api.StrConnectState(99, FALSE));
        if (g_api.StrProcessState) h ^= hash_wstr(g_api.StrProcessState(2));
        if (g_api.StrSdClass) h ^= hash_wstr(g_api.StrSdClass(1));
        if (g_api.StrSystemWaitReason) h ^= hash_wstr(g_api.StrSystemWaitReason(6));
        if (g_api.GetUnknownString) h ^= hash_wstr(g_api.GetUnknownString());
        sf_log_step(cfg, "dir_mail", 0, step, "util_strs", 1, 0, "h=%016llx", (unsigned long long)h);

        sf_set_ctx(cfg, "dir_mail", 0, ++step, "util_time");
        /* Undoc #14: CalculateElapsedTime/CalculateDiffTime private utildll ABI returns non-deterministic residue on Win11. */
        P8_ELAPSEDTIME e1 = { 1, 2, 3, 4 }, e2 = { 1, 2, 3, 59 };
        INT cmp1 = g_api.CompareElapsedTime(&e1, &e2, FALSE);
        INT cmp2 = g_api.CompareElapsedTime(&e1, &e2, TRUE);
        WCHAR eb1[64] = { 0 }, eb2[64] = { 0 }, eb0[64] = { 0 };
        USHORT n1 = g_api.ElapsedTimeString(&e1, TRUE, eb1, 64);
        USHORT n2 = g_api.ElapsedTimeString(&e1, FALSE, eb2, 64);
        volatile USHORT n0 = 0;
        volatile DWORD exc_et = 0;
        SF_TRY { n0 = g_api.ElapsedTimeString(NULL, TRUE, eb0, 64); } SF_CATCH(exc_et) { n0 = 0; } SF_TRY_END;
        uint64_t ht = hash_wstr(eb1) ^ hash_wstr(eb2);
        sf_log_step(cfg, "dir_mail", 0, step, "util_time", 0, 0,
                    "c1=%d,c2=%d,n1=%u,n2=%u,n0=%u,h=%016llx,seh=%08lx",
                    (int)cmp1, (int)cmp2,
                    (unsigned)n1, (unsigned)n2, (unsigned)n0, (unsigned long long)ht, (unsigned long)exc_et);
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, "dir_mail", 0, ++step, "util", 0, 0, "skip=1");
    }
}

static void dir_mail_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x33007703ULL);

    void  *ads_m[4]  = { NULL, NULL, NULL, NULL };
    DWORD  ads_sz[4] = { 0, 0, 0, 0 };
    WCHAR *ads_s[2]  = { NULL, NULL };
    void  *mapi_b[4] = { NULL, NULL, NULL, NULL };

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        uint32_t slot = sf_rng_u32(&rng) & 3u;
        uint32_t arg = sf_rng_u32(&rng);

        switch (op) {
        case 0: { /* ADsMem alloc / realloc / free */
            sf_set_ctx(cfg, "dir_mail", seed, step, "adsmem");
            if (!g_api.AllocADsMem || !g_api.ReallocADsMem || !g_api.FreeADsMem) {
                sf_log_step(cfg, "dir_mail", seed, step, "adsmem", 0, 0, "skip=1");
                break;
            }
            DWORD want = 16u + (arg % 256u);
            uint64_t h = 0;
            int kind = 0;
            if (!ads_m[slot]) {
                ads_m[slot] = g_api.AllocADsMem(want);
                if (ads_m[slot]) {
                    fill_pattern((BYTE *)ads_m[slot], want, arg);
                    ads_sz[slot] = want;
                    h = sf_hash_bytes(ads_m[slot], want);
                }
                kind = 1;
            } else if (arg & 1u) {
                void *np = g_api.ReallocADsMem(ads_m[slot], ads_sz[slot], want);
                if (np) {
                    DWORD keep = ads_sz[slot] < want ? ads_sz[slot] : want;
                    h = sf_hash_bytes(np, keep);
                    ads_m[slot] = np;
                    ads_sz[slot] = want;
                }
                kind = 2;
            } else {
                g_api.FreeADsMem(ads_m[slot]);
                ads_m[slot] = NULL;
                ads_sz[slot] = 0;
                kind = 3;
            }
            sf_log_step(cfg, "dir_mail", seed, step, "adsmem", kind, 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 1: { /* ADsStr + ADsSetLastError/GetLastError */
            sf_set_ctx(cfg, "dir_mail", seed, step, "adsstr_err");
            if (!g_api.AllocADsStr || !g_api.ReallocADsStr || !g_api.FreeADsStr ||
                !g_api.ADsSetLastError || !g_api.ADsGetLastError) {
                sf_log_step(cfg, "dir_mail", seed, step, "adsstr_err", 0, 0, "skip=1");
                break;
            }
            uint32_t ss = slot & 1u;
            WCHAR tmp[32];
            _snwprintf(tmp, 32, L"ADs_%u", (unsigned)(arg & 0xFFFFu));
            if (!ads_s[ss]) ads_s[ss] = g_api.AllocADsStr(tmp);
            else g_api.ReallocADsStr(&ads_s[ss], tmp);
            uint64_t h = hash_wstr(ads_s[ss]);
            g_api.ADsSetLastError(arg & 0xFFu, tmp, L"LDAP");
            DWORD ge = 0;
            WCHAR ebuf[64] = { 0 }, pbuf[32] = { 0 };
            HRESULT hr = g_api.ADsGetLastError(&ge, ebuf, 64, pbuf, 32);
            sf_log_step(cfg, "dir_mail", seed, step, "adsstr_err", (int64_t)(uint32_t)hr, 0,
                        "ge=%lu,h=%016llx", (unsigned long)ge, (unsigned long long)(h ^ hash_wstr(ebuf)));
            break;
        }
        case 2: { /* MAPIAllocateBuffer / MAPIAllocateMore / MAPIFreeBuffer */
            sf_set_ctx(cfg, "dir_mail", seed, step, "mapi_buf");
            if (!g_mapi_avail || !g_api.MAPIAllocateBuffer || !g_api.MAPIAllocateMore || !g_api.MAPIFreeBuffer) {
                sf_log_step(cfg, "dir_mail", seed, step, "mapi_buf", 0, 0, "skip=1");
                break;
            }
            LONG sc = 0;
            uint64_t h = 0;
            if (!mapi_b[slot]) {
                DWORD sz = 16u + (arg % 128u);
                sc = g_api.MAPIAllocateBuffer(sz, &mapi_b[slot]);
                if (sc == 0 && mapi_b[slot]) {
                    fill_pattern((BYTE *)mapi_b[slot], sz, arg);
                    void *child = NULL;
                    if (g_api.MAPIAllocateMore(24, mapi_b[slot], &child) == 0 && child)
                        fill_pattern((BYTE *)child, 24, arg ^ 0xFFu);
                    h = sf_hash_bytes(mapi_b[slot], sz);
                }
            } else {
                sc = (LONG)g_api.MAPIFreeBuffer(mapi_b[slot]);
                mapi_b[slot] = NULL;
            }
            sf_log_step(cfg, "dir_mail", seed, step, "mapi_buf", (int64_t)(uint32_t)sc, 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 3: { /* MAPI HexFromBin / FBinFromHex / FEqualNames */
            sf_set_ctx(cfg, "dir_mail", seed, step, "mapi_hex");
            if (!g_mapi_avail || !g_api.HexFromBin || !g_api.FBinFromHex || !g_api.FEqualNames) {
                sf_log_step(cfg, "dir_mail", seed, step, "mapi_hex", 0, 0, "skip=1");
                break;
            }
            BYTE src[8], dec[8];
            char hex[20] = { 0 };
            fill_pattern(src, sizeof(src), arg);
            g_api.HexFromBin(src, sizeof(src), hex);
            BOOL ok = g_api.FBinFromHex(hex, dec);
            GUID g = K_IID_INetFwRule;
            P8_MAPINAMEID n1 = { &g, 0, { (LONG)(arg & 0xFFu) } };
            P8_MAPINAMEID n2 = { &g, 0, { (LONG)(arg & 0xFFu) } };
            BOOL eq = g_api.FEqualNames(&n1, &n2);
            uint64_t h = ok ? sf_hash_bytes(dec, sizeof(dec)) : 0;
            sf_log_step(cfg, "dir_mail", seed, step, "mapi_hex", (ok && eq) ? 1 : 0, 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 4: { /* resutils PropertyList <-> ParameterBlock roundtrip */
            sf_set_ctx(cfg, "dir_mail", seed, step, "ru_roundtrip");
            if (!g_api.ResUtilPropertyListFromParameterBlock || !g_api.ResUtilVerifyPropertyTable ||
                !g_api.ResUtilDupParameterBlock || !g_api.ResUtilFreeParameterBlock || !g_api.ResUtilDupString) {
                sf_log_step(cfg, "dir_mail", seed, step, "ru_roundtrip", 0, 0, "skip=1");
                break;
            }
            WCHAR hname[32];
            _snwprintf(hname, 32, L"node%u.local", (unsigned)(arg & 0xFFu));
            P8_RU_PARAMS pin = { 1u + (arg % 60000u), hname };
            BYTE buf[256];
            DWORD bsz = sizeof(buf), retb = 0, reqb = 0;
            DWORD r1 = g_api.ResUtilPropertyListFromParameterBlock(K_RU_TBL, buf, &bsz, (const BYTE *)&pin, &retb, &reqb);
            P8_RU_PARAMS pout = { 0, NULL }, pdup = { 0, NULL };
            DWORD r2 = (r1 == 0) ? g_api.ResUtilVerifyPropertyTable(K_RU_TBL, NULL, FALSE, buf, retb, (BYTE *)&pout) : r1;
            DWORD r3 = (r2 == 0) ? g_api.ResUtilDupParameterBlock((BYTE *)&pdup, (const BYTE *)&pout, K_RU_TBL) : r2;
            uint64_t h = hash_wstr(pdup.pszHost) ^ (uint64_t)pdup.dwPort;
            g_api.ResUtilFreeParameterBlock((BYTE *)&pdup, NULL, K_RU_TBL);
            g_api.ResUtilFreeParameterBlock((BYTE *)&pout, NULL, K_RU_TBL);
            WCHAR *ds = g_api.ResUtilDupString(hname);
            if (ds) LocalFree(ds);
            sf_log_step(cfg, "dir_mail", seed, step, "ru_roundtrip", (int64_t)(r1 | r2 | r3), 0, "h=%016llx", (unsigned long long)h);
            break;
        }
        case 5: { /* utildll ElapsedTimeString / Form+ParseDecoratedAsyncDeviceName */
            sf_set_ctx(cfg, "dir_mail", seed, step, "util_fmt");
            if (!g_api.ElapsedTimeString || !g_api.FormDecoratedAsyncDeviceName || !g_api.ParseDecoratedAsyncDeviceName) {
                sf_log_step(cfg, "dir_mail", seed, step, "util_fmt", 0, 0, "skip=1");
                break;
            }
            P8_ELAPSEDTIME et = { (USHORT)(arg % 10u), (USHORT)((arg >> 4) % 24u),
                                  (USHORT)((arg >> 9) % 60u), (USHORT)((arg >> 15) % 60u) };
            struct { WCHAR DeviceName[129]; WCHAR ModemName[129]; } dev_in, dev_out;
            memset(&dev_in, 0, sizeof(dev_in));
            memset(&dev_out, 0, sizeof(dev_out));
            wcscpy(dev_in.DeviceName, L"COM1");
            wcscpy(dev_in.ModemName, L"Modem0");
            WCHAR eb[64] = { 0 }, dec[264] = { 0 };
            USHORT n = g_api.ElapsedTimeString(&et, (arg & 1u) ? TRUE : FALSE, eb, 64);
            HRESULT fhr = g_api.FormDecoratedAsyncDeviceName(dec, 264, &dev_in);
            if (SUCCEEDED(fhr)) g_api.ParseDecoratedAsyncDeviceName(dec, &dev_out);
            int fp = (SUCCEEDED(fhr) && wcscmp(dev_out.DeviceName, L"COM1") == 0 && wcscmp(dev_out.ModemName, L"Modem0") == 0) ? 1 : 0;
            uint64_t h = hash_wstr(eb) ^ hash_wstr(dev_out.DeviceName) ^ hash_wstr(dev_out.ModemName);
            sf_log_step(cfg, "dir_mail", seed, step, "util_fmt", (int64_t)n, 0,
                        "fp=%d,h=%016llx", fp, (unsigned long long)h);
            break;
        }
        default: { /* activeds + adsldpc encode/decode roundtrip */
            sf_set_ctx(cfg, "dir_mail", seed, step, "ads_codec");
            if (!g_api.ADsEncodeBinaryData || !g_api.ADsDecodeBinaryData || !g_api.FreeADsMem) {
                sf_log_step(cfg, "dir_mail", seed, step, "ads_codec", 0, 0, "skip=1");
                break;
            }
            BYTE src[16];
            DWORD slen = 1u + (arg % 16u);
            fill_pattern(src, slen, arg);
            WCHAR *enc = NULL;
            BYTE *dec = NULL;
            ULONG dlen = 0;
            HRESULT h1 = g_api.ADsEncodeBinaryData(src, slen, &enc);
            HRESULT h2 = (SUCCEEDED(h1) && enc) ? g_api.ADsDecodeBinaryData(enc, &dec, &dlen) : E_FAIL;
            uint64_t hd = (SUCCEEDED(h2) && dec) ? sf_hash_bytes(dec, dlen) : 0;
            if (dec) g_api.FreeADsMem(dec);
            if (enc) g_api.FreeADsMem(enc);
            sf_log_step(cfg, "dir_mail", seed, step, "ads_codec", (int64_t)(uint32_t)(h1 | h2), 0,
                        "dl=%lu,h=%016llx", (unsigned long)dlen, (unsigned long long)hd);
            break;
        }
        }
    }

    for (int i = 0; i < 4; i++) {
        if (ads_m[i] && g_api.FreeADsMem) g_api.FreeADsMem(ads_m[i]);
        if (mapi_b[i] && g_api.MAPIFreeBuffer) g_api.MAPIFreeBuffer(mapi_b[i]);
    }
    for (int i = 0; i < 2; i++) {
        if (ads_s[i] && g_api.FreeADsStr) g_api.FreeADsStr(ads_s[i]);
    }
}

static void dir_mail_stage3a(sf_config_t *cfg) {
    uint8_t clus_seed[192];
    size_t clus_seed_len = build_clusprop_seed(clus_seed, sizeof(clus_seed));

    /* Guarded zero-padded page (64MB NOACCESS before, 4KB RW zeroed, ~64MB NOACCESS after) so Win11 resutils +/-64MB OOB reads stay deterministic across ASLR. */
    BYTE *va_base = (BYTE *)VirtualAlloc(NULL, 128u * 1024u * 1024u, MEM_RESERVE, PAGE_NOACCESS);
    SIZE_T va_off = 64u * 1024u * 1024u;
    if (!va_base) {
        va_base = (BYTE *)VirtualAlloc(NULL, 16u * 1024u * 1024u, MEM_RESERVE, PAGE_NOACCESS);
        va_off = 65536u;
    }
    BYTE *va_page = va_base ? (BYTE *)VirtualAlloc(va_base + va_off, 4096u, MEM_COMMIT, PAGE_READWRITE) : NULL;

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint32_t step = 3000u;
        sf_rng_t rng;
        sf_rng_seed(&rng, (cfg->seed_start + s) ^ 0x3A337703ULL);

        /* 1. Mutated CLUSPROP_LIST binary property lists */
        for (int m = 0; m < 3; m++) {
            uint8_t buf[256];
            memset(buf, 0, sizeof(buf));
            size_t len = clus_seed_len;
            memcpy(buf, clus_seed, len);
            len = sf_mutate_blob(&rng, buf, len, sizeof(buf));
            if (len < sizeof(buf)) memset(buf + len, 0, sizeof(buf) - len);
            BYTE *cbuf = buf;
            if (va_page) {
                memset(va_page, 0, 4096u);
                memcpy(va_page, buf, len);
                cbuf = va_page;
            }

            sf_set_ctx(cfg, "dir_mail", cfg->seed_start + s, ++step, "clusprop_mut");
            if (!g_api.ResUtilVerifyPrivatePropertyList || !g_api.ResUtilFindDwordProperty ||
                !g_api.ResUtilFindSzProperty || !g_api.ResUtilFindBinaryProperty ||
                !g_api.ResUtilFindLongProperty || !g_api.ResUtilVerifyPropertyTable) {
                sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "clusprop_mut", 0, 0, "skip=1");
                continue;
            }
            volatile DWORD exc = 0, rv = 0, rd = 0, rl = 0, rs = 0, rb = 0, rt = 0;
            DWORD dv = 0, bsz = 0;
            LONG lv = 0;
            WCHAR *volatile szp = NULL;
            BYTE *volatile bp = NULL;
            WCHAR *volatile pout_host = NULL;
            SF_TRY {
                WCHAR *lszp = NULL;
                BYTE *lbp = NULL;
                P8_RU_PARAMS pout = { 0, NULL };
                rv = g_api.ResUtilVerifyPrivatePropertyList(cbuf, (DWORD)len);
                rd = g_api.ResUtilFindDwordProperty(cbuf, (DWORD)len, L"Port", &dv);
                rl = g_api.ResUtilFindLongProperty(cbuf, (DWORD)len, L"Port", &lv);
                rs = g_api.ResUtilFindSzProperty(cbuf, (DWORD)len, L"Host", &lszp);
                szp = lszp;
                rb = g_api.ResUtilFindBinaryProperty(cbuf, (DWORD)len, L"Bin", &lbp, &bsz);
                bp = lbp;
                rt = g_api.ResUtilVerifyPropertyTable(K_RU_TBL, NULL, TRUE, cbuf, (DWORD)len, (BYTE *)&pout);
                pout_host = pout.pszHost;
            } SF_CATCH(exc) {
                rv = (DWORD)-1;
                rd = 0; rl = 0; rs = 0; rb = 0; rt = 0;
            } SF_TRY_END;
            if (szp) LocalFree(szp);
            if (bp) LocalFree(bp);
            if (pout_host) LocalFree(pout_host);
            sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "clusprop_mut", (int64_t)rv, 0,
                        "d=%lu,l=%lu,s=%lu,b=%lu,t=%lu,seh=%08lx",
                        (unsigned long)rd, (unsigned long)rl, (unsigned long)rs,
                        (unsigned long)rb, (unsigned long)rt, (unsigned long)exc);
        }

        /* 2. Mutated ADsDecodeBinaryData escaped strings (activeds + adsldpc) */
        {
            uint8_t raw[64];
            memset(raw, 0, sizeof(raw));
            const char eseed[] = "\\00\\01\\7f\\80\\ff\\ab";
            size_t len = sizeof(eseed) - 1;
            memcpy(raw, eseed, len);
            len = sf_mutate_blob(&rng, raw, len, sizeof(raw) - 1);
            WCHAR wenc[80];
            memset(wenc, 0, sizeof(wenc));
            for (size_t i = 0; i < len; i++) wenc[i] = (WCHAR)(raw[i] ? raw[i] : '0');
            wenc[len] = 0;

            sf_set_ctx(cfg, "dir_mail", cfg->seed_start + s, ++step, "ads_dec_mut");
            if (g_api.ADsDecodeBinaryData && g_api.FreeADsMem) {
                BYTE *volatile d1 = NULL;
                BYTE *volatile d2 = NULL;
                volatile ULONG l1 = 0;
                volatile DWORD exc = 0;
                volatile HRESULT h1 = E_FAIL, h2 = E_FAIL;
                SF_TRY {
                    BYTE *ld1 = NULL, *ld2 = NULL;
                    ULONG ll1 = 0, ll2 = 0;
                    h1 = g_api.ADsDecodeBinaryData(wenc, &ld1, &ll1);
                    d1 = ld1; l1 = ll1;
                    if (g_api.LdpcDecodeBinaryData && g_api.LdpcFreeADsMem) {
                        h2 = g_api.LdpcDecodeBinaryData(wenc, &ld2, &ll2);
                        d2 = ld2;
                    }
                } SF_CATCH(exc) { h1 = E_FAIL; } SF_TRY_END;
                uint64_t hd = (SUCCEEDED(h1) && d1) ? sf_hash_bytes(d1, l1) : 0;
                if (d1) g_api.FreeADsMem(d1);
                if (d2) g_api.LdpcFreeADsMem(d2);
                sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "ads_dec_mut", (int64_t)(uint32_t)h1, 0,
                            "h2=%08lx,l1=%lu,hd=%016llx,seh=%08lx",
                            (unsigned long)h2, (unsigned long)l1, (unsigned long long)hd, (unsigned long)exc);
            } else {
                sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "ads_dec_mut", 0, 0, "skip=1");
            }
        }

        /* 3. Mutated ELAPSEDTIME bytes fed to ElapsedTimeString */
        {
            uint8_t raw[8] = { 1, 0, 12, 0, 34, 0, 56, 0 };
            sf_mutate_blob(&rng, raw, sizeof(raw), sizeof(raw));
            P8_ELAPSEDTIME et;
            memcpy(&et, raw, sizeof(et));
            sf_set_ctx(cfg, "dir_mail", cfg->seed_start + s, ++step, "util_et_mut");
            if (g_api.ElapsedTimeString) {
                WCHAR ob[64] = { 0 };
                USHORT n = g_api.ElapsedTimeString(&et, (s & 1u) ? TRUE : FALSE, ob, 64);
                sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "util_et_mut", (int64_t)n, 0,
                            "h=%016llx", (unsigned long long)hash_wstr(ob));
            } else {
                sf_log_step(cfg, "dir_mail", cfg->seed_start + s, step, "util_et_mut", 0, 0, "skip=1");
            }
        }
    }
    if (va_base) VirtualFree(va_base, 0, MEM_RELEASE);
}

static DWORD WINAPI dir_mail_mt_worker(LPVOID arg) {
    p8_mt_ctx_t *c = (p8_mt_ctx_t *)arg;
    sf_rng_t r;
    sf_rng_seed(&r, 0x9300ULL + (uint64_t)c->idx);
    uint8_t clus[192];
    size_t clen = build_clusprop_seed(clus, sizeof(clus));
    const BYTE sys_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };

    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        uint32_t v = sf_rng_u32(&r);
        if (g_api.AllocADsMem && g_api.FreeADsMem) {
            void *p = g_api.AllocADsMem(16u + (v & 63u));
            if (p) g_api.FreeADsMem(p);
        }
        if (g_api.LdpcAllocADsMem && g_api.LdpcFreeADsMem) {
            void *p = g_api.LdpcAllocADsMem(24u);
            if (p) g_api.LdpcFreeADsMem(p);
        }
        if (g_mapi_avail && g_api.MAPIAllocateBuffer && g_api.MAPIFreeBuffer) {
            void *b = NULL;
            if (g_api.MAPIAllocateBuffer(32, &b) == 0 && b) g_api.MAPIFreeBuffer(b);
        }
        if (g_api.ResUtilFindDwordProperty) {
            DWORD dv = 0;
            g_api.ResUtilFindDwordProperty(clus, (DWORD)clen, L"Port", &dv);
        }
        if (g_api.CachedGetUserFromSid && g_api.ElapsedTimeString) {
            WCHAR ub[64] = { 0 };
            ULONG uc = 64;
            g_api.CachedGetUserFromSid(sys_sid, ub, &uc);
            P8_ELAPSEDTIME et = { (USHORT)(v & 7u), 2, 3, 4 };
            g_api.ElapsedTimeString(&et, TRUE, ub, 64);
        }
    }
    return 0;
}

static void dir_mail_stage3b(sf_config_t *cfg) {
    sf_set_ctx(cfg, "dir_mail", 0, 9999, "mt_stress");
    p8_mt_ctx_t ctx[3] = { {0, 0}, {0, 1}, {0, 2} };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, dir_mail_mt_worker, &ctx[i], 0, NULL);
    Sleep(150);
    for (int i = 0; i < 3; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "dir_mail", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    if (!sf_make_temp_dir(g_tmp_dir, MAX_PATH, L"p8r7")) {
        fprintf(stderr, "sf_make_temp_dir failed\n");
        WSACleanup();
        return 1;
    }
    WideCharToMultiByte(CP_ACP, 0, g_tmp_dir, -1, g_tmp_dir_a, MAX_PATH, NULL, NULL);

    sf_veh_begin();
    init_apis();
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HANDLE wd_th = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "net_dhcp")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) net_dhcp_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                net_dhcp_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            net_dhcp_stage3a(&cfg);
            net_dhcp_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "fw_nsi")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) fw_nsi_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                fw_nsi_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            fw_nsi_stage3a(&cfg);
            fw_nsi_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "dir_mail")) {
        g_mapi_client_reg = mapi_has_registered_client();
        if (g_mapi_client_reg && g_api.MAPIInitialize && g_api.MAPIUninitialize) {
            P8_MAPIINIT_0 mi = { 0, 0x00010008u /* MAPI_NT_SERVICE | MAPI_NO_COINIT */ };
            g_mapi_init_hr = g_api.MAPIInitialize(&mi);
            g_mapi_avail = SUCCEEDED(g_mapi_init_hr) ? 1 : 0;
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) dir_mail_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                dir_mail_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            dir_mail_stage3a(&cfg);
            dir_mail_stage3b(&cfg);
        }
        if (g_mapi_avail && g_api.MAPIUninitialize) {
            g_api.MAPIUninitialize();
            g_mapi_avail = 0;
        }
    }

    sf_watchdog_stop(wd_th);
    sf_veh_end();
    if (SUCCEEDED(co_hr)) CoUninitialize();
    sf_rm_tree(g_tmp_dir);
    WSACleanup();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R7_FUZZ_NET_DIR_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R7_FUZZ_NET_DIR_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}

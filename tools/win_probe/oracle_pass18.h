/*
 * oracle_pass18.h: Oracle Pass 18 — Deep Winsock, IP Helper, COM/OLE, RPC & WMI/WQL
 *   p18.net.*    SO_REUSEADDR vs SO_EXCLUSIVEADDRUSE, SIO_UDP_CONNRESET, WSASendMsg/WSARecvMsg
 *                + IP_PKTINFO/IPV6_PKTINFO + MSG_TRUNC, TransmitFile, WSADuplicateSocketW,
 *                WSAAddressToStringW/WSAStringToAddressW, SO_LINGER RST vs graceful EOF
 *   p18.iphlp.*  GetExtendedTcpTable/UdpTable, GetIfTable2/GetIfEntry2/ConvertInterface*,
 *                GetBestRoute/2, GetBestInterfaceEx, GetIpForwardTable2, Tcp/UdpStatisticsEx,
 *                NotifyIpInterfaceChange + CancelMibChangeNotify2
 *   p18.com.*    CoRegisterClassObject/Revoke/GetClassObject, IMallocSpy, CreateDispTypeInfo +
 *                DispGetIDsOfNames/DispInvoke, File/Item/Anti Monikers + ROT, IPropertySetStorage/
 *                IPropertyStorage, PropVariant, propsys, CoTaskMem, CreateStreamOnHGlobal
 *   p18.rpc.*    RpcStringBindingCompose/Parse/From/To/Copy/Free, Uuid*, NDR Pickling (Mes*),
 *                I_RpcExceptionFilter
 *   p18.wmi.*    ExecQuery (Win32_OperatingSystem/Process/ComputerSystem/Processor/LogicalDisk),
 *                WQL operators & errors, GetObject, IEnumWbemClassObject Next/Reset/EOF
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass18_all()
 */

#define P18_MISSING  0xDEADFEEDu
#define P18_N(a)     (sizeof(a) / sizeof((a)[0]))
#define P18_VTBL(p)  (*(void ***)(p))
#define P18_REL(p)   do { if (p) { ((ULONG (WINAPI *)(void *))P18_VTBL(p)[2])(p); (p) = NULL; } } while (0)

#ifdef _MSC_VER
#define P18_NOINLINE __declspec(noinline)
#else
#define P18_NOINLINE __attribute__((noinline))
#endif

/* ================================================================== Shared ABI Structs */

typedef uintptr_t P18_SOCKET;
#define P18_INVALID_SOCKET ((P18_SOCKET)(~(P18_SOCKET)0))

typedef struct {
    ULONG len;
    char *buf;
} P18_WSABUF;

typedef struct {
    unsigned short sin_family;
    unsigned short sin_port;
    uint32_t       sin_addr;
    char           sin_zero[8];
} P18_SOCKADDR_IN;

typedef struct {
    unsigned short sin6_family;
    unsigned short sin6_port;
    uint32_t       sin6_flowinfo;
    unsigned char  sin6_addr[16];
    uint32_t       sin6_scope_id;
} P18_SOCKADDR_IN6;

typedef union {
    P18_SOCKADDR_IN  Ipv4;
    P18_SOCKADDR_IN6 Ipv6;
    unsigned short   si_family;
} P18_SOCKADDR_INET;

typedef struct {
    void      *name;
    int        namelen;
    P18_WSABUF *lpBuffers;
    DWORD      dwBufferCount;
    P18_WSABUF Control;
    DWORD      dwFlags;
} P18_WSAMSG;

typedef struct {
    SIZE_T cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
} P18_WSACMSGHDR;

typedef struct {
    uint32_t ipi_addr;
    uint32_t ipi_ifindex;
} P18_IN_PKTINFO;

typedef struct {
    unsigned char ipi6_addr[16];
    uint32_t      ipi6_ifindex;
} P18_IN6_PKTINFO;

typedef struct {
    void *Head;
    DWORD HeadLength;
    void *Tail;
    DWORD TailLength;
} P18_TRANSMIT_FILE_BUFFERS;

typedef struct {
    int   ChainLen;
    DWORD ChainEntries[7];
} P18_WSAPROTOCOLCHAIN;

typedef struct {
    DWORD                dwServiceFlags1;
    DWORD                dwServiceFlags2;
    DWORD                dwServiceFlags3;
    DWORD                dwServiceFlags4;
    DWORD                dwProviderFlags;
    GUID                 ProviderId;
    DWORD                dwCatalogEntryId;
    P18_WSAPROTOCOLCHAIN ProtocolChain;
    int                  iVersion;
    int                  iAddressFamily;
    int                  iMaxSockAddr;
    int                  iMinSockAddr;
    int                  iSocketType;
    int                  iProtocol;
    int                  iProtocolMaxOffset;
    int                  iNetworkByteOrder;
    int                  iSecurityScheme;
    DWORD                dwMessageSize;
    DWORD                dwProviderReserved;
    WCHAR                szProtocol[256];
} P18_WSAPROTOCOL_INFOW;

typedef struct {
    unsigned short l_onoff;
    unsigned short l_linger;
} P18_LINGER;

typedef struct {
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
    DWORD dwOwningPid;
} P18_MIB_TCPROW_OWNER_PID;

typedef struct {
    DWORD                    dwNumEntries;
    P18_MIB_TCPROW_OWNER_PID table[1];
} P18_MIB_TCPTABLE_OWNER_PID;

typedef struct {
    unsigned char ucLocalAddr[16];
    DWORD         dwLocalScopeId;
    DWORD         dwLocalPort;
    unsigned char ucRemoteAddr[16];
    DWORD         dwRemoteScopeId;
    DWORD         dwRemotePort;
    DWORD         dwState;
    DWORD         dwOwningPid;
} P18_MIB_TCP6ROW_OWNER_PID;

typedef struct {
    DWORD                     dwNumEntries;
    P18_MIB_TCP6ROW_OWNER_PID table[1];
} P18_MIB_TCP6TABLE_OWNER_PID;

typedef struct {
    DWORD         dwState;
    DWORD         dwLocalAddr;
    DWORD         dwLocalPort;
    DWORD         dwRemoteAddr;
    DWORD         dwRemotePort;
    DWORD         dwOwningPid;
    LARGE_INTEGER liCreateTimestamp;
    ULONGLONG     OwningModuleInfo[16];
} P18_MIB_TCPROW_OWNER_MODULE;

typedef struct {
    DWORD                       dwNumEntries;
    P18_MIB_TCPROW_OWNER_MODULE table[1];
} P18_MIB_TCPTABLE_OWNER_MODULE;

typedef struct {
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwOwningPid;
} P18_MIB_UDPROW_OWNER_PID;

typedef struct {
    DWORD                    dwNumEntries;
    P18_MIB_UDPROW_OWNER_PID table[1];
} P18_MIB_UDPTABLE_OWNER_PID;

typedef struct {
    unsigned char ucLocalAddr[16];
    DWORD         dwLocalScopeId;
    DWORD         dwLocalPort;
    DWORD         dwOwningPid;
} P18_MIB_UDP6ROW_OWNER_PID;

typedef struct {
    DWORD                     dwNumEntries;
    P18_MIB_UDP6ROW_OWNER_PID table[1];
} P18_MIB_UDP6TABLE_OWNER_PID;

typedef struct {
    ULONGLONG     InterfaceLuid;
    ULONG         InterfaceIndex;
    GUID          InterfaceGuid;
    WCHAR         Alias[257];
    WCHAR         Description[257];
    ULONG         PhysicalAddressLength;
    unsigned char PhysicalAddress[32];
    unsigned char PermanentPhysicalAddress[32];
    ULONG         Mtu;
    ULONG         Type;
    ULONG         TunnelType;
    ULONG         MediaType;
    ULONG         PhysicalMediumType;
    ULONG         AccessType;
    ULONG         DirectionType;
    unsigned char InterfaceAndOperStatusFlags;
    ULONG         OperStatus;
    ULONG         AdminStatus;
    ULONG         MediaConnectState;
    GUID          NetworkGuid;
    ULONG         ConnectionType;
    ULONGLONG     TransmitLinkSpeed;
    ULONGLONG     ReceiveLinkSpeed;
    ULONGLONG     InOctets;
    ULONGLONG     InUcastPkts;
    ULONGLONG     InNUcastPkts;
    ULONGLONG     InDiscards;
    ULONGLONG     InErrors;
    ULONGLONG     InUnknownProtos;
    ULONGLONG     InUcastOctets;
    ULONGLONG     InMulticastOctets;
    ULONGLONG     InBroadcastOctets;
    ULONGLONG     OutOctets;
    ULONGLONG     OutUcastPkts;
    ULONGLONG     OutNUcastPkts;
    ULONGLONG     OutDiscards;
    ULONGLONG     OutErrors;
    ULONGLONG     OutUcastOctets;
    ULONGLONG     OutMulticastOctets;
    ULONGLONG     OutBroadcastOctets;
    ULONGLONG     OutQLen;
} P18_MIB_IF_ROW2;

typedef struct {
    ULONG           NumEntries;
    P18_MIB_IF_ROW2 Table[1];
} P18_MIB_IF_TABLE2;

typedef struct {
    DWORD dwForwardDest;
    DWORD dwForwardMask;
    DWORD dwForwardPolicy;
    DWORD dwForwardNextHop;
    DWORD dwForwardIfIndex;
    DWORD dwForwardType;
    DWORD dwForwardProto;
    DWORD dwForwardAge;
    DWORD dwForwardNextHopAS;
    DWORD dwForwardMetric1;
    DWORD dwForwardMetric2;
    DWORD dwForwardMetric3;
    DWORD dwForwardMetric4;
    DWORD dwForwardMetric5;
} P18_MIB_IPFORWARDROW;

typedef struct {
    P18_SOCKADDR_INET Prefix;
    unsigned char     PrefixLength;
} P18_IP_ADDRESS_PREFIX;

typedef struct {
    ULONGLONG             InterfaceLuid;
    ULONG                 InterfaceIndex;
    P18_IP_ADDRESS_PREFIX DestinationPrefix;
    P18_SOCKADDR_INET     NextHop;
    unsigned char         SitePrefixLength;
    ULONG                 ValidLifetime;
    ULONG                 PreferredLifetime;
    ULONG                 Metric;
    ULONG                 Protocol;
    unsigned char         Loopback;
    unsigned char         AutoconfigureAddress;
    unsigned char         Publish;
    unsigned char         Immortal;
    ULONG                 Age;
    ULONG                 Origin;
} P18_MIB_IPFORWARD_ROW2;

typedef struct {
    ULONG                  NumEntries;
    P18_MIB_IPFORWARD_ROW2 Table[1];
} P18_MIB_IPFORWARD_TABLE2;

typedef struct {
    DWORD dwRtoAlgorithm;
    DWORD dwRtoMin;
    DWORD dwRtoMax;
    DWORD dwMaxConn;
    DWORD dwActiveOpens;
    DWORD dwPassiveOpens;
    DWORD dwAttemptFails;
    DWORD dwEstabResets;
    DWORD dwCurrEstab;
    DWORD dwInSegs;
    DWORD dwOutSegs;
    DWORD dwRetransSegs;
    DWORD dwInErrs;
    DWORD dwOutRsts;
    DWORD dwNumConns;
} P18_MIB_TCPSTATS;

typedef struct {
    DWORD dwInDatagrams;
    DWORD dwNoPorts;
    DWORD dwInErrors;
    DWORD dwOutDatagrams;
    DWORD dwNumAddrs;
} P18_MIB_UDPSTATS;

/* COM / OLE / Automation / Property Storage structs */

typedef struct {
    unsigned short vt;
    unsigned short wReserved1;
    unsigned short wReserved2;
    unsigned short wReserved3;
    union {
        LONG          lVal;
        ULONG         ulVal;
        SHORT         iVal;
        SHORT         boolVal;
        LONGLONG      llVal;
        ULONGLONG     ullVal;
        WCHAR        *bstrVal;
        WCHAR        *pwszVal;
        FILETIME      filetime;
        void         *pvVal;
        struct { ULONG cbSize; unsigned char *pBlobData; } blob;
        struct { ULONG cElems; ULONG *pElems; } caul;
        struct { void *p1; void *p2; } pad;
    } u;
} P18_VARIANT; /* Matches both VARIANT and PROPVARIANT layout on x86 (16B) and x64 (24B) */

typedef struct {
    WCHAR         *szName;
    unsigned short vt;
} P18_PARAMDATA;

typedef struct {
    WCHAR         *szName;
    P18_PARAMDATA *ppdata;
    LONG           dispid;
    UINT           iMeth;
    int            cc;
    UINT           cArgs;
    WORD           wFlags;
    unsigned short vtReturn;
} P18_METHODDATA;

typedef struct {
    P18_METHODDATA *pmethdata;
    UINT            cMembers;
} P18_INTERFACEDATA;

typedef struct {
    P18_VARIANT *rgvarg;
    LONG        *rgdispidNamedArgs;
    UINT         cArgs;
    UINT         cNamedArgs;
} P18_DISPPARAMS;

typedef struct {
    WORD      wCode;
    WORD      wReserved;
    WCHAR    *bstrSource;
    WCHAR    *bstrDescription;
    WCHAR    *bstrHelpFile;
    DWORD     dwHelpContext;
    void     *pvReserved;
    void     *pfnDeferredFillIn;
    HRESULT   scode;
} P18_EXCEPINFO;

typedef struct {
    ULONG ulKind;
    union {
        ULONG  propid;
        WCHAR *lpwstr;
    } u;
} P18_PROPSPEC;

typedef struct {
    GUID  fmtid;
    DWORD pid;
} P18_PROPERTYKEY;

typedef struct {
    WCHAR         *pwcsName;
    DWORD          type;
    ULARGE_INTEGER cbSize;
    FILETIME       mtime;
    FILETIME       ctime;
    FILETIME       atime;
    DWORD          grfMode;
    DWORD          grfLocksSupported;
    GUID           clsid;
    DWORD          grfStateBits;
    DWORD          reserved;
} P18_STATSTG;

/* Shared GUIDs */
static const GUID P18_IID_IUnknown            = { 0x00000000, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID P18_IID_IClassFactory       = { 0x00000001, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID P18_IID_IMallocSpy          = { 0x0000001d, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID P18_IID_IPropertySetStorage = { 0x0000013a, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID P18_FMTID_SummaryInfo       = { 0xf29f85e0, 0x4ff9, 0x1068, {0xab,0x91,0x08,0x00,0x2b,0x27,0xb3,0xd9} };
static const GUID P18_FMTID_UserDefined       = { 0xd5cdd505, 0x2e9c, 0x101b, {0x93,0x97,0x08,0x00,0x2b,0x2c,0xf9,0xae} };
static const GUID P18_CLSID_WbemLocator       = { 0x4590f811, 0x1d3a, 0x11d0, {0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
static const GUID P18_IID_IWbemLocator        = { 0xdc12a687, 0x737f, 0x11cf, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
static const GUID P18_CLSID_TestMulti         = { 0x7a18c001, 0x4b2d, 0x4e9f, {0x91,0x23,0x45,0x67,0x89,0xab,0xcd,0x01} };
static const GUID P18_CLSID_TestSingle        = { 0x7a18c002, 0x4b2d, 0x4e9f, {0x91,0x23,0x45,0x67,0x89,0xab,0xcd,0x02} };

static int p18_guid_eq(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof(GUID)) == 0;
}

static int p18_is_v6_loopback(const unsigned char a[16])
{
    static const unsigned char lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return memcmp(a, lo, 16) == 0;
}

static int p18_sign(int v)
{
    return (v > 0) ? 1 : ((v < 0) ? -1 : 0);
}

/* ================================================================== 1. p18.net.* */

typedef int        (WINAPI *fn_p18_WSAStartup)(WORD, void *);
typedef int        (WINAPI *fn_p18_WSACleanup)(void);
typedef int        (WINAPI *fn_p18_WSAGetLastError)(void);
typedef P18_SOCKET (WINAPI *fn_p18_WSASocketW)(int, int, int, void *, DWORD, DWORD);
typedef int        (WINAPI *fn_p18_bind)(P18_SOCKET, const void *, int);
typedef int        (WINAPI *fn_p18_listen)(P18_SOCKET, int);
typedef P18_SOCKET (WINAPI *fn_p18_accept)(P18_SOCKET, void *, int *);
typedef int        (WINAPI *fn_p18_connect)(P18_SOCKET, const void *, int);
typedef int        (WINAPI *fn_p18_getsockname)(P18_SOCKET, void *, int *);
typedef int        (WINAPI *fn_p18_setsockopt)(P18_SOCKET, int, int, const char *, int);
typedef int        (WINAPI *fn_p18_getsockopt)(P18_SOCKET, int, int, char *, int *);
typedef int        (WINAPI *fn_p18_send)(P18_SOCKET, const char *, int, int);
typedef int        (WINAPI *fn_p18_recv)(P18_SOCKET, char *, int, int);
typedef int        (WINAPI *fn_p18_sendto)(P18_SOCKET, const char *, int, int, const void *, int);
typedef int        (WINAPI *fn_p18_recvfrom)(P18_SOCKET, char *, int, int, void *, int *);
typedef int        (WINAPI *fn_p18_WSAIoctl)(P18_SOCKET, DWORD, void *, DWORD, void *, DWORD, DWORD *, OVERLAPPED *, void *);
typedef int        (WINAPI *fn_p18_shutdown)(P18_SOCKET, int);
typedef int        (WINAPI *fn_p18_closesocket)(P18_SOCKET);
typedef uint16_t   (WINAPI *fn_p18_htons)(uint16_t);
typedef uint32_t   (WINAPI *fn_p18_htonl)(uint32_t);
typedef int        (WINAPI *fn_p18_WSARecvMsg)(P18_SOCKET, P18_WSAMSG *, DWORD *, OVERLAPPED *, void *);
typedef int        (WINAPI *fn_p18_WSASendMsg)(P18_SOCKET, P18_WSAMSG *, DWORD, DWORD *, OVERLAPPED *, void *);
typedef BOOL       (WINAPI *fn_p18_TransmitFile)(P18_SOCKET, HANDLE, DWORD, DWORD, OVERLAPPED *, P18_TRANSMIT_FILE_BUFFERS *, DWORD);
typedef int        (WINAPI *fn_p18_WSADuplicateSocketW)(P18_SOCKET, DWORD, P18_WSAPROTOCOL_INFOW *);
typedef int        (WINAPI *fn_p18_WSAAddressToStringW)(void *, DWORD, void *, WCHAR *, DWORD *);
typedef int        (WINAPI *fn_p18_WSAStringToAddressW)(WCHAR *, int, void *, void *, int *);

typedef struct {
    fn_p18_recv pRecv;
    P18_SOCKET  sock;
    char       *buf;
    int         cap;
    int         total;
} P18_RECV_ARG;

static DWORD WINAPI p18_recv_all_thread(void *param)
{
    P18_RECV_ARG *a = (P18_RECV_ARG *)param;
    a->total = 0;
    while (a->total < a->cap) {
        int r = a->pRecv(a->sock, a->buf + a->total, a->cap - a->total, 0);
        if (r <= 0) break;
        a->total += r;
    }
    return 0;
}

static int p18_make_tcp_pair(fn_p18_WSASocketW pSock, fn_p18_bind pBind, fn_p18_listen pListen,
                             fn_p18_accept pAccept, fn_p18_connect pConnect, fn_p18_getsockname pGSN,
                             fn_p18_setsockopt pSSO, fn_p18_closesocket pClose, fn_p18_htonl pHtonl,
                             P18_SOCKET *out_srv, P18_SOCKET *out_cli)
{
    *out_srv = P18_INVALID_SOCKET;
    *out_cli = P18_INVALID_SOCKET;
    P18_SOCKET ls = pSock(2, 1, 6, NULL, 0, 1);
    if (ls == P18_INVALID_SOCKET) return 0;
    P18_SOCKADDR_IN sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_addr = pHtonl(0x7F000001u);
    int slen = (int)sizeof(sa);
    if (pBind(ls, &sa, sizeof(sa)) != 0 || pGSN(ls, &sa, &slen) != 0 || pListen(ls, 2) != 0) {
        pClose(ls);
        return 0;
    }
    P18_SOCKET cli = pSock(2, 1, 6, NULL, 0, 1);
    if (cli == P18_INVALID_SOCKET) { pClose(ls); return 0; }
    DWORD tmo = 1500;
    pSSO(cli, 0xFFFF, 0x1006, (const char *)&tmo, sizeof(tmo));
    pSSO(cli, 0xFFFF, 0x1005, (const char *)&tmo, sizeof(tmo));
    if (pConnect(cli, &sa, sizeof(sa)) != 0) { pClose(cli); pClose(ls); return 0; }
    P18_SOCKET srv = pAccept(ls, NULL, NULL);
    pClose(ls);
    if (srv == P18_INVALID_SOCKET) { pClose(cli); return 0; }
    pSSO(srv, 0xFFFF, 0x1006, (const char *)&tmo, sizeof(tmo));
    pSSO(srv, 0xFFFF, 0x1005, (const char *)&tmo, sizeof(tmo));
    *out_srv = srv;
    *out_cli = cli;
    return 1;
}

static P18_NOINLINE void p18_net_deep(void)
{
    fn_p18_WSAStartup          pStart   = (fn_p18_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_p18_WSACleanup          pClean   = (fn_p18_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_p18_WSAGetLastError     pWsaGle  = (fn_p18_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
    fn_p18_WSASocketW          pSock    = (fn_p18_WSASocketW)gpa("ws2_32.dll", "WSASocketW");
    fn_p18_bind                pBind    = (fn_p18_bind)gpa("ws2_32.dll", "bind");
    fn_p18_listen              pListen  = (fn_p18_listen)gpa("ws2_32.dll", "listen");
    fn_p18_accept              pAccept  = (fn_p18_accept)gpa("ws2_32.dll", "accept");
    fn_p18_connect             pConnect = (fn_p18_connect)gpa("ws2_32.dll", "connect");
    fn_p18_getsockname         pGSN     = (fn_p18_getsockname)gpa("ws2_32.dll", "getsockname");
    fn_p18_setsockopt          pSSO     = (fn_p18_setsockopt)gpa("ws2_32.dll", "setsockopt");
    fn_p18_getsockopt          pGSO     = (fn_p18_getsockopt)gpa("ws2_32.dll", "getsockopt");
    fn_p18_send                pSend    = (fn_p18_send)gpa("ws2_32.dll", "send");
    fn_p18_recv                pRecv    = (fn_p18_recv)gpa("ws2_32.dll", "recv");
    fn_p18_sendto              pSendTo  = (fn_p18_sendto)gpa("ws2_32.dll", "sendto");
    fn_p18_recvfrom            pRecvFrm = (fn_p18_recvfrom)gpa("ws2_32.dll", "recvfrom");
    fn_p18_WSAIoctl            pIoctl   = (fn_p18_WSAIoctl)gpa("ws2_32.dll", "WSAIoctl");
    fn_p18_shutdown            pShut    = (fn_p18_shutdown)gpa("ws2_32.dll", "shutdown");
    fn_p18_closesocket         pClose   = (fn_p18_closesocket)gpa("ws2_32.dll", "closesocket");
    fn_p18_htons               pHtons   = (fn_p18_htons)gpa("ws2_32.dll", "htons");
    fn_p18_htonl               pHtonl   = (fn_p18_htonl)gpa("ws2_32.dll", "htonl");
    fn_p18_WSADuplicateSocketW pDupSock = (fn_p18_WSADuplicateSocketW)gpa("ws2_32.dll", "WSADuplicateSocketW");
    fn_p18_WSAAddressToStringW pAddrStr = (fn_p18_WSAAddressToStringW)gpa("ws2_32.dll", "WSAAddressToStringW");
    fn_p18_WSAStringToAddressW pStrAddr = (fn_p18_WSAStringToAddressW)gpa("ws2_32.dll", "WSAStringToAddressW");

    unsigned char wsadata[512];
    int wsa_ok = (pStart && pStart(0x0202, wsadata) == 0);
    int core_ok = (wsa_ok && pSock && pBind && pListen && pAccept && pConnect &&
                   pGSN && pSSO && pGSO && pSend && pRecv && pSendTo && pRecvFrm &&
                   pIoctl && pShut && pClose && pHtons && pHtonl && pWsaGle);

    const int SOL_SOCK_V = 0xFFFF;
    const int OPT_REUSE  = 0x0004;         /* SO_REUSEADDR */
    const int OPT_EXCL   = ~0x0004;        /* SO_EXCLUSIVEADDRUSE (-5) */
    const int OPT_LINGER = 0x0080;         /* SO_LINGER */
    const int OPT_DONTLG = ~0x0080;        /* SO_DONTLINGER */
    const DWORD SIO_GET_EXT   = 0xC8000006u; /* SIO_GET_EXTENSION_FUNCTION_POINTER */
    const DWORD SIO_UDP_RST   = 0x9800000Cu; /* SIO_UDP_CONNRESET */

    /* ---- 1A. SO_REUSEADDR vs SO_EXCLUSIVEADDRUSE matrix (14 probes) ---- */
    PROBE_BEGIN("p18.net.reuse.excl_after_reuse");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int one = 1;
            int r1 = pSSO(s, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r2 = pSSO(s, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.reuse_after_excl");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int one = 1;
            int r1 = pSSO(s, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r2 = pSSO(s, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.getsockopt_reuse_default");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int v = -1, vl = sizeof(v);
            int r = pGSO(s, SOL_SOCK_V, OPT_REUSE, (char *)&v, &vl);
            _ret = (r == 0 && v == 0) ? 1 : 0;
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.getsockopt_excl_default");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int v = -1, vl = sizeof(v);
            int r = pGSO(s, SOL_SOCK_V, OPT_EXCL, (char *)&v, &vl);
            _ret = (r == 0 && v == 0) ? 1 : 0;
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.getsockopt_excl_set");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int one = 1, v = 0, vl = sizeof(v);
            int r1 = pSSO(s, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r2 = pGSO(s, SOL_SOCK_V, OPT_EXCL, (char *)&v, &vl);
            _ret = (r1 == 0 && r2 == 0 && v != 0) ? 1 : 0;
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.tcp_default_conflict");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s1 = pSock(2, 1, 6, NULL, 0, 1), s2 = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa);
            int r1 = pBind(s1, &sa, sizeof(sa));
            pGSN(s1, &sa, &slen);
            int r2 = pBind(s2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s2); pClose(s1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.tcp_reuse_bind_over_default");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s1 = pSock(2, 1, 6, NULL, 0, 1), s2 = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            int r1 = pBind(s1, &sa, sizeof(sa));
            pGSN(s1, &sa, &slen);
            pSSO(s2, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r2 = pBind(s2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s2); pClose(s1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.tcp_excl_blocks_reuse");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s1 = pSock(2, 1, 6, NULL, 0, 1), s2 = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            pSSO(s1, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r1 = pBind(s1, &sa, sizeof(sa));
            pGSN(s1, &sa, &slen);
            pSSO(s2, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r2 = pBind(s2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s2); pClose(s1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.tcp_excl_blocks_default");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s1 = pSock(2, 1, 6, NULL, 0, 1), s2 = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            pSSO(s1, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r1 = pBind(s1, &sa, sizeof(sa));
            pGSN(s1, &sa, &slen);
            int r2 = pBind(s2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s2); pClose(s1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.tcp_excl_blocks_excl");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s1 = pSock(2, 1, 6, NULL, 0, 1), s2 = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            pSSO(s1, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r1 = pBind(s1, &sa, sizeof(sa));
            pGSN(s1, &sa, &slen);
            pSSO(s2, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r2 = pBind(s2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s2); pClose(s1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.udp_default_conflict");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET u1 = pSock(2, 2, 17, NULL, 0, 1), u2 = pSock(2, 2, 17, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa);
            int r1 = pBind(u1, &sa, sizeof(sa));
            pGSN(u1, &sa, &slen);
            int r2 = pBind(u2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(u2); pClose(u1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.udp_reuse_both_ok");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET u1 = pSock(2, 2, 17, NULL, 0, 1), u2 = pSock(2, 2, 17, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            pSSO(u1, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r1 = pBind(u1, &sa, sizeof(sa));
            pGSN(u1, &sa, &slen);
            pSSO(u2, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r2 = pBind(u2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(u2); pClose(u1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.udp_excl_blocks_reuse");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET u1 = pSock(2, 2, 17, NULL, 0, 1), u2 = pSock(2, 2, 17, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(sa), one = 1;
            pSSO(u1, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int r1 = pBind(u1, &sa, sizeof(sa));
            pGSN(u1, &sa, &slen);
            pSSO(u2, SOL_SOCK_V, OPT_REUSE, (const char *)&one, sizeof(one));
            int r2 = pBind(u2, &sa, sizeof(sa));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(u2); pClose(u1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.reuse.excl_after_bind");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            int r1 = pBind(s, &sa, sizeof(sa));
            int one = 1;
            int r2 = pSSO(s, SOL_SOCK_V, OPT_EXCL, (const char *)&one, sizeof(one));
            int e2 = (r2 < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "r1=%d wsa=%d", r1, e2);
            pClose(s);
        }
    PROBE_END();

    /* ---- 1B. SIO_UDP_CONNRESET (5 probes) ---- */
    {
        P18_SOCKADDR_IN closed_dst;
        memset(&closed_dst, 0, sizeof(closed_dst));
        P18_SOCKET uc = P18_INVALID_SOCKET;
        if (core_ok) {
            P18_SOCKET tmp = pSock(2, 2, 17, NULL, 0, 1);
            closed_dst.sin_family = 2;
            closed_dst.sin_addr = pHtonl(0x7F000001u);
            int slen = (int)sizeof(closed_dst);
            if (tmp != P18_INVALID_SOCKET && pBind(tmp, &closed_dst, sizeof(closed_dst)) == 0)
                pGSN(tmp, &closed_dst, &slen);
            if (tmp != P18_INVALID_SOCKET) pClose(tmp);

            uc = pSock(2, 2, 17, NULL, 0, 1);
            if (uc != P18_INVALID_SOCKET) {
                DWORD tmo = 250;
                pSSO(uc, SOL_SOCK_V, 0x1006, (const char *)&tmo, sizeof(tmo));
            }
        }

        PROBE_BEGIN("p18.net.udp.connreset_default_recvfrom");
            if (!core_ok || uc == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                pSendTo(uc, "ping", 4, 0, &closed_dst, sizeof(closed_dst));
                Sleep(20);
                char b[16]; P18_SOCKADDR_IN from; int flen = (int)sizeof(from);
                int r = pRecvFrm(uc, b, sizeof(b), 0, &from, &flen);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.udp.connreset_disable_ioctl");
            if (!core_ok || uc == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                BOOL off = FALSE; DWORD cb = 0;
                int r = pIoctl(uc, SIO_UDP_RST, &off, sizeof(off), NULL, 0, &cb, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.udp.connreset_disabled_recvfrom");
            if (!core_ok || uc == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                pSendTo(uc, "ping", 4, 0, &closed_dst, sizeof(closed_dst));
                Sleep(20);
                char b[16]; P18_SOCKADDR_IN from; int flen = (int)sizeof(from);
                int r = pRecvFrm(uc, b, sizeof(b), 0, &from, &flen);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.udp.connreset_reenable_ioctl");
            if (!core_ok || uc == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                BOOL on = TRUE; DWORD cb = 0;
                int r = pIoctl(uc, SIO_UDP_RST, &on, sizeof(on), NULL, 0, &cb, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.udp.connreset_small_inbuf");
            if (!core_ok || uc == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                unsigned char b = 0; DWORD cb = 0;
                int r = pIoctl(uc, SIO_UDP_RST, &b, 1, NULL, 0, &cb, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        if (uc != P18_INVALID_SOCKET) pClose(uc);
    }

    /* ---- 1C. WSASendMsg / WSARecvMsg + IP_PKTINFO / IPV6_PKTINFO + MSG_TRUNC (14 probes) ---- */
    {
        static const GUID guid_recvmsg = {0xf689d7c8,0x6f1f,0x436b,{0x8a,0x53,0xe5,0x4f,0xe3,0x51,0xc3,0x22}};
        static const GUID guid_sendmsg = {0xa441e712,0x754f,0x43ca,{0x84,0xa7,0x0d,0xee,0x44,0xcf,0x60,0x6d}};
        fn_p18_WSARecvMsg volatile pRecvMsg = NULL;
        fn_p18_WSASendMsg volatile pSendMsg = NULL;
        P18_SOCKET ur4 = P18_INVALID_SOCKET, us4 = P18_INVALID_SOCKET;
        P18_SOCKADDR_IN dst4; memset(&dst4, 0, sizeof(dst4));
        if (core_ok) {
            ur4 = pSock(2, 2, 17, NULL, 0, 1);
            us4 = pSock(2, 2, 17, NULL, 0, 1);
            if (ur4 != P18_INVALID_SOCKET) {
                DWORD tmo = 1000;
                pSSO(ur4, SOL_SOCK_V, 0x1006, (const char *)&tmo, sizeof(tmo));
                dst4.sin_family = 2;
                dst4.sin_addr = pHtonl(0x7F000001u);
                int slen = (int)sizeof(dst4);
                if (pBind(ur4, &dst4, sizeof(dst4)) == 0) pGSN(ur4, &dst4, &slen);
            }
        }

        PROBE_BEGIN("p18.net.msg.get_wsarecvmsg_ext");
            if (!core_ok || ur4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                fn_p18_WSARecvMsg fn = NULL; DWORD cb = 0;
                int r = pIoctl(ur4, SIO_GET_EXT, (void *)&guid_recvmsg, sizeof(guid_recvmsg),
                               &fn, sizeof(fn), &cb, NULL, NULL);
                pRecvMsg = fn;
                _ret = (r == 0 && fn != NULL) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.get_wsasendmsg_ext");
            if (!core_ok || us4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                fn_p18_WSASendMsg fn = NULL; DWORD cb = 0;
                int r = pIoctl(us4, SIO_GET_EXT, (void *)&guid_sendmsg, sizeof(guid_sendmsg),
                               &fn, sizeof(fn), &cb, NULL, NULL);
                pSendMsg = fn;
                _ret = (r == 0 && fn != NULL) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.setsockopt_ip_pktinfo");
            if (!core_ok || ur4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                int one = 1;
                int r = pSSO(ur4, 0 /* IPPROTO_IP */, 19 /* IP_PKTINFO */, (const char *)&one, sizeof(one));
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.getsockopt_ip_pktinfo");
            if (!core_ok || ur4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                int v = 0, vl = sizeof(v);
                int r = pGSO(ur4, 0, 19, (char *)&v, &vl);
                _ret = (r == 0 && v != 0) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v4_sendmsg_basic");
            fn_p18_WSASendMsg sm = pSendMsg;
            if (!sm || us4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                char payload[13] = "PKTINFO_V4OK";
                P18_WSABUF wb; wb.buf = payload; wb.len = 12;
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &dst4; msg.namelen = (int)sizeof(dst4);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                DWORD sent = 0;
                int r = sm(us4, &msg, 0, &sent, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "sent=%lu wsa=%d", (unsigned long)sent, e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v4_recvmsg_pktinfo");
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!rm || ur4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                char rbuf[64]; memset(rbuf, 0, sizeof(rbuf));
                unsigned char cbuf[128]; memset(cbuf, 0, sizeof(cbuf));
                P18_SOCKADDR_IN from; memset(&from, 0, sizeof(from));
                P18_WSABUF wb; wb.buf = rbuf; wb.len = sizeof(rbuf);
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &from; msg.namelen = (int)sizeof(from);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                msg.Control.buf = (char *)cbuf; msg.Control.len = sizeof(cbuf);
                DWORD recvd = 0;
                int r = rm(ur4, &msg, &recvd, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                int cfound = 0, dst_lo = 0, if_nz = 0;
                if (r == 0 && msg.Control.len >= sizeof(P18_WSACMSGHDR)) {
                    P18_WSACMSGHDR *ch = (P18_WSACMSGHDR *)msg.Control.buf;
                    if (ch->cmsg_level == 0 && ch->cmsg_type == 19 &&
                        ch->cmsg_len >= sizeof(P18_WSACMSGHDR) + sizeof(P18_IN_PKTINFO)) {
                        P18_IN_PKTINFO pi;
                        memcpy(&pi, (unsigned char *)ch + sizeof(P18_WSACMSGHDR), sizeof(pi));
                        cfound = 1;
                        dst_lo = (pi.ipi_addr == pHtonl(0x7F000001u)) ? 1 : 0;
                        if_nz = (pi.ipi_ifindex != 0) ? 1 : 0;
                    }
                }
                int data_ok = (r == 0 && recvd == 12 && memcmp(rbuf, "PKTINFO_V4OK", 12) == 0);
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "ok=%d c=%d lo=%d if=%d wsa=%d",
                         data_ok, cfound, dst_lo, if_nz, e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v4_recvmsg_trunc");
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!rm || ur4 == P18_INVALID_SOCKET || us4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                const char big[33] = "0123456789ABCDEF0123456789ABCDEF";
                pSendTo(us4, big, 32, 0, &dst4, sizeof(dst4));
                char small[8]; memset(small, 0, sizeof(small));
                unsigned char cbuf[128];
                P18_SOCKADDR_IN from;
                P18_WSABUF wb; wb.buf = small; wb.len = sizeof(small);
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &from; msg.namelen = (int)sizeof(from);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                msg.Control.buf = (char *)cbuf; msg.Control.len = sizeof(cbuf);
                DWORD recvd = 0;
                int r = rm(ur4, &msg, &recvd, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                int trunc = (msg.dwFlags & 0x0100 /* MSG_TRUNC */) ? 1 : 0;
                int pfx = (memcmp(small, "01234567", 8) == 0) ? 1 : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d trunc=%d pfx=%d", e, trunc, pfx);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v4_recvfrom_trunc");
            if (!core_ok || ur4 == P18_INVALID_SOCKET || us4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                const char big[33] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
                pSendTo(us4, big, 32, 0, &dst4, sizeof(dst4));
                char small[8]; P18_SOCKADDR_IN from; int flen = (int)sizeof(from);
                int r = pRecvFrm(ur4, small, sizeof(small), 0, &from, &flen);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v4_sendmsg_with_pktinfo");
            fn_p18_WSASendMsg sm = pSendMsg;
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!sm || !rm || ur4 == P18_INVALID_SOCKET || us4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                char payload[9] = "SENDCMSG";
                P18_WSABUF wb; wb.buf = payload; wb.len = 8;
                unsigned char scbuf[64]; memset(scbuf, 0, sizeof(scbuf));
                P18_WSACMSGHDR *ch = (P18_WSACMSGHDR *)scbuf;
                ch->cmsg_len = sizeof(P18_WSACMSGHDR) + sizeof(P18_IN_PKTINFO);
                ch->cmsg_level = 0;
                ch->cmsg_type = 19;
                P18_IN_PKTINFO pi;
                pi.ipi_addr = pHtonl(0x7F000001u);
                pi.ipi_ifindex = 0;
                memcpy(scbuf + sizeof(P18_WSACMSGHDR), &pi, sizeof(pi));
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &dst4; msg.namelen = (int)sizeof(dst4);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                msg.Control.buf = (char *)scbuf;
                msg.Control.len = (ULONG)ch->cmsg_len;
                DWORD sent = 0;
                int r = sm(us4, &msg, 0, &sent, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                int got = 0;
                if (r == 0) {
                    char rb[16]; P18_SOCKADDR_IN fr; int fl = (int)sizeof(fr);
                    int rr = pRecvFrm(ur4, rb, sizeof(rb), 0, &fr, &fl);
                    got = (rr == 8 && memcmp(rb, "SENDCMSG", 8) == 0);
                }
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "sent=%lu got=%d wsa=%d", (unsigned long)sent, got, e);
            }
        PROBE_END();

        /* IPv6 WSASendMsg / WSARecvMsg + IPV6_PKTINFO + MSG_TRUNC */
        P18_SOCKET ur6 = P18_INVALID_SOCKET, us6 = P18_INVALID_SOCKET;
        P18_SOCKADDR_IN6 dst6; memset(&dst6, 0, sizeof(dst6));
        if (core_ok) {
            ur6 = pSock(23 /* AF_INET6 */, 2, 17, NULL, 0, 1);
            us6 = pSock(23, 2, 17, NULL, 0, 1);
            if (ur6 != P18_INVALID_SOCKET) {
                DWORD tmo = 1000;
                pSSO(ur6, SOL_SOCK_V, 0x1006, (const char *)&tmo, sizeof(tmo));
                dst6.sin6_family = 23;
                dst6.sin6_addr[15] = 1; /* ::1 */
                int slen = (int)sizeof(dst6);
                if (pBind(ur6, &dst6, sizeof(dst6)) == 0) pGSN(ur6, &dst6, &slen);
            }
        }

        PROBE_BEGIN("p18.net.msg.v6_setsockopt_pktinfo");
            if (!core_ok || ur6 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                int one = 1;
                int r = pSSO(ur6, 41 /* IPPROTO_IPV6 */, 19 /* IPV6_PKTINFO */, (const char *)&one, sizeof(one));
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v6_sendmsg_basic");
            fn_p18_WSASendMsg sm = pSendMsg;
            if (!sm || us6 == P18_INVALID_SOCKET || dst6.sin6_port == 0) { _ret = P18_MISSING; } else {
                char payload[13] = "PKTINFO_V6OK";
                P18_WSABUF wb; wb.buf = payload; wb.len = 12;
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &dst6; msg.namelen = (int)sizeof(dst6);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                DWORD sent = 0;
                int r = sm(us6, &msg, 0, &sent, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "sent=%lu wsa=%d", (unsigned long)sent, e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v6_recvmsg_pktinfo");
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!rm || ur6 == P18_INVALID_SOCKET || dst6.sin6_port == 0) { _ret = P18_MISSING; } else {
                char rbuf[64]; memset(rbuf, 0, sizeof(rbuf));
                unsigned char cbuf[128]; memset(cbuf, 0, sizeof(cbuf));
                P18_SOCKADDR_IN6 from; memset(&from, 0, sizeof(from));
                P18_WSABUF wb; wb.buf = rbuf; wb.len = sizeof(rbuf);
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &from; msg.namelen = (int)sizeof(from);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                msg.Control.buf = (char *)cbuf; msg.Control.len = sizeof(cbuf);
                DWORD recvd = 0;
                int r = rm(ur6, &msg, &recvd, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                int cfound = 0, dst_lo = 0, if_nz = 0;
                if (r == 0 && msg.Control.len >= sizeof(P18_WSACMSGHDR)) {
                    P18_WSACMSGHDR *ch = (P18_WSACMSGHDR *)msg.Control.buf;
                    if (ch->cmsg_level == 41 && ch->cmsg_type == 19 &&
                        ch->cmsg_len >= sizeof(P18_WSACMSGHDR) + sizeof(P18_IN6_PKTINFO)) {
                        P18_IN6_PKTINFO pi6;
                        memcpy(&pi6, (unsigned char *)ch + sizeof(P18_WSACMSGHDR), sizeof(pi6));
                        cfound = 1;
                        dst_lo = p18_is_v6_loopback(pi6.ipi6_addr);
                        if_nz = (pi6.ipi6_ifindex != 0) ? 1 : 0;
                    }
                }
                int data_ok = (r == 0 && recvd == 12 && memcmp(rbuf, "PKTINFO_V6OK", 12) == 0);
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "ok=%d c=%d lo=%d if=%d wsa=%d",
                         data_ok, cfound, dst_lo, if_nz, e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.v6_recvmsg_trunc");
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!rm || ur6 == P18_INVALID_SOCKET || us6 == P18_INVALID_SOCKET || dst6.sin6_port == 0) {
                _ret = P18_MISSING;
            } else {
                const char big[33] = "0123456789ABCDEF0123456789ABCDEF";
                pSendTo(us6, big, 32, 0, &dst6, sizeof(dst6));
                char small[8]; memset(small, 0, sizeof(small));
                unsigned char cbuf[128];
                P18_SOCKADDR_IN6 from;
                P18_WSABUF wb; wb.buf = small; wb.len = sizeof(small);
                P18_WSAMSG msg; memset(&msg, 0, sizeof(msg));
                msg.name = &from; msg.namelen = (int)sizeof(from);
                msg.lpBuffers = &wb; msg.dwBufferCount = 1;
                msg.Control.buf = (char *)cbuf; msg.Control.len = sizeof(cbuf);
                DWORD recvd = 0;
                int r = rm(ur6, &msg, &recvd, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                int trunc = (msg.dwFlags & 0x0100) ? 1 : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d trunc=%d", e, trunc);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.msg.wsarecvmsg_null_msg");
            fn_p18_WSARecvMsg rm = pRecvMsg;
            if (!rm || ur4 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                DWORD recvd = 0;
                int r = rm(ur4, NULL, &recvd, NULL, NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        if (ur4 != P18_INVALID_SOCKET) pClose(ur4);
        if (us4 != P18_INVALID_SOCKET) pClose(us4);
        if (ur6 != P18_INVALID_SOCKET) pClose(ur6);
        if (us6 != P18_INVALID_SOCKET) pClose(us6);
    }

    /* ---- 1D. TransmitFile with TRANSMIT_FILE_BUFFERS (7 probes) ---- */
    {
        static const GUID guid_xmit = {0xb5367df0,0xcbac,0x11cf,{0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92}};
        fn_p18_TransmitFile volatile pXmit = NULL;
        WCHAR xmit_path[MAX_PATH];
        swprintf(xmit_path, MAX_PATH, L"%ls\\tt_p18_xmit_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        static unsigned char xmit_body[4096];
        for (size_t i = 0; i < sizeof(xmit_body); i++) xmit_body[i] = (unsigned char)((i * 37u + 13u) & 0xFFu);

        HANDLE hwf = CreateFileW(xmit_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hwf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hwf, xmit_body, sizeof(xmit_body), &nw, NULL);
            CloseHandle(hwf);
        }

        P18_SOCKET ts = P18_INVALID_SOCKET;
        if (core_ok) ts = pSock(2, 1, 6, NULL, 0, 1);

        PROBE_BEGIN("p18.net.xmit.get_ext_ptr");
            if (!core_ok || ts == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                fn_p18_TransmitFile fn = NULL; DWORD cb = 0;
                int r = pIoctl(ts, SIO_GET_EXT, (void *)&guid_xmit, sizeof(guid_xmit),
                               &fn, sizeof(fn), &cb, NULL, NULL);
                pXmit = fn;
                _ret = (r == 0 && fn != NULL) ? 1 : 0;
            }
        PROBE_END();
        if (ts != P18_INVALID_SOCKET) pClose(ts);

        PROBE_BEGIN("p18.net.xmit.head_file_tail");
            fn_p18_TransmitFile xf = pXmit;
            P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
            if (!xf || !core_ok || !p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli)) {
                _ret = P18_MISSING;
            } else {
                HANDLE hf = CreateFileW(xmit_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                static char rbuf[4200];
                P18_RECV_ARG ra; ra.pRecv = pRecv; ra.sock = srv; ra.buf = rbuf; ra.cap = 9 + 4096 + 9; ra.total = 0;
                HANDLE th = CreateThread(NULL, 0, p18_recv_all_thread, &ra, 0, NULL);
                char head[10] = "HEAD_1234";
                char tail[10] = "TAIL_5678";
                P18_TRANSMIT_FILE_BUFFERS tfb;
                tfb.Head = head; tfb.HeadLength = 9;
                tfb.Tail = tail; tfb.TailLength = 9;
                BOOL ok = xf(cli, hf, 0, 0, NULL, &tfb, 0);
                int e = ok ? 0 : pWsaGle();
                pShut(cli, 1 /* SD_SEND */);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                int match = (ok && ra.total == 4114 &&
                             memcmp(rbuf, head, 9) == 0 &&
                             memcmp(rbuf + 9, xmit_body, 4096) == 0 &&
                             memcmp(rbuf + 9 + 4096, tail, 9) == 0);
                _ret = ok ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "tot=%d match=%d wsa=%d", ra.total, match, e);
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                pClose(cli); pClose(srv);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.xmit.partial_nbytes");
            fn_p18_TransmitFile xf = pXmit;
            P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
            if (!xf || !core_ok || !p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli)) {
                _ret = P18_MISSING;
            } else {
                HANDLE hf = CreateFileW(xmit_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                char rbuf[128];
                P18_RECV_ARG ra; ra.pRecv = pRecv; ra.sock = srv; ra.buf = rbuf; ra.cap = 100; ra.total = 0;
                HANDLE th = CreateThread(NULL, 0, p18_recv_all_thread, &ra, 0, NULL);
                BOOL ok = xf(cli, hf, 100, 0, NULL, NULL, 0);
                int e = ok ? 0 : pWsaGle();
                pShut(cli, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                int match = (ok && ra.total == 100 && memcmp(rbuf, xmit_body, 100) == 0);
                _ret = ok ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "tot=%d match=%d wsa=%d", ra.total, match, e);
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                pClose(cli); pClose(srv);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.xmit.head_tail_only_null_file");
            fn_p18_TransmitFile xf = pXmit;
            P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
            if (!xf || !core_ok || !p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli)) {
                _ret = P18_MISSING;
            } else {
                char rbuf[32];
                P18_RECV_ARG ra; ra.pRecv = pRecv; ra.sock = srv; ra.buf = rbuf; ra.cap = 10; ra.total = 0;
                HANDLE th = CreateThread(NULL, 0, p18_recv_all_thread, &ra, 0, NULL);
                char head[6] = "ALPHA", tail[6] = "OMEGA";
                P18_TRANSMIT_FILE_BUFFERS tfb = { head, 5, tail, 5 };
                BOOL ok = xf(cli, NULL, 0, 0, NULL, &tfb, 0);
                int e = ok ? 0 : pWsaGle();
                pShut(cli, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                int match = (ok && ra.total == 10 && memcmp(rbuf, "ALPHAOMEGA", 10) == 0);
                _ret = ok ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "tot=%d match=%d wsa=%d", ra.total, match, e);
                pClose(cli); pClose(srv);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.xmit.invalid_socket");
            fn_p18_TransmitFile xf = pXmit;
            if (!xf) { _ret = P18_MISSING; } else {
                BOOL ok = xf(P18_INVALID_SOCKET, NULL, 0, 0, NULL, NULL, 0);
                int e = ok ? 0 : pWsaGle();
                _ret = ok ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.xmit.udp_socket_fail");
            fn_p18_TransmitFile xf = pXmit;
            if (!xf || !core_ok) { _ret = P18_MISSING; } else {
                P18_SOCKET u = pSock(2, 2, 17, NULL, 0, 1);
                BOOL ok = xf(u, NULL, 0, 0, NULL, NULL, 0);
                int e = ok ? 0 : pWsaGle();
                _ret = ok ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
                pClose(u);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.xmit.cleanup_file");
            _ret = DeleteFileW(xmit_path) ? 1 : 0;
        PROBE_END();
    }

    /* ---- 1E. WSADuplicateSocketW + WSASocketW(&protoInfo) (6 probes) ---- */
    {
        P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
        P18_SOCKET volatile cli2 = P18_INVALID_SOCKET;
        static P18_WSAPROTOCOL_INFOW dup_pi;
        memset(&dup_pi, 0, sizeof(dup_pi));
        int pair_ok = (core_ok && pDupSock &&
                       p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli));

        PROBE_BEGIN("p18.net.dup.duplicate_self");
            if (!pair_ok) { _ret = P18_MISSING; } else {
                int r = pDupSock(cli, GetCurrentProcessId(), &dup_pi);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "af=%d ty=%d pr=%d wsa=%d",
                         dup_pi.iAddressFamily, dup_pi.iSocketType, dup_pi.iProtocol, e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.dup.wsasocket_from_info");
            if (!pair_ok) { _ret = P18_MISSING; } else {
                P18_SOCKET s = pSock(2, 1, 6, &dup_pi, 0, 1);
                int e = (s == P18_INVALID_SOCKET) ? pWsaGle() : 0;
                cli2 = s;
                _ret = (s != P18_INVALID_SOCKET) ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.dup.shared_send_recv");
            if (!pair_ok || cli2 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                int s1 = pSend(cli2, "DUP_OK", 6, 0);
                char b1[8] = {0}; int r1 = pRecv(srv, b1, 6, 0);
                int s2 = pSend(srv, "ACK_OK", 6, 0);
                char b2[8] = {0}; int r2 = pRecv(cli, b2, 6, 0);
                _ret = (s1 == 6 && r1 == 6 && memcmp(b1, "DUP_OK", 6) == 0 &&
                        s2 == 6 && r2 == 6 && memcmp(b2, "ACK_OK", 6) == 0) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.dup.close_orig_dup_alive");
            if (!pair_ok || cli2 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                pClose(cli); cli = P18_INVALID_SOCKET;
                int s1 = pSend(cli2, "STILL_UP", 8, 0);
                char b1[12] = {0}; int r1 = pRecv(srv, b1, 8, 0);
                _ret = (s1 == 8 && r1 == 8 && memcmp(b1, "STILL_UP", 8) == 0) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.dup.bad_pid");
            if (!pair_ok || cli2 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                P18_WSAPROTOCOL_INFOW pi2;
                int r = pDupSock(cli2, 0x7FFFFFFCu, &pi2);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.net.dup.null_info");
            if (!pair_ok || cli2 == P18_INVALID_SOCKET) { _ret = P18_MISSING; } else {
                int r = pDupSock(cli2, GetCurrentProcessId(), NULL);
                int e = (r < 0) ? pWsaGle() : 0;
                _ret = (uint32_t)r;
                snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            }
        PROBE_END();

        if (cli != P18_INVALID_SOCKET) pClose(cli);
        if (cli2 != P18_INVALID_SOCKET) pClose(cli2);
        if (srv != P18_INVALID_SOCKET) pClose(srv);
    }

    /* ---- 1F. WSAAddressToStringW / WSAStringToAddressW (9 probes) ---- */
    PROBE_BEGIN("p18.net.addrstr.v4_port_to_str");
        if (!wsa_ok || !pAddrStr || !pHtons || !pHtonl) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u); sa.sin_port = pHtons(8080);
            WCHAR buf[64]; DWORD len = P18_N(buf);
            int r = pAddrStr(&sa, sizeof(sa), NULL, buf, &len);
            int eq = (r == 0 && wcscmp(buf, L"127.0.0.1:8080") == 0);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d len=%lu", eq, (unsigned long)len);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.v4_noport_to_str");
        if (!wsa_ok || !pAddrStr || !pHtonl) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u);
            WCHAR buf[64]; DWORD len = P18_N(buf);
            int r = pAddrStr(&sa, sizeof(sa), NULL, buf, &len);
            int eq = (r == 0 && wcscmp(buf, L"127.0.0.1") == 0);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d len=%lu", eq, (unsigned long)len);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.v6_port_to_str");
        if (!wsa_ok || !pAddrStr || !pHtons) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN6 sa; memset(&sa, 0, sizeof(sa));
            sa.sin6_family = 23; sa.sin6_addr[15] = 1; sa.sin6_port = pHtons(8080);
            WCHAR buf[64]; DWORD len = P18_N(buf);
            int r = pAddrStr(&sa, sizeof(sa), NULL, buf, &len);
            int eq = (r == 0 && wcscmp(buf, L"[::1]:8080") == 0);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d len=%lu", eq, (unsigned long)len);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.v6_noport_to_str");
        if (!wsa_ok || !pAddrStr) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN6 sa; memset(&sa, 0, sizeof(sa));
            sa.sin6_family = 23; sa.sin6_addr[15] = 1;
            WCHAR buf[64]; DWORD len = P18_N(buf);
            int r = pAddrStr(&sa, sizeof(sa), NULL, buf, &len);
            int eq = (r == 0 && wcscmp(buf, L"::1") == 0);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d len=%lu", eq, (unsigned long)len);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.to_str_small_buf");
        if (!wsa_ok || !pAddrStr || !pHtons || !pHtonl || !pWsaGle) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = pHtonl(0x7F000001u); sa.sin_port = pHtons(8080);
            WCHAR buf[4]; DWORD len = 4;
            int r = pAddrStr(&sa, sizeof(sa), NULL, buf, &len);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d need=%lu", e, (unsigned long)len);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.v4_str_to_addr");
        if (!wsa_ok || !pStrAddr || !pHtons || !pHtonl) { _ret = P18_MISSING; } else {
            WCHAR s[] = L"127.0.0.1:8080";
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa)); int slen = (int)sizeof(sa);
            int r = pStrAddr(s, 2, NULL, &sa, &slen);
            int ok = (r == 0 && sa.sin_family == 2 && sa.sin_addr == pHtonl(0x7F000001u) && sa.sin_port == pHtons(8080));
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "ok=%d slen=%d", ok, slen);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.v6_str_to_addr");
        if (!wsa_ok || !pStrAddr || !pHtons) { _ret = P18_MISSING; } else {
            WCHAR s[] = L"[::1]:8080";
            P18_SOCKADDR_IN6 sa; memset(&sa, 0, sizeof(sa)); int slen = (int)sizeof(sa);
            int r = pStrAddr(s, 23, NULL, &sa, &slen);
            int ok = (r == 0 && sa.sin6_family == 23 && p18_is_v6_loopback(sa.sin6_addr) && sa.sin6_port == pHtons(8080));
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "ok=%d slen=%d", ok, slen);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.str_to_addr_bad_syntax");
        if (!wsa_ok || !pStrAddr || !pWsaGle) { _ret = P18_MISSING; } else {
            WCHAR s[] = L"999.999.999.999";
            P18_SOCKADDR_IN sa; int slen = (int)sizeof(sa);
            int r = pStrAddr(s, 2, NULL, &sa, &slen);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d", e);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.addrstr.str_to_addr_small_buf");
        if (!wsa_ok || !pStrAddr || !pWsaGle) { _ret = P18_MISSING; } else {
            WCHAR s[] = L"127.0.0.1";
            unsigned char tiny[4]; int slen = 4;
            int r = pStrAddr(s, 2, NULL, tiny, &slen);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d", e);
        }
    PROBE_END();

    /* ---- 1G. SO_LINGER abortive RST vs graceful EOF (5 probes) ---- */
    PROBE_BEGIN("p18.net.linger.abortive_set");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            P18_LINGER lg = {1, 0}, out = {0, 99}; int ol = sizeof(out);
            int r1 = pSSO(s, SOL_SOCK_V, OPT_LINGER, (const char *)&lg, sizeof(lg));
            int r2 = pGSO(s, SOL_SOCK_V, OPT_LINGER, (char *)&out, &ol);
            _ret = (r1 == 0 && r2 == 0 && out.l_onoff != 0 && out.l_linger == 0) ? 1 : 0;
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.linger.abortive_peer_rst");
        P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
        if (!core_ok || !p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli)) {
            _ret = P18_MISSING;
        } else {
            P18_LINGER lg = {1, 0};
            pSSO(cli, SOL_SOCK_V, OPT_LINGER, (const char *)&lg, sizeof(lg));
            pClose(cli);
            char b[16];
            int r = pRecv(srv, b, sizeof(b), 0);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            pClose(srv);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.linger.graceful_peer_eof");
        P18_SOCKET srv = P18_INVALID_SOCKET, cli = P18_INVALID_SOCKET;
        if (!core_ok || !p18_make_tcp_pair(pSock, pBind, pListen, pAccept, pConnect, pGSN, pSSO, pClose, pHtonl, &srv, &cli)) {
            _ret = P18_MISSING;
        } else {
            pShut(cli, 1);
            pClose(cli);
            char b[16];
            int r = pRecv(srv, b, sizeof(b), 0);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            pClose(srv);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.linger.small_optlen");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            P18_LINGER lg = {1, 0};
            int r = pSSO(s, SOL_SOCK_V, OPT_LINGER, (const char *)&lg, 2);
            int e = (r < 0) ? pWsaGle() : 0;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "wsa=%d", e);
            pClose(s);
        }
    PROBE_END();

    PROBE_BEGIN("p18.net.linger.dontlinger_get");
        if (!core_ok) { _ret = P18_MISSING; } else {
            P18_SOCKET s = pSock(2, 1, 6, NULL, 0, 1);
            int v = 0, vl = sizeof(v);
            int r = pGSO(s, SOL_SOCK_V, OPT_DONTLG, (char *)&v, &vl);
            _ret = (r == 0 && v != 0) ? 1 : 0;
            pClose(s);
        }
    PROBE_END();

    if (wsa_ok && pClean) pClean();
}

/* ================================================================== 2. p18.iphlp.* */

typedef struct {
    volatile LONG count;
} P18_IF_NOTIFY_CTX;

static void WINAPI p18_ip_if_change_cb(void *ctx, void *row, DWORD ntype)
{
    (void)row;
    (void)ntype;
    if (ctx) InterlockedIncrement(&((P18_IF_NOTIFY_CTX *)ctx)->count);
}

static P18_NOINLINE void p18_iphlp_deep(void)
{
    typedef DWORD (WINAPI *fn_GetExtTcp)(void *, DWORD *, BOOL, ULONG, int, ULONG);
    typedef DWORD (WINAPI *fn_GetExtUdp)(void *, DWORD *, BOOL, ULONG, int, ULONG);
    typedef DWORD (WINAPI *fn_GetIfTable2)(P18_MIB_IF_TABLE2 **);
    typedef DWORD (WINAPI *fn_GetIfEntry2)(P18_MIB_IF_ROW2 *);
    typedef void  (WINAPI *fn_FreeMibTable)(void *);
    typedef DWORD (WINAPI *fn_LuidToNameW)(const ULONGLONG *, WCHAR *, SIZE_T);
    typedef DWORD (WINAPI *fn_NameToLuidW)(const WCHAR *, ULONGLONG *);
    typedef DWORD (WINAPI *fn_LuidToAlias)(const ULONGLONG *, WCHAR *, SIZE_T);
    typedef DWORD (WINAPI *fn_AliasToLuid)(const WCHAR *, ULONGLONG *);
    typedef DWORD (WINAPI *fn_LuidToIndex)(const ULONGLONG *, ULONG *);
    typedef DWORD (WINAPI *fn_IndexToLuid)(ULONG, ULONGLONG *);
    typedef DWORD (WINAPI *fn_LuidToGuid)(const ULONGLONG *, GUID *);
    typedef DWORD (WINAPI *fn_GuidToLuid)(const GUID *, ULONGLONG *);
    typedef DWORD (WINAPI *fn_GetBestRoute)(DWORD, DWORD, P18_MIB_IPFORWARDROW *);
    typedef DWORD (WINAPI *fn_GetBestRoute2)(ULONGLONG *, ULONG, const P18_SOCKADDR_INET *, const P18_SOCKADDR_INET *,
                                             ULONG, P18_MIB_IPFORWARD_ROW2 *, P18_SOCKADDR_INET *);
    typedef DWORD (WINAPI *fn_GetBestIfEx)(void *, DWORD *);
    typedef DWORD (WINAPI *fn_GetIpFwdTable2)(unsigned short, P18_MIB_IPFORWARD_TABLE2 **);
    typedef ULONG (WINAPI *fn_GetTcpStatsEx)(P18_MIB_TCPSTATS *, ULONG);
    typedef ULONG (WINAPI *fn_GetUdpStatsEx)(P18_MIB_UDPSTATS *, ULONG);
    typedef DWORD (WINAPI *fn_NotifyIpIf)(unsigned short, void (WINAPI *)(void *, void *, DWORD), void *, BOOLEAN, HANDLE *);
    typedef DWORD (WINAPI *fn_CancelNotify2)(HANDLE);

    fn_GetExtTcp      pExtTcp    = (fn_GetExtTcp)gpa("iphlpapi.dll", "GetExtendedTcpTable");
    fn_GetExtUdp      pExtUdp    = (fn_GetExtUdp)gpa("iphlpapi.dll", "GetExtendedUdpTable");
    fn_GetIfTable2    pIfTbl2    = (fn_GetIfTable2)gpa("iphlpapi.dll", "GetIfTable2");
    fn_GetIfEntry2    pIfEnt2    = (fn_GetIfEntry2)gpa("iphlpapi.dll", "GetIfEntry2");
    fn_FreeMibTable   pFreeMib   = (fn_FreeMibTable)gpa("iphlpapi.dll", "FreeMibTable");
    fn_LuidToNameW    pLuidName  = (fn_LuidToNameW)gpa("iphlpapi.dll", "ConvertInterfaceLuidToNameW");
    fn_NameToLuidW    pNameLuid  = (fn_NameToLuidW)gpa("iphlpapi.dll", "ConvertInterfaceNameToLuidW");
    fn_LuidToAlias    pLuidAlias = (fn_LuidToAlias)gpa("iphlpapi.dll", "ConvertInterfaceLuidToAlias");
    fn_AliasToLuid    pAliasLuid = (fn_AliasToLuid)gpa("iphlpapi.dll", "ConvertInterfaceAliasToLuid");
    fn_LuidToIndex    pLuidIdx   = (fn_LuidToIndex)gpa("iphlpapi.dll", "ConvertInterfaceLuidToIndex");
    fn_IndexToLuid    pIdxLuid   = (fn_IndexToLuid)gpa("iphlpapi.dll", "ConvertInterfaceIndexToLuid");
    fn_LuidToGuid     pLuidGuid  = (fn_LuidToGuid)gpa("iphlpapi.dll", "ConvertInterfaceLuidToGuid");
    fn_GuidToLuid     pGuidLuid  = (fn_GuidToLuid)gpa("iphlpapi.dll", "ConvertInterfaceGuidToLuid");
    fn_GetBestRoute   pBestRt    = (fn_GetBestRoute)gpa("iphlpapi.dll", "GetBestRoute");
    fn_GetBestRoute2  pBestRt2   = (fn_GetBestRoute2)gpa("iphlpapi.dll", "GetBestRoute2");
    fn_GetBestIfEx    pBestIfEx  = (fn_GetBestIfEx)gpa("iphlpapi.dll", "GetBestInterfaceEx");
    fn_GetIpFwdTable2 pFwdTbl2   = (fn_GetIpFwdTable2)gpa("iphlpapi.dll", "GetIpForwardTable2");
    fn_GetTcpStatsEx  pTcpSt     = (fn_GetTcpStatsEx)gpa("iphlpapi.dll", "GetTcpStatisticsEx");
    fn_GetUdpStatsEx  pUdpSt     = (fn_GetUdpStatsEx)gpa("iphlpapi.dll", "GetUdpStatisticsEx");
    fn_NotifyIpIf     pNotifyIf  = (fn_NotifyIpIf)gpa("iphlpapi.dll", "NotifyIpInterfaceChange");
    fn_CancelNotify2  pCancelN2  = (fn_CancelNotify2)gpa("iphlpapi.dll", "CancelMibChangeNotify2");

    fn_p18_WSAStartup  pStart  = (fn_p18_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_p18_WSACleanup  pClean  = (fn_p18_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_p18_WSASocketW  pSock   = (fn_p18_WSASocketW)gpa("ws2_32.dll", "WSASocketW");
    fn_p18_bind        pBind   = (fn_p18_bind)gpa("ws2_32.dll", "bind");
    fn_p18_listen      pListen = (fn_p18_listen)gpa("ws2_32.dll", "listen");
    fn_p18_getsockname pGSN    = (fn_p18_getsockname)gpa("ws2_32.dll", "getsockname");
    fn_p18_closesocket pClose  = (fn_p18_closesocket)gpa("ws2_32.dll", "closesocket");
    fn_p18_htonl       pHtonl  = (fn_p18_htonl)gpa("ws2_32.dll", "htonl");

    unsigned char wsadata[512];
    int wsa_ok = (pStart && pStart(0x0202, wsadata) == 0);
    DWORD own_pid = GetCurrentProcessId();
    uint32_t lo4_addr = pHtonl ? pHtonl(0x7F000001u) : 0x0100007Fu;

    /* Create own listening TCP v4/v6 and bound UDP v4/v6 sockets */
    P18_SOCKET lt4 = P18_INVALID_SOCKET, lt6 = P18_INVALID_SOCKET;
    P18_SOCKET lu4 = P18_INVALID_SOCKET, lu6 = P18_INVALID_SOCKET;
    uint16_t p_tcp4 = 0, p_tcp6 = 0, p_udp4 = 0, p_udp6 = 0;

    if (wsa_ok && pSock && pBind && pListen && pGSN && pClose) {
        P18_SOCKADDR_IN sa4; int l4 = (int)sizeof(sa4);
        lt4 = pSock(2, 1, 6, NULL, 0, 1);
        if (lt4 != P18_INVALID_SOCKET) {
            memset(&sa4, 0, sizeof(sa4)); sa4.sin_family = 2; sa4.sin_addr = lo4_addr;
            if (pBind(lt4, &sa4, sizeof(sa4)) == 0 && pGSN(lt4, &sa4, &l4) == 0 && pListen(lt4, 2) == 0)
                p_tcp4 = sa4.sin_port;
        }
        P18_SOCKADDR_IN6 sa6; int l6 = (int)sizeof(sa6);
        lt6 = pSock(23, 1, 6, NULL, 0, 1);
        if (lt6 != P18_INVALID_SOCKET) {
            memset(&sa6, 0, sizeof(sa6)); sa6.sin6_family = 23; sa6.sin6_addr[15] = 1;
            if (pBind(lt6, &sa6, sizeof(sa6)) == 0 && pGSN(lt6, &sa6, &l6) == 0 && pListen(lt6, 2) == 0)
                p_tcp6 = sa6.sin6_port;
        }
        lu4 = pSock(2, 2, 17, NULL, 0, 1);
        if (lu4 != P18_INVALID_SOCKET) {
            memset(&sa4, 0, sizeof(sa4)); sa4.sin_family = 2; sa4.sin_addr = lo4_addr; l4 = (int)sizeof(sa4);
            if (pBind(lu4, &sa4, sizeof(sa4)) == 0 && pGSN(lu4, &sa4, &l4) == 0)
                p_udp4 = sa4.sin_port;
        }
        lu6 = pSock(23, 2, 17, NULL, 0, 1);
        if (lu6 != P18_INVALID_SOCKET) {
            memset(&sa6, 0, sizeof(sa6)); sa6.sin6_family = 23; sa6.sin6_addr[15] = 1; l6 = (int)sizeof(sa6);
            if (pBind(lu6, &sa6, sizeof(sa6)) == 0 && pGSN(lu6, &sa6, &l6) == 0)
                p_udp6 = sa6.sin6_port;
        }
    }

    /* ---- 2A. GetExtendedTcpTable (12 probes) ---- */
    PROBE_BEGIN("p18.iphlp.tcp4.pid_all_size");
        if (!pExtTcp) { _ret = P18_MISSING; } else {
            DWORD sz = 0;
            DWORD r = pExtTcp(NULL, &sz, TRUE, 2, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp4.pid_all_find_self");
        if (!pExtTcp || p_tcp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 2, 5, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCPTABLE_OWNER_PID *t = (P18_MIB_TCPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 2, 5, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid &&
                                (uint16_t)t->table[i].dwLocalPort == p_tcp4 &&
                                t->table[i].dwLocalAddr == lo4_addr &&
                                t->table[i].dwState == 2 /* MIB_TCP_STATE_LISTEN */) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp4.pid_listener_find_self");
        if (!pExtTcp || p_tcp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 2, 3 /* LISTENER */, 0);
            int found = 0, all_lis = 1;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCPTABLE_OWNER_PID *t = (P18_MIB_TCPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 2, 3, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwState != 2) all_lis = 0;
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_tcp4)
                                found = 1;
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d all_lis=%d", found, all_lis);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp4.pid_conn_excludes_listener");
        if (!pExtTcp || p_tcp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 2, 4 /* CONNECTIONS */, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCPTABLE_OWNER_PID *t = (P18_MIB_TCPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 2, 4, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_tcp4)
                                found = 1;
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp4.owner_mod_all_find_self");
        if (!pExtTcp || p_tcp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 2, 8 /* OWNER_MODULE_ALL */, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 8192;
                P18_MIB_TCPTABLE_OWNER_MODULE *t = (P18_MIB_TCPTABLE_OWNER_MODULE *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 2, 8, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_tcp4) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp6.pid_all_size");
        if (!pExtTcp) { _ret = P18_MISSING; } else {
            DWORD sz = 0;
            DWORD r = pExtTcp(NULL, &sz, TRUE, 23, 5, 0);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp6.pid_all_find_self");
        if (!pExtTcp || p_tcp6 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 23, 5, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCP6TABLE_OWNER_PID *t = (P18_MIB_TCP6TABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 23, 5, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid &&
                                (uint16_t)t->table[i].dwLocalPort == p_tcp6 &&
                                p18_is_v6_loopback(t->table[i].ucLocalAddr) &&
                                t->table[i].dwState == 2) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp6.pid_listener_find_self");
        if (!pExtTcp || p_tcp6 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 23, 3, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCP6TABLE_OWNER_PID *t = (P18_MIB_TCP6TABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 23, 3, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_tcp6) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp.bad_af");
        if (!pExtTcp) { _ret = P18_MISSING; } else {
            DWORD sz = 0; _ret = pExtTcp(NULL, &sz, TRUE, 99, 5, 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp.bad_class");
        if (!pExtTcp) { _ret = P18_MISSING; } else {
            DWORD sz = 0; _ret = pExtTcp(NULL, &sz, TRUE, 2, 99, 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.tcp.null_size");
        if (!pExtTcp) { _ret = P18_MISSING; } else {
            _ret = pExtTcp(NULL, NULL, TRUE, 2, 5, 0);
        }
    PROBE_END();

    if (lt4 != P18_INVALID_SOCKET && pClose) { pClose(lt4); lt4 = P18_INVALID_SOCKET; }

    PROBE_BEGIN("p18.iphlp.tcp4.after_close_gone");
        if (!pExtTcp || p_tcp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtTcp(NULL, &sz, TRUE, 2, 3, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_TCPTABLE_OWNER_PID *t = (P18_MIB_TCPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtTcp(t, &sz, TRUE, 2, 3, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_tcp4)
                                found = 1;
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    /* ---- 2B. GetExtendedUdpTable (7 probes) ---- */
    PROBE_BEGIN("p18.iphlp.udp4.pid_size");
        if (!pExtUdp) { _ret = P18_MISSING; } else {
            DWORD sz = 0;
            DWORD r = pExtUdp(NULL, &sz, TRUE, 2, 1 /* UDP_TABLE_OWNER_PID */, 0);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.udp4.pid_find_self");
        if (!pExtUdp || p_udp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtUdp(NULL, &sz, TRUE, 2, 1, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_UDPTABLE_OWNER_PID *t = (P18_MIB_UDPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtUdp(t, &sz, TRUE, 2, 1, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_udp4) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.udp6.pid_size");
        if (!pExtUdp) { _ret = P18_MISSING; } else {
            DWORD sz = 0;
            DWORD r = pExtUdp(NULL, &sz, TRUE, 23, 1, 0);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.udp6.pid_find_self");
        if (!pExtUdp || p_udp6 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtUdp(NULL, &sz, TRUE, 23, 1, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_UDP6TABLE_OWNER_PID *t = (P18_MIB_UDP6TABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtUdp(t, &sz, TRUE, 23, 1, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_udp6) {
                                found = 1; break;
                            }
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.udp.bad_af");
        if (!pExtUdp) { _ret = P18_MISSING; } else {
            DWORD sz = 0; _ret = pExtUdp(NULL, &sz, TRUE, 99, 1, 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.udp.bad_class");
        if (!pExtUdp) { _ret = P18_MISSING; } else {
            DWORD sz = 0; _ret = pExtUdp(NULL, &sz, TRUE, 2, 99, 0);
        }
    PROBE_END();

    if (lu4 != P18_INVALID_SOCKET && pClose) { pClose(lu4); lu4 = P18_INVALID_SOCKET; }

    PROBE_BEGIN("p18.iphlp.udp4.after_close_gone");
        if (!pExtUdp || p_udp4 == 0) { _ret = P18_MISSING; } else {
            DWORD sz = 0, r = pExtUdp(NULL, &sz, TRUE, 2, 1, 0);
            int found = 0;
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                sz += 4096;
                P18_MIB_UDPTABLE_OWNER_PID *t = (P18_MIB_UDPTABLE_OWNER_PID *)malloc(sz);
                if (t) {
                    r = pExtUdp(t, &sz, TRUE, 2, 1, 0);
                    if (r == 0) {
                        for (DWORD i = 0; i < t->dwNumEntries; i++) {
                            if (t->table[i].dwOwningPid == own_pid && (uint16_t)t->table[i].dwLocalPort == p_udp4)
                                found = 1;
                        }
                    }
                    free(t);
                }
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "found=%d", found);
        }
    PROBE_END();

    if (lt6 != P18_INVALID_SOCKET && pClose) pClose(lt6);
    if (lu6 != P18_INVALID_SOCKET && pClose) pClose(lu6);

    /* ---- 2C. GetIfTable2 / GetIfEntry2 / FreeMibTable / ConvertInterface* (13 probes) ---- */
    volatile ULONGLONG lo_luid = 0;
    volatile ULONG     lo_idx  = 0;

    PROBE_BEGIN("p18.iphlp.if2.table_has_loopback");
        if (!pIfTbl2 || !pFreeMib) { _ret = P18_MISSING; } else {
            P18_MIB_IF_TABLE2 *tbl = NULL;
            DWORD r = pIfTbl2(&tbl);
            int has_lo = 0, lo_up = 0, num_gt0 = 0;
            if (r == 0 && tbl) {
                num_gt0 = (tbl->NumEntries > 0) ? 1 : 0;
                for (ULONG i = 0; i < tbl->NumEntries; i++) {
                    if (tbl->Table[i].Type == 24 /* IF_TYPE_SOFTWARE_LOOPBACK */) {
                        has_lo = 1;
                        lo_up = (tbl->Table[i].OperStatus == 1 /* IfOperStatusUp */) ? 1 : 0;
                        lo_luid = tbl->Table[i].InterfaceLuid;
                        lo_idx  = tbl->Table[i].InterfaceIndex;
                        break;
                    }
                }
                pFreeMib(tbl);
            }
            _ret = r;
            snprintf(_extra, sizeof(_extra), "n=%d lo=%d up=%d", num_gt0, has_lo, lo_up);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.table_null_out");
        if (!pIfTbl2) { _ret = P18_MISSING; } else { _ret = pIfTbl2(NULL); }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.entry_by_luid");
        if (!pIfEnt2 || lo_luid == 0) { _ret = P18_MISSING; } else {
            P18_MIB_IF_ROW2 row; memset(&row, 0, sizeof(row));
            row.InterfaceLuid = lo_luid;
            DWORD r = pIfEnt2(&row);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "ty=%lu op=%lu ieq=%d mtu=%d",
                     (unsigned long)row.Type, (unsigned long)row.OperStatus,
                     (row.InterfaceIndex == lo_idx) ? 1 : 0, (row.Mtu > 0) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.entry_by_index");
        if (!pIfEnt2 || lo_idx == 0) { _ret = P18_MISSING; } else {
            P18_MIB_IF_ROW2 row; memset(&row, 0, sizeof(row));
            row.InterfaceIndex = lo_idx;
            DWORD r = pIfEnt2(&row);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "ty=%lu leq=%d",
                     (unsigned long)row.Type, (row.InterfaceLuid == lo_luid) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.entry_bogus_index");
        if (!pIfEnt2) { _ret = P18_MISSING; } else {
            P18_MIB_IF_ROW2 row; memset(&row, 0, sizeof(row));
            row.InterfaceIndex = 0x7FFFFFF0u;
            _ret = pIfEnt2(&row);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.luid_to_name_roundtrip");
        if (!pLuidName || !pNameLuid || lo_luid == 0) { _ret = P18_MISSING; } else {
            ULONGLONG l = lo_luid, l2 = 0; WCHAR nm[257]; nm[0] = 0;
            DWORD r1 = pLuidName(&l, nm, P18_N(nm));
            DWORD r2 = (r1 == 0) ? pNameLuid(nm, &l2) : r1;
            _ret = (r1 == 0 && r2 == 0) ? 0 : (r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "ne=%d eq=%d", nm[0] != 0 ? 1 : 0, l2 == l ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.luid_to_name_small_buf");
        if (!pLuidName || lo_luid == 0) { _ret = P18_MISSING; } else {
            ULONGLONG l = lo_luid; WCHAR nm[2];
            _ret = pLuidName(&l, nm, 2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.name_to_luid_bogus");
        if (!pNameLuid) { _ret = P18_MISSING; } else {
            ULONGLONG l2 = 0;
            _ret = pNameLuid(L"__no_such_iface_p18__", &l2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.luid_to_alias_roundtrip");
        if (!pLuidAlias || !pAliasLuid || lo_luid == 0) { _ret = P18_MISSING; } else {
            ULONGLONG l = lo_luid, l2 = 0; WCHAR al[257]; al[0] = 0;
            DWORD r1 = pLuidAlias(&l, al, P18_N(al));
            DWORD r2 = (r1 == 0) ? pAliasLuid(al, &l2) : r1;
            _ret = (r1 == 0 && r2 == 0) ? 0 : (r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "ne=%d eq=%d", al[0] != 0 ? 1 : 0, l2 == l ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.luid_to_index_roundtrip");
        if (!pLuidIdx || !pIdxLuid || lo_luid == 0) { _ret = P18_MISSING; } else {
            ULONGLONG l = lo_luid, l2 = 0; ULONG idx2 = 0;
            DWORD r1 = pLuidIdx(&l, &idx2);
            DWORD r2 = (r1 == 0) ? pIdxLuid(idx2, &l2) : r1;
            _ret = (r1 == 0 && r2 == 0) ? 0 : (r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "ieq=%d leq=%d", idx2 == lo_idx ? 1 : 0, l2 == l ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.luid_to_guid_roundtrip");
        if (!pLuidGuid || !pGuidLuid || lo_luid == 0) { _ret = P18_MISSING; } else {
            ULONGLONG l = lo_luid, l2 = 0; GUID g; memset(&g, 0, sizeof(g));
            DWORD r1 = pLuidGuid(&l, &g);
            DWORD r2 = (r1 == 0) ? pGuidLuid(&g, &l2) : r1;
            _ret = (r1 == 0 && r2 == 0) ? 0 : (r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "leq=%d", l2 == l ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.index_to_luid_zero");
        if (!pIdxLuid) { _ret = P18_MISSING; } else {
            ULONGLONG l2 = 0; _ret = pIdxLuid(0, &l2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.if2.free_null");
        if (!pFreeMib) { _ret = P18_MISSING; } else { pFreeMib(NULL); _ret = 1; }
    PROBE_END();

    /* ---- 2D. Routing, Statistics & Change Notifications (14 probes) ---- */
    PROBE_BEGIN("p18.iphlp.route.best_route_v4_lo");
        if (!pBestRt) { _ret = P18_MISSING; } else {
            P18_MIB_IPFORWARDROW row; memset(&row, 0, sizeof(row));
            DWORD r = pBestRt(lo4_addr, 0, &row);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "if_gt0=%d lo=%d",
                     row.dwForwardIfIndex > 0 ? 1 : 0,
                     (lo_idx != 0 && row.dwForwardIfIndex == lo_idx) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_route_null");
        if (!pBestRt) { _ret = P18_MISSING; } else { _ret = pBestRt(lo4_addr, 0, NULL); }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_route2_v4_lo");
        if (!pBestRt2) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_INET dst, src; P18_MIB_IPFORWARD_ROW2 row;
            memset(&dst, 0, sizeof(dst)); memset(&src, 0, sizeof(src)); memset(&row, 0, sizeof(row));
            dst.Ipv4.sin_family = 2; dst.Ipv4.sin_addr = lo4_addr;
            DWORD r = pBestRt2(NULL, 0, NULL, &dst, 0, &row, &src);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "lo=%d src_lo=%d",
                     (lo_idx != 0 && row.InterfaceIndex == lo_idx) ? 1 : 0,
                     (src.si_family == 2 && src.Ipv4.sin_addr == lo4_addr) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_route2_v6_lo");
        if (!pBestRt2) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_INET dst, src; P18_MIB_IPFORWARD_ROW2 row;
            memset(&dst, 0, sizeof(dst)); memset(&src, 0, sizeof(src)); memset(&row, 0, sizeof(row));
            dst.Ipv6.sin6_family = 23; dst.Ipv6.sin6_addr[15] = 1;
            DWORD r = pBestRt2(NULL, 0, NULL, &dst, 0, &row, &src);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "lo=%d src_lo=%d",
                     (lo_idx != 0 && row.InterfaceIndex == lo_idx) ? 1 : 0,
                     (src.si_family == 23 && p18_is_v6_loopback(src.Ipv6.sin6_addr)) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_if_ex_v4_lo");
        if (!pBestIfEx) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = 2; sa.sin_addr = lo4_addr;
            DWORD idx = 0;
            DWORD r = pBestIfEx(&sa, &idx);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "lo=%d", (lo_idx != 0 && idx == lo_idx) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_if_ex_v6_lo");
        if (!pBestIfEx) { _ret = P18_MISSING; } else {
            P18_SOCKADDR_IN6 sa; memset(&sa, 0, sizeof(sa));
            sa.sin6_family = 23; sa.sin6_addr[15] = 1;
            DWORD idx = 0;
            DWORD r = pBestIfEx(&sa, &idx);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "lo=%d", (lo_idx != 0 && idx == lo_idx) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.best_if_ex_null");
        if (!pBestIfEx) { _ret = P18_MISSING; } else {
            DWORD idx = 0; _ret = pBestIfEx(NULL, &idx);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.forward_table2_v4");
        if (!pFwdTbl2 || !pFreeMib) { _ret = P18_MISSING; } else {
            P18_MIB_IPFORWARD_TABLE2 *ft = NULL;
            DWORD r = pFwdTbl2(2, &ft);
            int n = (r == 0 && ft && ft->NumEntries > 0) ? 1 : 0;
            if (ft) pFreeMib(ft);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "n=%d", n);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.route.forward_table2_v6");
        if (!pFwdTbl2 || !pFreeMib) { _ret = P18_MISSING; } else {
            P18_MIB_IPFORWARD_TABLE2 *ft = NULL;
            DWORD r = pFwdTbl2(23, &ft);
            int n = (r == 0 && ft && ft->NumEntries > 0) ? 1 : 0;
            if (ft) pFreeMib(ft);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "n=%d", n);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.stats.tcp_v4");
        if (!pTcpSt) { _ret = P18_MISSING; } else {
            P18_MIB_TCPSTATS ts; memset(&ts, 0, sizeof(ts));
            ULONG r = pTcpSt(&ts, 2);
            _ret = r;
            snprintf(_extra, sizeof(_extra), "rto_ok=%d", (ts.dwRtoAlgorithm >= 1 && ts.dwRtoAlgorithm <= 4) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.stats.udp_v4");
        if (!pUdpSt) { _ret = P18_MISSING; } else {
            P18_MIB_UDPSTATS us; memset(&us, 0, sizeof(us));
            _ret = pUdpSt(&us, 2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.stats.tcp_bad_af");
        if (!pTcpSt) { _ret = P18_MISSING; } else {
            P18_MIB_TCPSTATS ts; _ret = pTcpSt(&ts, 99);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.notify.ip_if_change_initial");
        if (!pNotifyIf || !pCancelN2) { _ret = P18_MISSING; } else {
            P18_IF_NOTIFY_CTX ctx; ctx.count = 0;
            HANDLE hn = NULL;
            DWORD r1 = pNotifyIf(0 /* AF_UNSPEC */, p18_ip_if_change_cb, &ctx, TRUE, &hn);
            DWORD r2 = (r1 == 0 && hn) ? pCancelN2(hn) : 0xFFFFFFFFu;
            _ret = r1;
            snprintf(_extra, sizeof(_extra), "h=%d cb=%d can=%lu",
                     hn != NULL ? 1 : 0, ctx.count > 0 ? 1 : 0, (unsigned long)r2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.iphlp.notify.cancel_null");
        if (!pCancelN2) { _ret = P18_MISSING; } else { _ret = pCancelN2(NULL); }
    PROBE_END();

    if (wsa_ok && pClean) pClean();
}

/* ================================================================== 3. p18.com.* */

/* Minimal static IUnknown dummy object for ClassFactory & ROT */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
} P18_DUMMY_OBJ;

static HRESULT WINAPI p18_dummy_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (p18_guid_eq(riid, &P18_IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((P18_DUMMY_OBJ *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p18_dummy_addref(void *self) { return (ULONG)InterlockedIncrement(&((P18_DUMMY_OBJ *)self)->refs); }
static ULONG WINAPI p18_dummy_release(void *self) { return (ULONG)InterlockedDecrement(&((P18_DUMMY_OBJ *)self)->refs); }
static void *p18_dummy_vtbl[3] = { (void *)p18_dummy_qi, (void *)p18_dummy_addref, (void *)p18_dummy_release };

/* Minimal static IClassFactory */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG creates;
    P18_DUMMY_OBJ *target;
} P18_CLASS_FACTORY;

static HRESULT WINAPI p18_cf_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (p18_guid_eq(riid, &P18_IID_IUnknown) || p18_guid_eq(riid, &P18_IID_IClassFactory)) {
        *ppv = self;
        InterlockedIncrement(&((P18_CLASS_FACTORY *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p18_cf_addref(void *self) { return (ULONG)InterlockedIncrement(&((P18_CLASS_FACTORY *)self)->refs); }
static ULONG WINAPI p18_cf_release(void *self) { return (ULONG)InterlockedDecrement(&((P18_CLASS_FACTORY *)self)->refs); }
static HRESULT WINAPI p18_cf_create(void *self, void *outer, const GUID *riid, void **ppv)
{
    P18_CLASS_FACTORY *cf = (P18_CLASS_FACTORY *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    InterlockedIncrement(&cf->creates);
    return p18_dummy_qi(cf->target, riid, ppv);
}
static HRESULT WINAPI p18_cf_lock(void *self, BOOL lock) { (void)self; (void)lock; return S_OK; }
static void *p18_cf_vtbl[5] = {
    (void *)p18_cf_qi, (void *)p18_cf_addref, (void *)p18_cf_release,
    (void *)p18_cf_create, (void *)p18_cf_lock
};

/* Minimal static IMallocSpy */
typedef struct {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG pre_alloc;
    volatile LONG post_alloc;
    volatile LONG pre_free;
    volatile LONG pre_realloc;
} P18_MALLOC_SPY;

static HRESULT WINAPI p18_spy_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (p18_guid_eq(riid, &P18_IID_IUnknown) || p18_guid_eq(riid, &P18_IID_IMallocSpy)) {
        *ppv = self;
        InterlockedIncrement(&((P18_MALLOC_SPY *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG   WINAPI p18_spy_addref(void *s) { return (ULONG)InterlockedIncrement(&((P18_MALLOC_SPY *)s)->refs); }
static ULONG   WINAPI p18_spy_release(void *s) { return (ULONG)InterlockedDecrement(&((P18_MALLOC_SPY *)s)->refs); }
static SIZE_T  WINAPI p18_spy_pre_alloc(void *s, SIZE_T cb) { InterlockedIncrement(&((P18_MALLOC_SPY *)s)->pre_alloc); return cb; }
static void   *WINAPI p18_spy_post_alloc(void *s, void *p) { InterlockedIncrement(&((P18_MALLOC_SPY *)s)->post_alloc); return p; }
static void   *WINAPI p18_spy_pre_free(void *s, void *p, BOOL sp) { (void)sp; InterlockedIncrement(&((P18_MALLOC_SPY *)s)->pre_free); return p; }
static void    WINAPI p18_spy_post_free(void *s, BOOL sp) { (void)s; (void)sp; }
static SIZE_T  WINAPI p18_spy_pre_realloc(void *s, void *p, SIZE_T cb, void **ppn, BOOL sp)
{
    (void)sp; InterlockedIncrement(&((P18_MALLOC_SPY *)s)->pre_realloc);
    if (ppn) *ppn = p;
    return cb;
}
static void   *WINAPI p18_spy_post_realloc(void *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static void   *WINAPI p18_spy_pre_getsize(void *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static SIZE_T  WINAPI p18_spy_post_getsize(void *s, SIZE_T cb, BOOL sp) { (void)s; (void)sp; return cb; }
static void   *WINAPI p18_spy_pre_didalloc(void *s, void *p, BOOL sp) { (void)s; (void)sp; return p; }
static int     WINAPI p18_spy_post_didalloc(void *s, void *p, BOOL sp, int f) { (void)s; (void)p; (void)sp; return f; }
static void    WINAPI p18_spy_pre_min(void *s) { (void)s; }
static void    WINAPI p18_spy_post_min(void *s) { (void)s; }
static void *p18_spy_vtbl[15] = {
    (void *)p18_spy_qi, (void *)p18_spy_addref, (void *)p18_spy_release,
    (void *)p18_spy_pre_alloc, (void *)p18_spy_post_alloc,
    (void *)p18_spy_pre_free, (void *)p18_spy_post_free,
    (void *)p18_spy_pre_realloc, (void *)p18_spy_post_realloc,
    (void *)p18_spy_pre_getsize, (void *)p18_spy_post_getsize,
    (void *)p18_spy_pre_didalloc, (void *)p18_spy_post_didalloc,
    (void *)p18_spy_pre_min, (void *)p18_spy_post_min
};

/* Minimal COM object for CreateDispTypeInfo + DispInvoke */
typedef struct {
    void **lpVtbl;
    LONG   prop_val;
} P18_DISP_OBJ;

static HRESULT WINAPI p18_disp_qi(void *s, const GUID *r, void **ppv) { (void)s; (void)r; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI p18_disp_ar(void *s) { (void)s; return 1; }
static ULONG   WINAPI p18_disp_rl(void *s) { (void)s; return 1; }
static LONG    WINAPI p18_disp_add(void *s, LONG a, LONG b) { (void)s; return a + b; }
static LONG    WINAPI p18_disp_get_val(void *s) { return ((P18_DISP_OBJ *)s)->prop_val; }
static void    WINAPI p18_disp_put_val(void *s, LONG v) { ((P18_DISP_OBJ *)s)->prop_val = v; }
static LONG    WINAPI p18_disp_sub(void *s, LONG x, LONG y) { (void)s; return x - y; }
static void *p18_disp_vtbl[7] = {
    (void *)p18_disp_qi, (void *)p18_disp_ar, (void *)p18_disp_rl,
    (void *)p18_disp_add, (void *)p18_disp_get_val, (void *)p18_disp_put_val, (void *)p18_disp_sub
};

static P18_NOINLINE void p18_com_deep(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoRegCls)(const GUID *, void *, DWORD, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_CoRevCls)(DWORD);
    typedef HRESULT (WINAPI *fn_CoGetCls)(const GUID *, DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CoCreateInst)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CoRegSpy)(void *);
    typedef HRESULT (WINAPI *fn_CoRevSpy)(void);
    typedef void   *(WINAPI *fn_CoAlloc)(SIZE_T);
    typedef void   *(WINAPI *fn_CoRealloc)(void *, SIZE_T);
    typedef void    (WINAPI *fn_CoFree)(void *);
    typedef HRESULT (WINAPI *fn_CreateDispTI)(P18_INTERFACEDATA *, LCID, void **);
    typedef HRESULT (WINAPI *fn_DispGetIDs)(void *, WCHAR **, UINT, LONG *);
    typedef HRESULT (WINAPI *fn_DispInvoke)(void *, void *, LONG, WORD, P18_DISPPARAMS *, P18_VARIANT *, P18_EXCEPINFO *, UINT *);
    typedef WCHAR  *(WINAPI *fn_SysAlloc)(const WCHAR *);
    typedef void    (WINAPI *fn_SysFree)(WCHAR *);
    typedef HRESULT (WINAPI *fn_CreateBindCtx)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_CreateFileMk)(const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_CreateItemMk)(const WCHAR *, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_CreateAntiMk)(void **);
    typedef HRESULT (WINAPI *fn_GetROT)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_StgCreateEx)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_PropVarCopy)(P18_VARIANT *, const P18_VARIANT *);
    typedef HRESULT (WINAPI *fn_PropVarClear)(P18_VARIANT *);
    typedef int     (WINAPI *fn_PropVarCmpEx)(const P18_VARIANT *, const P18_VARIANT *, int, int);
    typedef HRESULT (WINAPI *fn_PSKeyFromName)(const WCHAR *, P18_PROPERTYKEY *);
    typedef HRESULT (WINAPI *fn_CreateStmHGlob)(HGLOBAL, BOOL, void **);

    fn_CoInitEx      pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit      pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoRegCls      pRegCls   = (fn_CoRegCls)gpa("ole32.dll", "CoRegisterClassObject");
    fn_CoRevCls      pRevCls   = (fn_CoRevCls)gpa("ole32.dll", "CoRevokeClassObject");
    fn_CoGetCls      pGetCls   = (fn_CoGetCls)gpa("ole32.dll", "CoGetClassObject");
    fn_CoCreateInst  pCoCI     = (fn_CoCreateInst)gpa("ole32.dll", "CoCreateInstance");
    fn_CoRegSpy      pRegSpy   = (fn_CoRegSpy)gpa("ole32.dll", "CoRegisterMallocSpy");
    fn_CoRevSpy      pRevSpy   = (fn_CoRevSpy)gpa("ole32.dll", "CoRevokeMallocSpy");
    fn_CoAlloc       pCoAlloc  = (fn_CoAlloc)gpa("ole32.dll", "CoTaskMemAlloc");
    fn_CoRealloc     pCoReall  = (fn_CoRealloc)gpa("ole32.dll", "CoTaskMemRealloc");
    fn_CoFree        pCoFree   = (fn_CoFree)gpa("ole32.dll", "CoTaskMemFree");
    fn_CreateDispTI  pDispTI   = (fn_CreateDispTI)gpa("oleaut32.dll", "CreateDispTypeInfo");
    fn_DispGetIDs    pDispIDs  = (fn_DispGetIDs)gpa("oleaut32.dll", "DispGetIDsOfNames");
    fn_DispInvoke    pDispInv  = (fn_DispInvoke)gpa("oleaut32.dll", "DispInvoke");
    fn_SysAlloc      pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree       pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_CreateBindCtx pBindCtx  = (fn_CreateBindCtx)gpa("ole32.dll", "CreateBindCtx");
    fn_CreateFileMk  pFileMk   = (fn_CreateFileMk)gpa("ole32.dll", "CreateFileMoniker");
    fn_CreateItemMk  pItemMk   = (fn_CreateItemMk)gpa("ole32.dll", "CreateItemMoniker");
    fn_CreateAntiMk  pAntiMk   = (fn_CreateAntiMk)gpa("ole32.dll", "CreateAntiMoniker");
    fn_GetROT        pGetROT   = (fn_GetROT)gpa("ole32.dll", "GetRunningObjectTable");
    fn_StgCreateEx   pStgCre   = (fn_StgCreateEx)gpa("ole32.dll", "StgCreateStorageEx");
    fn_PropVarCopy   pPVCopy   = (fn_PropVarCopy)gpa("ole32.dll", "PropVariantCopy");
    fn_PropVarClear  pPVClear  = (fn_PropVarClear)gpa("ole32.dll", "PropVariantClear");
    fn_PropVarCmpEx  pPVCmp    = (fn_PropVarCmpEx)gpa("propsys.dll", "PropVariantCompareEx");
    fn_PSKeyFromName pPSKey    = (fn_PSKeyFromName)gpa("propsys.dll", "PSGetPropertyKeyFromName");
    fn_CreateStmHGlob pCreStm  = (fn_CreateStmHGlob)gpa("ole32.dll", "CreateStreamOnHGlobal");

    HRESULT co = pCoInit ? pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */) : E_FAIL;

    /* ---- 3A. CoRegisterClassObject / Revoke / GetClassObject + IMallocSpy (12 probes) ---- */
    {
        static P18_DUMMY_OBJ d1 = { p18_dummy_vtbl, 1 };
        static P18_DUMMY_OBJ d2 = { p18_dummy_vtbl, 1 };
        static P18_CLASS_FACTORY cf1 = { p18_cf_vtbl, 1, 0, &d1 };
        static P18_CLASS_FACTORY cf2 = { p18_cf_vtbl, 1, 0, &d2 };
        cf1.creates = 0; cf2.creates = 0;
        volatile DWORD reg1 = 0, reg2 = 0;

        PROBE_BEGIN("p18.com.cls.register_multi");
            if (!pRegCls) { _ret = P18_MISSING; } else {
                DWORD reg = 0;
                HRESULT hr = pRegCls(&P18_CLSID_TestMulti, &cf1, 1 /* CLSCTX_INPROC_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &reg);
                reg1 = reg;
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "reg=%d", reg != 0 ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.get_class_object");
            if (!pGetCls || !reg1) { _ret = P18_MISSING; } else {
                void *pcf = NULL;
                HRESULT hr = pGetCls(&P18_CLSID_TestMulti, 1, NULL, &P18_IID_IClassFactory, &pcf);
                int same = (pcf == (void *)&cf1);
                P18_REL(pcf);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "same=%d", same);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.cocreate_multi_1");
            if (!pCoCI || !reg1) { _ret = P18_MISSING; } else {
                void *obj = NULL;
                HRESULT hr = pCoCI(&P18_CLSID_TestMulti, NULL, 1, &P18_IID_IUnknown, &obj);
                int ok = (obj != NULL);
                P18_REL(obj);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d cnt=%ld", ok, (long)cf1.creates);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.cocreate_multi_2");
            if (!pCoCI || !reg1) { _ret = P18_MISSING; } else {
                void *obj = NULL;
                HRESULT hr = pCoCI(&P18_CLSID_TestMulti, NULL, 1, &P18_IID_IUnknown, &obj);
                int ok = (obj != NULL);
                P18_REL(obj);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d cnt=%ld", ok, (long)cf1.creates);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.revoke_multi");
            if (!pRevCls || !reg1) { _ret = P18_MISSING; } else {
                HRESULT hr = pRevCls(reg1);
                reg1 = 0;
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.after_revoke_notreg");
            if (!pCoCI) { _ret = P18_MISSING; } else {
                void *obj = NULL;
                HRESULT hr = pCoCI(&P18_CLSID_TestMulti, NULL, 1, &P18_IID_IUnknown, &obj);
                P18_REL(obj);
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.revoke_bogus");
            if (!pRevCls) { _ret = P18_MISSING; } else {
                _ret = (uint32_t)pRevCls(0x7FFFFFFFu);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.register_singleuse");
            if (!pRegCls || !pCoCI) { _ret = P18_MISSING; } else {
                DWORD reg = 0;
                HRESULT hr = pRegCls(&P18_CLSID_TestSingle, &cf2, 1, 0 /* REGCLS_SINGLEUSE */, &reg);
                reg2 = reg;
                void *obj = NULL;
                HRESULT hr2 = SUCCEEDED(hr) ? pCoCI(&P18_CLSID_TestSingle, NULL, 1, &P18_IID_IUnknown, &obj) : hr;
                P18_REL(obj);
                _ret = (uint32_t)hr2;
                snprintf(_extra, sizeof(_extra), "reg=%d cnt=%ld", reg != 0 ? 1 : 0, (long)cf2.creates);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.cls.singleuse_second_call");
            if (!pCoCI || !reg2) { _ret = P18_MISSING; } else {
                void *obj = NULL;
                HRESULT hr = pCoCI(&P18_CLSID_TestSingle, NULL, 1, &P18_IID_IUnknown, &obj);
                P18_REL(obj);
                if (pRevCls) pRevCls(reg2);
                reg2 = 0;
                _ret = (uint32_t)hr;
            }
        PROBE_END();
        if (reg2 && pRevCls) pRevCls(reg2);

        static P18_MALLOC_SPY spy = { p18_spy_vtbl, 1, 0, 0, 0, 0 };
        spy.pre_alloc = 0; spy.post_alloc = 0; spy.pre_free = 0; spy.pre_realloc = 0;
        volatile int spy_reg = 0;

        PROBE_BEGIN("p18.com.spy.register");
            if (!pRegSpy) { _ret = P18_MISSING; } else {
                HRESULT hr = pRegSpy(&spy);
                if (SUCCEEDED(hr)) spy_reg = 1;
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.spy.hooks_called");
            if (!spy_reg || !pCoAlloc || !pCoReall || !pCoFree) { _ret = P18_MISSING; } else {
                void *p = pCoAlloc(64);
                void *p2 = p ? pCoReall(p, 128) : NULL;
                pCoFree(p2 ? p2 : p);
                _ret = (spy.pre_alloc >= 1 && spy.post_alloc >= 1 &&
                        spy.pre_realloc >= 1 && spy.pre_free >= 1) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.spy.register_twice_and_revoke");
            if (!pRegSpy || !pRevSpy) { _ret = P18_MISSING; } else {
                HRESULT hdup = spy_reg ? pRegSpy(&spy) : E_FAIL;
                HRESULT hrev1 = spy_reg ? pRevSpy() : E_FAIL;
                spy_reg = 0;
                HRESULT hrev2 = pRevSpy();
                _ret = (uint32_t)hdup;
                snprintf(_extra, sizeof(_extra), "rev1=0x%08lx rev2=0x%08lx",
                         (unsigned long)(uint32_t)hrev1, (unsigned long)(uint32_t)hrev2);
            }
        PROBE_END();
        if (spy_reg && pRevSpy) pRevSpy();
    }

    /* ---- 3B. CreateDispTypeInfo + DispGetIDsOfNames + DispInvoke (12 probes) ---- */
    {
        static WCHAR nm_add[] = L"Add", nm_a[] = L"a", nm_b[] = L"b";
        static WCHAR nm_val[] = L"Value", nm_v[] = L"v";
        static WCHAR nm_sub[] = L"Sub", nm_x[] = L"x", nm_y[] = L"y";
        static P18_PARAMDATA p_add[2] = { {nm_a, 3 /* VT_I4 */}, {nm_b, 3} };
        static P18_PARAMDATA p_put[1] = { {nm_v, 3} };
        static P18_PARAMDATA p_sub[2] = { {nm_x, 3}, {nm_y, 3} };
        static P18_METHODDATA meths[4] = {
            { nm_add, p_add, 10, 3, 4 /* CC_STDCALL */, 2, 1 /* DISPATCH_METHOD */,      3 /* VT_I4 */ },
            { nm_val, NULL,  20, 4, 4,                  0, 2 /* DISPATCH_PROPERTYGET */, 3 },
            { nm_val, p_put, 20, 5, 4,                  1, 4 /* DISPATCH_PROPERTYPUT */, 0 /* VT_EMPTY */ },
            { nm_sub, p_sub, 30, 6, 4,                  2, 1,                            3 }
        };
        static P18_INTERFACEDATA idata = { meths, 4 };
        P18_DISP_OBJ dobj = { p18_disp_vtbl, 0 };
        void * volatile ti = NULL;

        PROBE_BEGIN("p18.com.disp.create_typeinfo");
            if (!pDispTI) { _ret = P18_MISSING; } else {
                void *t = NULL;
                HRESULT hr = pDispTI(&idata, 0x0400 /* LOCALE_USER_DEFAULT */, &t);
                ti = t;
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", t != NULL ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.getids_exact");
            if (!pDispIDs || !ti) { _ret = P18_MISSING; } else {
                WCHAR *names[1] = { nm_add }; LONG id = -99;
                HRESULT hr = pDispIDs(ti, names, 1, &id);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "id=%ld", (long)id);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.getids_case_insensitive");
            if (!pDispIDs || !ti) { _ret = P18_MISSING; } else {
                WCHAR mix[] = L"aDd"; WCHAR *names[1] = { mix }; LONG id = -99;
                HRESULT hr = pDispIDs(ti, names, 1, &id);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "id=%ld", (long)id);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.getids_with_param_names");
            if (!pDispIDs || !ti) { _ret = P18_MISSING; } else {
                WCHAR *names[3] = { nm_sub, nm_x, nm_y }; LONG ids[3] = {-9, -9, -9};
                HRESULT hr = pDispIDs(ti, names, 3, ids);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ids=%ld,%ld,%ld", (long)ids[0], (long)ids[1], (long)ids[2]);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.getids_unknown");
            if (!pDispIDs || !ti) { _ret = P18_MISSING; } else {
                WCHAR bad[] = L"NoSuchMethodP18"; WCHAR *names[1] = { bad }; LONG id = 99;
                HRESULT hr = pDispIDs(ti, names, 1, &id);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "id=%ld", (long)id);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_method_positional");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_VARIANT args[2], res; memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
                args[0].vt = 3; args[0].u.lVal = 3;  /* y (reverse order) */
                args[1].vt = 3; args[1].u.lVal = 10; /* x */
                P18_DISPPARAMS dp = { args, NULL, 2, 0 };
                HRESULT hr = pDispInv(&dobj, ti, 30, 1, &dp, &res, NULL, NULL);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "vt=%u val=%ld", (unsigned)res.vt, (long)res.u.lVal);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_method_named_args");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_VARIANT args[2], res; memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
                LONG nids[2] = { 1 /* y */, 0 /* x */ };
                args[0].vt = 3; args[0].u.lVal = 3;
                args[1].vt = 3; args[1].u.lVal = 10;
                P18_DISPPARAMS dp = { args, nids, 2, 2 };
                HRESULT hr = pDispInv(&dobj, ti, 30, 1, &dp, &res, NULL, NULL);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "vt=%u val=%ld", (unsigned)res.vt, (long)res.u.lVal);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_bstr_to_i4_coercion");
            if (!pDispInv || !ti || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
                P18_VARIANT args[2], res; memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
                WCHAR *b1 = pSysAlloc(L"17"), *b2 = pSysAlloc(L"25");
                args[0].vt = 8 /* VT_BSTR */; args[0].u.bstrVal = b2;
                args[1].vt = 8;               args[1].u.bstrVal = b1;
                P18_DISPPARAMS dp = { args, NULL, 2, 0 };
                HRESULT hr = pDispInv(&dobj, ti, 10, 1, &dp, &res, NULL, NULL);
                pSysFree(b1); pSysFree(b2);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "vt=%u val=%ld", (unsigned)res.vt, (long)res.u.lVal);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_propput_and_get");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_VARIANT arg, res; memset(&arg, 0, sizeof(arg)); memset(&res, 0, sizeof(res));
                arg.vt = 3; arg.u.lVal = 123;
                LONG put_id = -3 /* DISPID_PROPERTYPUT */;
                P18_DISPPARAMS dp_put = { &arg, &put_id, 1, 1 };
                HRESULT h1 = pDispInv(&dobj, ti, 20, 4 /* PROPERTYPUT */, &dp_put, NULL, NULL, NULL);
                P18_DISPPARAMS dp_get = { NULL, NULL, 0, 0 };
                HRESULT h2 = pDispInv(&dobj, ti, 20, 2 /* PROPERTYGET */, &dp_get, &res, NULL, NULL);
                _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
                snprintf(_extra, sizeof(_extra), "h1=0x%08lx val=%ld", (unsigned long)(uint32_t)h1, (long)res.u.lVal);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_bad_param_count");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_VARIANT args[3], res; memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
                args[0].vt = 3; args[1].vt = 3; args[2].vt = 3;
                P18_DISPPARAMS dp = { args, NULL, 3, 0 };
                _ret = (uint32_t)pDispInv(&dobj, ti, 10, 1, &dp, &res, NULL, NULL);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_param_not_optional");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_VARIANT args[2], res; memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
                args[0].vt = 10 /* VT_ERROR */; args[0].u.lVal = (LONG)0x80020004u /* DISP_E_PARAMNOTFOUND */;
                args[1].vt = 3; args[1].u.lVal = 5;
                P18_DISPPARAMS dp = { args, NULL, 2, 0 };
                _ret = (uint32_t)pDispInv(&dobj, ti, 10, 1, &dp, &res, NULL, NULL);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.disp.invoke_unknown_dispid");
            if (!pDispInv || !ti) { _ret = P18_MISSING; } else {
                P18_DISPPARAMS dp = { NULL, NULL, 0, 0 };
                _ret = (uint32_t)pDispInv(&dobj, ti, 9999, 1, &dp, NULL, NULL, NULL);
            }
        PROBE_END();

        { void *t = ti; P18_REL(t); ti = NULL; }
    }

    /* ---- 3C. Live Monikers & ROT (12 probes) ---- */
    {
        typedef HRESULT (WINAPI *fn_MkCompose)(void *, void *, BOOL, void **);
        typedef HRESULT (WINAPI *fn_MkIsEqual)(void *, void *);
        typedef HRESULT (WINAPI *fn_MkHash)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_MkRelPath)(void *, void *, void **);
        typedef HRESULT (WINAPI *fn_MkGetDisp)(void *, void *, void *, WCHAR **);
        typedef HRESULT (WINAPI *fn_RotReg)(void *, DWORD, void *, void *, DWORD *);
        typedef HRESULT (WINAPI *fn_RotRev)(void *, DWORD);
        typedef HRESULT (WINAPI *fn_RotIsRun)(void *, void *);
        typedef HRESULT (WINAPI *fn_RotGetObj)(void *, void *, void **);

        void * volatile bc = NULL, * volatile mk1 = NULL, * volatile mk1b = NULL;
        void * volatile mk2 = NULL, * volatile mkComp = NULL;
        if (pBindCtx) { void *b = NULL; if (SUCCEEDED(pBindCtx(0, &b))) bc = b; }

        PROBE_BEGIN("p18.com.mk.file_create_display");
            if (!pFileMk || !bc || !pCoFree) { _ret = P18_MISSING; } else {
                void *m = NULL;
                HRESULT hr = pFileMk(L"C:\\Alpha\\Beta\\doc.txt", &m);
                mk1 = m;
                WCHAR *disp = NULL; int eq = 0;
                if (SUCCEEDED(hr) && m) {
                    hr = ((fn_MkGetDisp)P18_VTBL(m)[20])(m, bc, NULL, &disp);
                    if (SUCCEEDED(hr) && disp) {
                        eq = (_wcsicmp(disp, L"C:\\Alpha\\Beta\\doc.txt") == 0);
                        pCoFree(disp);
                    }
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "eq=%d", eq);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.file_is_equal");
            if (!pFileMk || !mk1) { _ret = P18_MISSING; } else {
                void *m = NULL;
                HRESULT hr = pFileMk(L"C:\\alpha\\beta\\DOC.TXT", &m);
                mk1b = m;
                _ret = (uint32_t)(SUCCEEDED(hr) && m ? ((fn_MkIsEqual)P18_VTBL(mk1)[13])(mk1, m) : hr);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.file_not_equal");
            if (!pFileMk || !mk1) { _ret = P18_MISSING; } else {
                void *m = NULL;
                HRESULT hr = pFileMk(L"C:\\Alpha\\other.txt", &m);
                mk2 = m;
                _ret = (uint32_t)(SUCCEEDED(hr) && m ? ((fn_MkIsEqual)P18_VTBL(mk1)[13])(mk1, m) : hr);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.file_hash_consistent");
            if (!mk1 || !mk1b) { _ret = P18_MISSING; } else {
                DWORD h1 = 0, h2 = 1;
                HRESULT r1 = ((fn_MkHash)P18_VTBL(mk1)[14])(mk1, &h1);
                HRESULT r2 = ((fn_MkHash)P18_VTBL(mk1b)[14])(mk1b, &h2);
                _ret = (uint32_t)(SUCCEEDED(r1) ? r2 : r1);
                snprintf(_extra, sizeof(_extra), "eq=%d", h1 == h2 ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.file_relative_path");
            if (!mk1 || !mk2 || !bc || !pCoFree) { _ret = P18_MISSING; } else {
                void *rel = NULL; WCHAR *disp = NULL; int eq = 0;
                HRESULT hr = ((fn_MkRelPath)P18_VTBL(mk1)[19])(mk1, mk2, &rel);
                if (SUCCEEDED(hr) && rel) {
                    if (SUCCEEDED(((fn_MkGetDisp)P18_VTBL(rel)[20])(rel, bc, NULL, &disp)) && disp) {
                        eq = (_wcsicmp(disp, L"..\\other.txt") == 0);
                        pCoFree(disp);
                    }
                    P18_REL(rel);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "eq=%d", eq);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.item_compose");
            if (!pItemMk || !mk1 || !bc || !pCoFree) { _ret = P18_MISSING; } else {
                void *mi = NULL, *mc = NULL; WCHAR *disp = NULL; int eq = 0;
                HRESULT hr = pItemMk(L"!", L"Sheet1", &mi);
                if (SUCCEEDED(hr) && mi) {
                    hr = ((fn_MkCompose)P18_VTBL(mk1)[11])(mk1, mi, FALSE, &mc);
                    mkComp = mc;
                    if (SUCCEEDED(hr) && mc) {
                        if (SUCCEEDED(((fn_MkGetDisp)P18_VTBL(mc)[20])(mc, bc, NULL, &disp)) && disp) {
                            eq = (_wcsicmp(disp, L"C:\\Alpha\\Beta\\doc.txt!Sheet1") == 0);
                            pCoFree(disp);
                        }
                    }
                    P18_REL(mi);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "eq=%d", eq);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mk.anti_cancel");
            if (!pAntiMk || !mkComp || !mk1) { _ret = P18_MISSING; } else {
                void *ma = NULL, *mr = NULL; HRESULT heq = E_FAIL;
                HRESULT hr = pAntiMk(&ma);
                if (SUCCEEDED(hr) && ma) {
                    hr = ((fn_MkCompose)P18_VTBL(mkComp)[11])(mkComp, ma, FALSE, &mr);
                    if (SUCCEEDED(hr) && mr) {
                        heq = ((fn_MkIsEqual)P18_VTBL(mr)[13])(mr, mk1);
                        P18_REL(mr);
                    }
                    P18_REL(ma);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "eq=0x%08lx", (unsigned long)(uint32_t)heq);
            }
        PROBE_END();

        void * volatile rot = NULL, * volatile mkRot = NULL;
        volatile DWORD rot_cookie = 0;
        static P18_DUMMY_OBJ rot_obj = { p18_dummy_vtbl, 1 };

        PROBE_BEGIN("p18.com.rot.get_rot");
            if (!pGetROT) { _ret = P18_MISSING; } else {
                void *r = NULL;
                HRESULT hr = pGetROT(0, &r);
                rot = r;
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", r != NULL ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.rot.register");
            if (!rot || !pItemMk) { _ret = P18_MISSING; } else {
                WCHAR iname[64];
                swprintf(iname, P18_N(iname), L"P18RotObj_%lu", (unsigned long)GetCurrentProcessId());
                void *m = NULL; DWORD ck = 0;
                HRESULT hr = pItemMk(L"!", iname, &m);
                mkRot = m;
                if (SUCCEEDED(hr) && m) {
                    hr = ((fn_RotReg)P18_VTBL(rot)[3])(rot, 1 /* ROTFLAGS_REGISTRATIONKEEPSALIVE */, &rot_obj, m, &ck);
                    rot_cookie = ck;
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ck=%d", ck != 0 ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.rot.is_running");
            if (!rot || !mkRot || !rot_cookie) { _ret = P18_MISSING; } else {
                _ret = (uint32_t)((fn_RotIsRun)P18_VTBL(rot)[5])(rot, mkRot);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.rot.get_object");
            if (!rot || !mkRot || !rot_cookie) { _ret = P18_MISSING; } else {
                void *u = NULL;
                HRESULT hr = ((fn_RotGetObj)P18_VTBL(rot)[6])(rot, mkRot, &u);
                int ok = (u != NULL);
                P18_REL(u);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.rot.revoke_and_gone");
            if (!rot || !mkRot || !rot_cookie) { _ret = P18_MISSING; } else {
                HRESULT hrev = ((fn_RotRev)P18_VTBL(rot)[4])(rot, rot_cookie);
                rot_cookie = 0;
                HRESULT hrun = ((fn_RotIsRun)P18_VTBL(rot)[5])(rot, mkRot);
                void *u = NULL;
                HRESULT hget = ((fn_RotGetObj)P18_VTBL(rot)[6])(rot, mkRot, &u);
                P18_REL(u);
                _ret = (uint32_t)hrev;
                snprintf(_extra, sizeof(_extra), "run=0x%lx get=0x%08lx",
                         (unsigned long)(uint32_t)hrun, (unsigned long)(uint32_t)hget);
            }
        PROBE_END();

        if (rot && rot_cookie) ((fn_RotRev)P18_VTBL(rot)[4])(rot, rot_cookie);
        { void *p = mkRot; P18_REL(p); p = rot; P18_REL(p); p = mkComp; P18_REL(p);
          p = mk2; P18_REL(p); p = mk1b; P18_REL(p); p = mk1; P18_REL(p); p = bc; P18_REL(p); }
    }

    /* ---- 3D. IPropertySetStorage / IPropertyStorage / PropVariant* / propsys (12 probes) ---- */
    {
        typedef HRESULT (WINAPI *fn_PssCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *fn_PssOpen)(void *, const GUID *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_PsRead)(void *, ULONG, const P18_PROPSPEC *, P18_VARIANT *);
        typedef HRESULT (WINAPI *fn_PsWrite)(void *, ULONG, const P18_PROPSPEC *, const P18_VARIANT *, ULONG);
        typedef HRESULT (WINAPI *fn_PsCommit)(void *, DWORD);

        WCHAR stg_path[MAX_PATH];
        swprintf(stg_path, MAX_PATH, L"%ls\\tt_p18_prop_%lu.stg", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(stg_path);

        void * volatile pss = NULL, * volatile ps = NULL, * volatile ps2 = NULL;
        P18_PROPSPEC specs[6];
        for (int i = 0; i < 6; i++) { specs[i].ulKind = 1 /* PRSPEC_PROPID */; specs[i].u.propid = (ULONG)(2 + i); }

        PROBE_BEGIN("p18.com.prop.stg_create");
            if (!pStgCre) { _ret = P18_MISSING; } else {
                void *s = NULL;
                HRESULT hr = pStgCre(stg_path, 0x00001012u /* CREATE|RW|SHARE_EXCL */, 0 /* STGFMT_STORAGE */,
                                     0, NULL, NULL, &P18_IID_IPropertySetStorage, &s);
                pss = s;
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.create_set");
            if (!pss) { _ret = P18_MISSING; } else {
                void *p = NULL;
                HRESULT hr = ((fn_PssCreate)P18_VTBL(pss)[3])(pss, &P18_FMTID_UserDefined, NULL, 0, 0x00001012u, &p);
                ps = p;
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.write_multi");
            if (!ps) { _ret = P18_MISSING; } else {
                P18_VARIANT vals[6]; memset(vals, 0, sizeof(vals));
                static WCHAR s_hello[] = L"HelloProp";
                static unsigned char blob_b[4] = {0xDE, 0xAD, 0xBE, 0xEF};
                static ULONG vec_u4[3] = {10, 20, 30};
                vals[0].vt = 3;  vals[0].u.lVal = -42;
                vals[1].vt = 31; vals[1].u.pwszVal = s_hello;
                vals[2].vt = 64; vals[2].u.filetime.dwLowDateTime = 0x11223344u; vals[2].u.filetime.dwHighDateTime = 0x01D00000u;
                vals[3].vt = 11; vals[3].u.boolVal = -1;
                vals[4].vt = 65; vals[4].u.blob.cbSize = 4; vals[4].u.blob.pBlobData = blob_b;
                vals[5].vt = 0x1013 /* VT_VECTOR|VT_UI4 */; vals[5].u.caul.cElems = 3; vals[5].u.caul.pElems = vec_u4;
                _ret = (uint32_t)((fn_PsWrite)P18_VTBL(ps)[4])(ps, 6, specs, vals, 2);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.commit_reopen_read");
            if (!pss || !ps || !pPVClear) { _ret = P18_MISSING; } else {
                HRESULT hc = ((fn_PsCommit)P18_VTBL(ps)[9])(ps, 0);
                { void *p = ps; P18_REL(p); ps = NULL; }
                void *p2 = NULL;
                HRESULT ho = ((fn_PssOpen)P18_VTBL(pss)[4])(pss, &P18_FMTID_UserDefined, 0x00000010u /* READ|SHARE_EXCL */, &p2);
                ps2 = p2;
                P18_VARIANT out[6]; memset(out, 0, sizeof(out));
                HRESULT hr = (SUCCEEDED(ho) && p2) ? ((fn_PsRead)P18_VTBL(p2)[3])(p2, 6, specs, out) : ho;
                int m = 0;
                if (SUCCEEDED(hr)) {
                    if (out[0].vt == 3 && out[0].u.lVal == -42) m |= 1;
                    if (out[1].vt == 31 && out[1].u.pwszVal && wcscmp(out[1].u.pwszVal, L"HelloProp") == 0) m |= 2;
                    if (out[2].vt == 64 && out[2].u.filetime.dwLowDateTime == 0x11223344u && out[2].u.filetime.dwHighDateTime == 0x01D00000u) m |= 4;
                    if (out[3].vt == 11 && out[3].u.boolVal == -1) m |= 8;
                    if (out[4].vt == 65 && out[4].u.blob.cbSize == 4 && out[4].u.blob.pBlobData &&
                        out[4].u.blob.pBlobData[0] == 0xDE && out[4].u.blob.pBlobData[3] == 0xEF) m |= 16;
                    if (out[5].vt == 0x1013 && out[5].u.caul.cElems == 3 && out[5].u.caul.pElems &&
                        out[5].u.caul.pElems[0] == 10 && out[5].u.caul.pElems[2] == 30) m |= 32;
                }
                for (int i = 0; i < 6; i++) pPVClear(&out[i]);
                _ret = (uint32_t)(SUCCEEDED(hc) ? hr : hc);
                snprintf(_extra, sizeof(_extra), "mask=0x%x", m);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.read_missing");
            if (!ps2 || !pPVClear) { _ret = P18_MISSING; } else {
                P18_PROPSPEC ms; ms.ulKind = 1; ms.u.propid = 999;
                P18_VARIANT v; memset(&v, 0, sizeof(v));
                HRESULT hr = ((fn_PsRead)P18_VTBL(ps2)[3])(ps2, 1, &ms, &v);
                unsigned vt = v.vt;
                pPVClear(&v);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "vt=%u", vt);
            }
        PROBE_END();

        { void *p = ps2; P18_REL(p); ps2 = NULL; p = ps; P18_REL(p); ps = NULL; p = pss; P18_REL(p); pss = NULL; }
        DeleteFileW(stg_path);

        PROBE_BEGIN("p18.com.prop.variant_copy_clear");
            if (!pPVCopy || !pPVClear) { _ret = P18_MISSING; } else {
                WCHAR s[] = L"DeepCopyMe";
                P18_VARIANT src, dst; memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));
                src.vt = 31; src.u.pwszVal = s;
                HRESULT h1 = pPVCopy(&dst, &src);
                int deep = (SUCCEEDED(h1) && dst.vt == 31 && dst.u.pwszVal && dst.u.pwszVal != s && wcscmp(dst.u.pwszVal, s) == 0);
                HRESULT h2 = pPVClear(&dst);
                _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
                snprintf(_extra, sizeof(_extra), "deep=%d vt=%u", deep, (unsigned)dst.vt);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.variant_copy_vector");
            if (!pPVCopy || !pPVClear) { _ret = P18_MISSING; } else {
                ULONG arr[3] = {100, 200, 300};
                P18_VARIANT src, dst; memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst));
                src.vt = 0x1013; src.u.caul.cElems = 3; src.u.caul.pElems = arr;
                HRESULT h1 = pPVCopy(&dst, &src);
                int ok = (SUCCEEDED(h1) && dst.vt == 0x1013 && dst.u.caul.cElems == 3 &&
                          dst.u.caul.pElems != arr && dst.u.caul.pElems[1] == 200);
                HRESULT h2 = pPVClear(&dst);
                _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.prop.variant_clear_empty");
            if (!pPVClear) { _ret = P18_MISSING; } else {
                P18_VARIANT e; memset(&e, 0, sizeof(e));
                _ret = (uint32_t)pPVClear(&e);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.propsys.compare_i4");
            if (!pPVCmp) { _ret = P18_MISSING; } else {
                P18_VARIANT a, b, c; memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b)); memset(&c, 0, sizeof(c));
                a.vt = 3; a.u.lVal = 10; b.vt = 3; b.u.lVal = 20; c.vt = 3; c.u.lVal = 30;
                int s1 = p18_sign(pPVCmp(&a, &b, 0, 0));
                int s2 = p18_sign(pPVCmp(&b, &b, 0, 0));
                int s3 = p18_sign(pPVCmp(&c, &b, 0, 0));
                _ret = (s1 == -1 && s2 == 0 && s3 == 1) ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "s=%d,%d,%d", s1, s2, s3);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.propsys.compare_lpwstr");
            if (!pPVCmp) { _ret = P18_MISSING; } else {
                WCHAR lo[] = L"abc", hi[] = L"ABC";
                P18_VARIANT a, b; memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
                a.vt = 31; a.u.pwszVal = lo; b.vt = 31; b.u.pwszVal = hi;
                int ci = p18_sign(pPVCmp(&a, &b, 0, 0));
                int cs = p18_sign(pPVCmp(&a, &b, 0, 0x10 /* PVCF_USESTRCMP */));
                _ret = (ci == 0 && cs != 0) ? 1 : 0;
                snprintf(_extra, sizeof(_extra), "ci=%d cs=%d", ci, cs);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.propsys.key_from_name_title");
            if (!pPSKey) { _ret = P18_MISSING; } else {
                P18_PROPERTYKEY pk; memset(&pk, 0, sizeof(pk));
                HRESULT hr = pPSKey(L"System.Title", &pk);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "pid=%lu fmt=%d", (unsigned long)pk.pid,
                         p18_guid_eq(&pk.fmtid, &P18_FMTID_SummaryInfo));
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.propsys.key_from_name_bad");
            if (!pPSKey) { _ret = P18_MISSING; } else {
                P18_PROPERTYKEY pk; memset(&pk, 0, sizeof(pk));
                _ret = (uint32_t)pPSKey(L"System.__NoSuchPropP18__", &pk);
            }
        PROBE_END();
    }

    /* ---- 3E. CoTaskMem* & CreateStreamOnHGlobal (10 probes) ---- */
    {
        void * volatile mem_p = NULL;
        PROBE_BEGIN("p18.com.mem.alloc_zero");
            if (!pCoAlloc || !pCoFree) { _ret = P18_MISSING; } else {
                void *p = pCoAlloc(0);
                _ret = (p != NULL) ? 1 : 0;
                pCoFree(p);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mem.realloc_null_allocs");
            if (!pCoReall) { _ret = P18_MISSING; } else {
                unsigned char *p = (unsigned char *)pCoReall(NULL, 32);
                if (p) { for (int i = 0; i < 32; i++) p[i] = (unsigned char)(i + 1); }
                mem_p = p;
                _ret = (p != NULL) ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mem.realloc_grow_preserves");
            if (!pCoReall || !mem_p) { _ret = P18_MISSING; } else {
                unsigned char *p2 = (unsigned char *)pCoReall(mem_p, 128);
                int ok = (p2 != NULL);
                if (ok) {
                    for (int i = 0; i < 32; i++) if (p2[i] != (unsigned char)(i + 1)) ok = 0;
                    mem_p = p2;
                }
                _ret = ok ? 1 : 0;
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mem.realloc_zero_frees");
            if (!pCoReall || !mem_p) { _ret = P18_MISSING; } else {
                void *p3 = pCoReall(mem_p, 0);
                mem_p = NULL;
                _ret = (p3 == NULL) ? 1 : 0;
                if (p3 && pCoFree) pCoFree(p3);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.mem.free_null");
            if (!pCoFree) { _ret = P18_MISSING; } else { pCoFree(NULL); _ret = 1; }
        PROBE_END();

        typedef HRESULT (WINAPI *fn_StmRead)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_StmWrite)(void *, const void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
        typedef HRESULT (WINAPI *fn_StmSetSize)(void *, ULARGE_INTEGER);
        typedef HRESULT (WINAPI *fn_StmCopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
        typedef HRESULT (WINAPI *fn_StmStat)(void *, P18_STATSTG *, DWORD);
        typedef HRESULT (WINAPI *fn_StmClone)(void *, void **);

        void * volatile stm = NULL;

        PROBE_BEGIN("p18.com.stm.create_write_read");
            if (!pCreStm) { _ret = P18_MISSING; } else {
                void *s = NULL;
                HRESULT hr = pCreStm(NULL, TRUE, &s);
                stm = s;
                int ok = 0;
                if (SUCCEEDED(hr) && s) {
                    ULONG nw = 0, nr = 0; char rb[8] = {0};
                    LARGE_INTEGER z; z.QuadPart = 0;
                    ((fn_StmWrite)P18_VTBL(s)[4])(s, "ABCDEF", 6, &nw);
                    ((fn_StmSeek)P18_VTBL(s)[5])(s, z, 0 /* SET */, NULL);
                    ((fn_StmRead)P18_VTBL(s)[3])(s, rb, 6, &nr);
                    ok = (nw == 6 && nr == 6 && memcmp(rb, "ABCDEF", 6) == 0);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.stm.seek_past_eof_setsize");
            if (!stm) { _ret = P18_MISSING; } else {
                LARGE_INTEGER p100, z; p100.QuadPart = 100; z.QuadPart = 0;
                ULARGE_INTEGER pos, sz16; pos.QuadPart = 0; sz16.QuadPart = 16;
                P18_STATSTG st; memset(&st, 0, sizeof(st));
                HRESULT h1 = ((fn_StmSeek)P18_VTBL(stm)[5])(stm, p100, 0, &pos);
                ((fn_StmStat)P18_VTBL(stm)[12])(stm, &st, 1 /* STATFLAG_NONAME */);
                ULONGLONG sz_before = st.cbSize.QuadPart;
                HRESULT h2 = ((fn_StmSetSize)P18_VTBL(stm)[6])(stm, sz16);
                ((fn_StmSeek)P18_VTBL(stm)[5])(stm, z, 0, NULL);
                unsigned char buf[16]; memset(buf, 0xAA, sizeof(buf)); ULONG nr = 0;
                ((fn_StmRead)P18_VTBL(stm)[3])(stm, buf, 16, &nr);
                int zfill = (nr == 16 && memcmp(buf, "ABCDEF", 6) == 0);
                for (int i = 6; i < 16; i++) if (buf[i] != 0) zfill = 0;
                _ret = (uint32_t)(SUCCEEDED(h1) ? h2 : h1);
                snprintf(_extra, sizeof(_extra), "pos=%llu sz0=%llu zf=%d",
                         (unsigned long long)pos.QuadPart, (unsigned long long)sz_before, zfill);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.stm.seek_before_start");
            if (!stm) { _ret = P18_MISSING; } else {
                LARGE_INTEGER neg; neg.QuadPart = -5; ULARGE_INTEGER pos;
                _ret = (uint32_t)((fn_StmSeek)P18_VTBL(stm)[5])(stm, neg, 0, &pos);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.stm.clone_independent_cursor");
            if (!stm) { _ret = P18_MISSING; } else {
                void *s2 = NULL;
                HRESULT hr = ((fn_StmClone)P18_VTBL(stm)[13])(stm, &s2);
                int ok = 0;
                if (SUCCEEDED(hr) && s2) {
                    LARGE_INTEGER p0, p3; p0.QuadPart = 0; p3.QuadPart = 3;
                    char b1[4] = {0}, b2[4] = {0}; ULONG n1 = 0, n2 = 0;
                    ((fn_StmSeek)P18_VTBL(stm)[5])(stm, p0, 0, NULL);
                    ((fn_StmSeek)P18_VTBL(s2)[5])(s2, p3, 0, NULL);
                    ((fn_StmRead)P18_VTBL(stm)[3])(stm, b1, 3, &n1);
                    ((fn_StmRead)P18_VTBL(s2)[3])(s2, b2, 3, &n2);
                    ok = (n1 == 3 && n2 == 3 && memcmp(b1, "ABC", 3) == 0 && memcmp(b2, "DEF", 3) == 0);
                    P18_REL(s2);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            }
        PROBE_END();

        PROBE_BEGIN("p18.com.stm.copyto");
            if (!stm || !pCreStm) { _ret = P18_MISSING; } else {
                void *dst = NULL;
                HRESULT hr = pCreStm(NULL, TRUE, &dst);
                int ok = 0;
                if (SUCCEEDED(hr) && dst) {
                    LARGE_INTEGER z; z.QuadPart = 0;
                    ULARGE_INTEGER cb, cr, cw; cb.QuadPart = 6; cr.QuadPart = 0; cw.QuadPart = 0;
                    ((fn_StmSeek)P18_VTBL(stm)[5])(stm, z, 0, NULL);
                    hr = ((fn_StmCopyTo)P18_VTBL(stm)[7])(stm, dst, cb, &cr, &cw);
                    char rb[8] = {0}; ULONG nr = 0;
                    ((fn_StmSeek)P18_VTBL(dst)[5])(dst, z, 0, NULL);
                    ((fn_StmRead)P18_VTBL(dst)[3])(dst, rb, 6, &nr);
                    ok = (SUCCEEDED(hr) && cr.QuadPart == 6 && cw.QuadPart == 6 && nr == 6 && memcmp(rb, "ABCDEF", 6) == 0);
                    P18_REL(dst);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            }
        PROBE_END();

        { void *p = stm; P18_REL(p); stm = NULL; }
    }

    if (SUCCEEDED(co) && pCoUninit) pCoUninit();
}

/* ================================================================== 4. p18.rpc.* */

static P18_NOINLINE void p18_rpc_deep(void)
{
    typedef LONG (WINAPI *fn_RpcBindComposeW)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
    typedef LONG (WINAPI *fn_RpcBindParseW)(WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **);
    typedef LONG (WINAPI *fn_RpcBindFromStrW)(WCHAR *, void **);
    typedef LONG (WINAPI *fn_RpcBindToStrW)(void *, WCHAR **);
    typedef LONG (WINAPI *fn_RpcBindCopy)(void *, void **);
    typedef LONG (WINAPI *fn_RpcBindFree)(void **);
    typedef LONG (WINAPI *fn_RpcStrFreeW)(WCHAR **);
    typedef LONG (WINAPI *fn_UuidCreate)(GUID *);
    typedef LONG (WINAPI *fn_UuidCreateSeq)(GUID *);
    typedef LONG (WINAPI *fn_UuidCreateNil)(GUID *);
    typedef int  (WINAPI *fn_UuidIsNil)(GUID *, LONG *);
    typedef int  (WINAPI *fn_UuidCompare)(GUID *, GUID *, LONG *);
    typedef int  (WINAPI *fn_UuidEqual)(GUID *, GUID *, LONG *);
    typedef unsigned short (WINAPI *fn_UuidHash)(GUID *, LONG *);
    typedef LONG (WINAPI *fn_UuidToStrW)(const GUID *, WCHAR **);
    typedef LONG (WINAPI *fn_UuidFromStrW)(WCHAR *, GUID *);
    typedef LONG (WINAPI *fn_MesEncDynCreate)(char **, ULONG *, void **);
    typedef LONG (WINAPI *fn_MesDecBufCreate)(char *, ULONG, void **);
    typedef LONG (WINAPI *fn_MesBufReset)(void *, ULONG, int, char **, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_MesHandleFree)(void *);
    typedef int  (WINAPI *fn_IRpcExFilter)(ULONG);

    fn_RpcBindComposeW pCompose  = (fn_RpcBindComposeW)gpa("rpcrt4.dll", "RpcStringBindingComposeW");
    fn_RpcBindParseW   pParse    = (fn_RpcBindParseW)gpa("rpcrt4.dll", "RpcStringBindingParseW");
    fn_RpcBindFromStrW pFromStr  = (fn_RpcBindFromStrW)gpa("rpcrt4.dll", "RpcBindingFromStringBindingW");
    fn_RpcBindToStrW   pToStr    = (fn_RpcBindToStrW)gpa("rpcrt4.dll", "RpcBindingToStringBindingW");
    fn_RpcBindCopy     pBindCopy = (fn_RpcBindCopy)gpa("rpcrt4.dll", "RpcBindingCopy");
    fn_RpcBindFree     pBindFree = (fn_RpcBindFree)gpa("rpcrt4.dll", "RpcBindingFree");
    fn_RpcStrFreeW     pStrFree  = (fn_RpcStrFreeW)gpa("rpcrt4.dll", "RpcStringFreeW");
    fn_UuidCreate      pUCreate  = (fn_UuidCreate)gpa("rpcrt4.dll", "UuidCreate");
    fn_UuidCreateSeq   pUSeq     = (fn_UuidCreateSeq)gpa("rpcrt4.dll", "UuidCreateSequential");
    fn_UuidCreateNil   pUNil     = (fn_UuidCreateNil)gpa("rpcrt4.dll", "UuidCreateNil");
    fn_UuidIsNil       pUIsNil   = (fn_UuidIsNil)gpa("rpcrt4.dll", "UuidIsNil");
    fn_UuidCompare     pUCmp     = (fn_UuidCompare)gpa("rpcrt4.dll", "UuidCompare");
    fn_UuidEqual       pUEq      = (fn_UuidEqual)gpa("rpcrt4.dll", "UuidEqual");
    fn_UuidHash        pUHash    = (fn_UuidHash)gpa("rpcrt4.dll", "UuidHash");
    fn_UuidToStrW      pUToStr   = (fn_UuidToStrW)gpa("rpcrt4.dll", "UuidToStringW");
    fn_UuidFromStrW    pUFromStr = (fn_UuidFromStrW)gpa("rpcrt4.dll", "UuidFromStringW");
    fn_MesEncDynCreate pMesEnc   = (fn_MesEncDynCreate)gpa("rpcrt4.dll", "MesEncodeDynBufferHandleCreate");
    fn_MesDecBufCreate pMesDec   = (fn_MesDecBufCreate)gpa("rpcrt4.dll", "MesDecodeBufferHandleCreate");
    fn_MesBufReset     pMesReset = (fn_MesBufReset)gpa("rpcrt4.dll", "MesBufferHandleReset");
    fn_MesHandleFree   pMesFree  = (fn_MesHandleFree)gpa("rpcrt4.dll", "MesHandleFree");
    fn_IRpcExFilter    pExFilt   = (fn_IRpcExFilter)gpa("rpcrt4.dll", "I_RpcExceptionFilter");

    /* ---- 4A. String Bindings & Binding Handles (10 probes) ---- */
    WCHAR * volatile tcp_sb = NULL;
    void  * volatile hbind  = NULL;

    PROBE_BEGIN("p18.rpc.bind.compose_ncalrpc");
        if (!pCompose || !pStrFree) { _ret = P18_MISSING; } else {
            WCHAR *sb = NULL;
            LONG r = pCompose(NULL, L"ncalrpc", NULL, L"ep18", NULL, &sb);
            int eq = (r == 0 && sb && wcscmp(sb, L"ncalrpc:[ep18]") == 0);
            if (sb) pStrFree(&sb);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.compose_tcp_full");
        if (!pCompose) { _ret = P18_MISSING; } else {
            WCHAR *sb = NULL;
            LONG r = pCompose(L"12345678-1234-1234-1234-123456789abc", L"ncacn_ip_tcp",
                              L"127.0.0.1", L"135", L"Security=Impersonation", &sb);
            tcp_sb = sb;
            int eq = (r == 0 && sb &&
                      wcscmp(sb, L"12345678-1234-1234-1234-123456789abc@ncacn_ip_tcp:127.0.0.1[135,Security=Impersonation]") == 0);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.parse_tcp_roundtrip");
        if (!pParse || !pStrFree || !tcp_sb) { _ret = P18_MISSING; } else {
            WCHAR *obj = NULL, *pr = NULL, *na = NULL, *ep = NULL, *op = NULL;
            LONG r = pParse(tcp_sb, &obj, &pr, &na, &ep, &op);
            int m = 0;
            if (r == 0) {
                if (obj && _wcsicmp(obj, L"12345678-1234-1234-1234-123456789abc") == 0) m |= 1;
                if (pr  && wcscmp(pr, L"ncacn_ip_tcp") == 0) m |= 2;
                if (na  && wcscmp(na, L"127.0.0.1") == 0) m |= 4;
                if (ep  && wcscmp(ep, L"135") == 0) m |= 8;
                if (op  && wcscmp(op, L"Security=Impersonation") == 0) m |= 16;
            }
            if (obj) pStrFree(&obj);
            if (pr)  pStrFree(&pr);
            if (na)  pStrFree(&na);
            if (ep)  pStrFree(&ep);
            if (op)  pStrFree(&op);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "mask=0x%x", m);
        }
    PROBE_END();
    if (tcp_sb && pStrFree) { WCHAR *s = tcp_sb; pStrFree(&s); tcp_sb = NULL; }

    PROBE_BEGIN("p18.rpc.bind.parse_invalid");
        if (!pParse) { _ret = P18_MISSING; } else {
            WCHAR *pr = NULL;
            LONG r = pParse(L":::bad:::", NULL, &pr, NULL, NULL, NULL);
            if (pr && pStrFree) pStrFree(&pr);
            _ret = (uint32_t)r;
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.from_string_ncalrpc");
        if (!pFromStr) { _ret = P18_MISSING; } else {
            void *h = NULL;
            LONG r = pFromStr(L"ncalrpc:[ep18]", &h);
            hbind = h;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "ok=%d", h != NULL ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.to_string_roundtrip");
        if (!pToStr || !pStrFree || !hbind) { _ret = P18_MISSING; } else {
            WCHAR *sb = NULL;
            LONG r = pToStr(hbind, &sb);
            int eq = (r == 0 && sb && wcscmp(sb, L"ncalrpc:[ep18]") == 0);
            if (sb) pStrFree(&sb);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.copy_and_free");
        if (!pBindCopy || !pBindFree || !pToStr || !pStrFree || !hbind) { _ret = P18_MISSING; } else {
            void *h2 = NULL;
            LONG r1 = pBindCopy(hbind, &h2);
            int ok = (r1 == 0 && h2 != NULL && h2 != hbind);
            if (ok) {
                WCHAR *sb = NULL;
                if (pToStr(h2, &sb) == 0 && sb) {
                    ok = (wcscmp(sb, L"ncalrpc:[ep18]") == 0);
                    pStrFree(&sb);
                } else ok = 0;
            }
            LONG r2 = h2 ? pBindFree(&h2) : 0;
            _ret = (uint32_t)(r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "ok=%d nul=%d", ok, h2 == NULL ? 1 : 0);
        }
    PROBE_END();
    if (hbind && pBindFree) { void *h = hbind; pBindFree(&h); hbind = NULL; }

    PROBE_BEGIN("p18.rpc.bind.from_string_tcp");
        if (!pFromStr || !pToStr || !pBindFree || !pStrFree) { _ret = P18_MISSING; } else {
            void *h = NULL; WCHAR *sb = NULL;
            LONG r = pFromStr(L"ncacn_ip_tcp:127.0.0.1[135]", &h);
            int eq = 0;
            if (r == 0 && h) {
                if (pToStr(h, &sb) == 0 && sb) {
                    eq = (wcscmp(sb, L"ncacn_ip_tcp:127.0.0.1[135]") == 0);
                    pStrFree(&sb);
                }
                pBindFree(&h);
            }
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.from_string_invalid");
        if (!pFromStr) { _ret = P18_MISSING; } else {
            void *h = NULL;
            LONG r = pFromStr(L"not_a_valid_binding", &h);
            if (h && pBindFree) pBindFree(&h);
            _ret = (uint32_t)r;
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.bind.from_string_bad_protseq");
        if (!pFromStr) { _ret = P18_MISSING; } else {
            void *h = NULL;
            LONG r = pFromStr(L"no_such_proto:[ep]", &h);
            if (h && pBindFree) pBindFree(&h);
            _ret = (uint32_t)r;
        }
    PROBE_END();

    /* ---- 4B. UUID APIs (10 probes) ---- */
    GUID u1 = {0}, u2 = {0};
    static GUID uA = { 0x11223344, 0x5566, 0x4777, {0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x01} };
    static GUID uB = { 0x11223344, 0x5566, 0x4777, {0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x02} };

    PROBE_BEGIN("p18.rpc.uuid.create_v4");
        if (!pUCreate || !pUIsNil) { _ret = P18_MISSING; } else {
            LONG r = pUCreate(&u1), st = -1;
            int ver = (u1.Data3 >> 12) & 0xF;
            int var = (u1.Data4[0] >> 6) & 0x3;
            int nil = pUIsNil(&u1, &st);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "ver=%d var=%d nil=%d", ver, var, nil);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.create_unique");
        if (!pUCreate || !pUEq) { _ret = P18_MISSING; } else {
            LONG r = pUCreate(&u2), st = -1;
            int eq = pUEq(&u1, &u2, &st);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d st=%ld", eq, (long)st);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.create_sequential_v1");
        if (!pUSeq) { _ret = P18_MISSING; } else {
            GUID us; memset(&us, 0, sizeof(us));
            LONG r = pUSeq(&us);
            int ver = (us.Data3 >> 12) & 0xF;
            int ok_rc = (r == 0 || r == 1824 /* RPC_S_UUID_LOCAL_ONLY */);
            _ret = ok_rc ? 1 : 0;
            snprintf(_extra, sizeof(_extra), "ver=%d", ver);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.create_nil_and_is_nil");
        if (!pUNil || !pUIsNil) { _ret = P18_MISSING; } else {
            GUID un; memset(&un, 0x55, sizeof(un)); LONG st = -1;
            LONG r = pUNil(&un);
            int isn = pUIsNil(&un, &st);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "nil=%d st=%ld", isn, (long)st);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.is_nil_non_nil");
        if (!pUIsNil) { _ret = P18_MISSING; } else {
            LONG st = -1;
            int isn = pUIsNil(&uA, &st);
            _ret = (uint32_t)isn;
            snprintf(_extra, sizeof(_extra), "st=%ld", (long)st);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.compare_ordering");
        if (!pUCmp) { _ret = P18_MISSING; } else {
            LONG s1 = -1, s2 = -1, s3 = -1;
            int c1 = pUCmp(&uA, &uB, &s1);
            int c2 = pUCmp(&uB, &uA, &s2);
            int c3 = pUCmp(&uA, &uA, &s3);
            _ret = (c1 == -1 && c2 == 1 && c3 == 0 && s1 == 0 && s2 == 0 && s3 == 0) ? 1 : 0;
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.equal");
        if (!pUEq) { _ret = P18_MISSING; } else {
            LONG s1 = -1, s2 = -1;
            int e1 = pUEq(&uA, &uA, &s1);
            int e2 = pUEq(&uA, &uB, &s2);
            _ret = (e1 == 1 && e2 == 0 && s1 == 0 && s2 == 0) ? 1 : 0;
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.hash_deterministic");
        if (!pUHash) { _ret = P18_MISSING; } else {
            LONG s1 = -1, s2 = -1;
            unsigned short h1 = pUHash(&uA, &s1);
            unsigned short h2 = pUHash(&uA, &s2);
            _ret = (s1 == 0 && s2 == 0 && h1 == h2) ? 1 : 0;
            snprintf(_extra, sizeof(_extra), "h=0x%04x", (unsigned)h1);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.to_from_string_roundtrip");
        if (!pUToStr || !pUFromStr || !pStrFree) { _ret = P18_MISSING; } else {
            WCHAR *ws = NULL; GUID out; memset(&out, 0, sizeof(out));
            LONG r1 = pUToStr(&uA, &ws);
            int eqs = (r1 == 0 && ws && _wcsicmp(ws, L"11223344-5566-4777-8899-aabbccddee01") == 0);
            LONG r2 = (r1 == 0 && ws) ? pUFromStr(ws, &out) : r1;
            if (ws) pStrFree(&ws);
            _ret = (uint32_t)(r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "eqs=%d eqg=%d", eqs, p18_guid_eq(&uA, &out));
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.uuid.from_string_invalid");
        if (!pUFromStr) { _ret = P18_MISSING; } else {
            GUID out;
            _ret = (uint32_t)pUFromStr(L"zzzzzzzz-0000-0000-0000-000000000000", &out);
        }
    PROBE_END();

    /* ---- 4C. NDR Pickling (Mes*) (6 probes) ---- */
    PROBE_BEGIN("p18.rpc.mes.encode_dyn_create_free");
        if (!pMesEnc || !pMesFree) { _ret = P18_MISSING; } else {
            char *buf = NULL; ULONG enc = 0; void *h = NULL;
            LONG r1 = pMesEnc(&buf, &enc, &h);
            LONG r2 = (r1 == 0 && h) ? pMesFree(h) : -1;
            _ret = (uint32_t)r1;
            snprintf(_extra, sizeof(_extra), "h=%d f=%ld", h != NULL ? 1 : 0, (long)r2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.mes.encode_dyn_null_args");
        if (!pMesEnc) { _ret = P18_MISSING; } else {
            ULONG enc = 0; void *h = NULL;
            _ret = (uint32_t)pMesEnc(NULL, &enc, &h);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.mes.decode_buf_create_free");
        if (!pMesDec || !pMesFree) { _ret = P18_MISSING; } else {
            union { uint64_t align8; unsigned char buf[136]; } u;
            char *aligned_buf = (char *)(((uintptr_t)u.buf + 7u) & ~(uintptr_t)7u);
            memset(aligned_buf, 0, 128);
            void *h = NULL;
            LONG r1 = pMesDec(aligned_buf, 128u, &h);
            LONG r2 = (r1 == 0 && h) ? pMesFree(h) : -1;
            _ret = (uint32_t)r1;
            snprintf(_extra, sizeof(_extra), "h=%d f=%ld", h != NULL ? 1 : 0, (long)r2);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.mes.decode_buf_unaligned");
        if (!pMesDec) { _ret = P18_MISSING; } else {
            union { uint64_t align8; unsigned char buf[136]; } u;
            char *aligned_buf = (char *)(((uintptr_t)u.buf + 7u) & ~(uintptr_t)7u);
            memset(aligned_buf, 0, 128);
            void *h = NULL;
            LONG r = pMesDec(aligned_buf + 1, 32u, &h);
            if (r == 0 && h && pMesFree) pMesFree(h);
            _ret = (uint32_t)r;
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.mes.buffer_handle_reset");
        if (!pMesEnc || !pMesReset || !pMesFree) { _ret = P18_MISSING; } else {
            char *buf = NULL; ULONG enc = 0; void *h = NULL;
            union { uint64_t align8; unsigned char buf[136]; } u;
            char *pab = (char *)(((uintptr_t)u.buf + 7u) & ~(uintptr_t)7u);
            memset(pab, 0, 128);
            LONG r1 = pMesEnc(&buf, &enc, &h);
            LONG r2 = (r1 == 0 && h) ? pMesReset(h, 2 /* MES_DYNAMIC_BUFFER_HANDLE */, 0 /* MES_ENCODE */, &buf, 0, &enc) : -1;
            LONG r3 = (r2 == 0 && h) ? pMesReset(h, 1 /* MES_FIXED_BUFFER_HANDLE */, 1 /* MES_DECODE */, &pab, 128u, NULL) : -1;
            LONG r4 = h ? pMesFree(h) : -1;
            _ret = (uint32_t)(r1 ? r1 : (r2 ? r2 : (r3 ? r3 : r4)));
            snprintf(_extra, sizeof(_extra), "r=%ld,%ld,%ld,%ld", (long)r1, (long)r2, (long)r3, (long)r4);
        }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.mes.handle_free_null");
        if (!pMesFree) { _ret = P18_MISSING; } else {
            _ret = (uint32_t)pMesFree(NULL);
        }
    PROBE_END();

    /* ---- 4D. I_RpcExceptionFilter (4 probes) ---- */
    PROBE_BEGIN("p18.rpc.exfilt.access_violation");
        if (!pExFilt) { _ret = P18_MISSING; } else { _ret = (uint32_t)pExFilt(0xC0000005u); }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.exfilt.stack_overflow");
        if (!pExFilt) { _ret = P18_MISSING; } else { _ret = (uint32_t)pExFilt(0xC00000FDu); }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.exfilt.server_unavailable");
        if (!pExFilt) { _ret = P18_MISSING; } else { _ret = (uint32_t)pExFilt(1722u); }
    PROBE_END();

    PROBE_BEGIN("p18.rpc.exfilt.invalid_binding");
        if (!pExFilt) { _ret = P18_MISSING; } else { _ret = (uint32_t)pExFilt(1702u); }
    PROBE_END();
}

/* ================================================================== 5. p18.wmi.* */

typedef HRESULT (WINAPI *fn_p18_WbemConnect)(void *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, LONG, WCHAR *, void *, void **);
typedef HRESULT (WINAPI *fn_p18_WbemGetObj)(void *, WCHAR *, LONG, void *, void **, void **);
typedef HRESULT (WINAPI *fn_p18_WbemExecQ)(void *, WCHAR *, WCHAR *, LONG, void *, void **);
typedef HRESULT (WINAPI *fn_p18_WbemEnumReset)(void *);
typedef HRESULT (WINAPI *fn_p18_WbemEnumNext)(void *, LONG, ULONG, void **, ULONG *);
typedef HRESULT (WINAPI *fn_p18_WbemObjGet)(void *, const WCHAR *, LONG, P18_VARIANT *, LONG *, LONG *);
typedef HRESULT (WINAPI *fn_p18_VariantClear)(P18_VARIANT *);

static int p18_wmi_bstr_nonempty(void *obj, const WCHAR *prop, fn_p18_VariantClear pVC)
{
    P18_VARIANT v; memset(&v, 0, sizeof(v));
    HRESULT hr = ((fn_p18_WbemObjGet)P18_VTBL(obj)[4])(obj, prop, 0, &v, NULL, NULL);
    int ok = (SUCCEEDED(hr) && v.vt == 8 /* VT_BSTR */ && v.u.bstrVal && v.u.bstrVal[0] != 0);
    if (pVC) pVC(&v);
    return ok;
}

static int p18_wmi_bstr_eqi(void *obj, const WCHAR *prop, const WCHAR *expect, fn_p18_VariantClear pVC)
{
    P18_VARIANT v; memset(&v, 0, sizeof(v));
    HRESULT hr = ((fn_p18_WbemObjGet)P18_VTBL(obj)[4])(obj, prop, 0, &v, NULL, NULL);
    int ok = (SUCCEEDED(hr) && v.vt == 8 && v.u.bstrVal && _wcsicmp(v.u.bstrVal, expect) == 0);
    if (pVC) pVC(&v);
    return ok;
}

static int p18_wmi_num_val(void *obj, const WCHAR *prop, ULONGLONG *out, fn_p18_VariantClear pVC)
{
    P18_VARIANT v; memset(&v, 0, sizeof(v));
    HRESULT hr = ((fn_p18_WbemObjGet)P18_VTBL(obj)[4])(obj, prop, 0, &v, NULL, NULL);
    int ok = 0;
    if (SUCCEEDED(hr)) {
        if (v.vt == 3 /* VT_I4 */ || v.vt == 19 /* VT_UI4 */) { *out = (ULONGLONG)(ULONG)v.u.ulVal; ok = 1; }
        else if (v.vt == 2 /* VT_I2 */ || v.vt == 18 /* VT_UI2 */) { *out = (ULONGLONG)(USHORT)v.u.iVal; ok = 1; }
        else if (v.vt == 20 /* VT_I8 */ || v.vt == 21 /* VT_UI8 */) { *out = v.u.ullVal; ok = 1; }
        else if (v.vt == 8 /* VT_BSTR */ && v.u.bstrVal) { *out = _wcstoui64(v.u.bstrVal, NULL, 10); ok = 1; }
    }
    if (pVC) pVC(&v);
    return ok;
}

static P18_NOINLINE void p18_wmi_deep(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreateInst)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CoSetProxy)(void *, DWORD, DWORD, WCHAR *, DWORD, DWORD, void *, DWORD);
    typedef WCHAR  *(WINAPI *fn_SysAlloc)(const WCHAR *);
    typedef void    (WINAPI *fn_SysFree)(WCHAR *);

    fn_CoInitEx         pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit         pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCreateInst     pCoCI     = (fn_CoCreateInst)gpa("ole32.dll", "CoCreateInstance");
    fn_CoSetProxy       pSetProxy = (fn_CoSetProxy)gpa("ole32.dll", "CoSetProxyBlanket");
    fn_SysAlloc         pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree          pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_p18_VariantClear pVC       = (fn_p18_VariantClear)gpa("oleaut32.dll", "VariantClear");

    HRESULT co = pCoInit ? pCoInit(NULL, 2) : E_FAIL;
    void * volatile loc = NULL, * volatile svc = NULL;
    WCHAR *bWql = pSysAlloc ? pSysAlloc(L"WQL") : NULL;
    DWORD self_pid = GetCurrentProcessId();

    /* ---- 5A. Locator & Namespace Connection (4 probes) ---- */
    PROBE_BEGIN("p18.wmi.connect.root_cimv2");
        if (!pCoCI || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            void *l = NULL, *s = NULL;
            HRESULT hr = pCoCI(&P18_CLSID_WbemLocator, NULL, 1 /* CLSCTX_INPROC_SERVER */, &P18_IID_IWbemLocator, &l);
            loc = l;
            if (SUCCEEDED(hr) && l) {
                WCHAR *ns = pSysAlloc(L"ROOT\\CIMV2");
                hr = ((fn_p18_WbemConnect)P18_VTBL(l)[3])(l, ns, NULL, NULL, NULL, 0, NULL, NULL, &s);
                pSysFree(ns);
                if (SUCCEEDED(hr) && s && pSetProxy)
                    pSetProxy(s, 10 /* RPC_C_AUTHN_WINNT */, 0, NULL, 3 /* CALL */, 3 /* IMPERSONATE */, NULL, 0);
                svc = s;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "svc=%d", svc != NULL ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.connect.bad_namespace");
        if (!loc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *ns = pSysAlloc(L"ROOT\\__NoSuchP18NS__"); void *s = NULL;
            HRESULT hr = ((fn_p18_WbemConnect)P18_VTBL(loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &s);
            pSysFree(ns); P18_REL(s);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.connect.null_namespace");
        if (!loc) { _ret = P18_MISSING; } else {
            void *s = NULL;
            HRESULT hr = ((fn_p18_WbemConnect)P18_VTBL(loc)[3])(loc, NULL, NULL, NULL, NULL, 0, NULL, NULL, &s);
            P18_REL(s);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.connect.root_default");
        if (!loc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *ns = pSysAlloc(L"ROOT\\DEFAULT"); void *s = NULL;
            HRESULT hr = ((fn_p18_WbemConnect)P18_VTBL(loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &s);
            pSysFree(ns); P18_REL(s);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    /* ---- 5B. Core System Class Queries (10 probes) ---- */
    void * volatile os_enum = NULL, * volatile os_obj = NULL;
    PROBE_BEGIN("p18.wmi.os.query");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT BuildNumber, Version, OSArchitecture, SystemDirectory FROM Win32_OperatingSystem");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            os_enum = en;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                os_obj = ob;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.os.props_nonempty");
        if (!os_obj || !os_enum) { _ret = P18_MISSING; } else {
            int b1 = p18_wmi_bstr_nonempty(os_obj, L"BuildNumber", pVC);
            int b2 = p18_wmi_bstr_nonempty(os_obj, L"Version", pVC);
            int b3 = p18_wmi_bstr_nonempty(os_obj, L"OSArchitecture", pVC);
            int b4 = p18_wmi_bstr_nonempty(os_obj, L"SystemDirectory", pVC);
            void *ob2 = NULL; ULONG got2 = 99;
            HRESULT heof = ((fn_p18_WbemEnumNext)P18_VTBL(os_enum)[4])(os_enum, 2000, 1, &ob2, &got2);
            P18_REL(ob2);
            _ret = (b1 && b2 && b3 && b4) ? 1 : 0;
            snprintf(_extra, sizeof(_extra), "p=%d%d%d%d eof=0x%lx g2=%lu", b1, b2, b3, b4, (unsigned long)(uint32_t)heof, (unsigned long)got2);
        }
    PROBE_END();
    { void *p = os_obj; P18_REL(p); os_obj = NULL; }

    void * volatile pr_enum = NULL, * volatile pr_obj = NULL;
    PROBE_BEGIN("p18.wmi.proc.self_filtered");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR qbuf[128];
            swprintf(qbuf, P18_N(qbuf), L"SELECT Name, ProcessId, ParentProcessId FROM Win32_Process WHERE ProcessId = %lu", (unsigned long)self_pid);
            WCHAR *q = pSysAlloc(qbuf); void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            pr_enum = en;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                pr_obj = ob;
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.proc.self_props");
        if (!pr_obj) { _ret = P18_MISSING; } else {
            ULONGLONG pidv = 0, ppidv = 0;
            int pid_ok  = (p18_wmi_num_val(pr_obj, L"ProcessId", &pidv, pVC) && pidv == self_pid);
            int ppid_ok = p18_wmi_num_val(pr_obj, L"ParentProcessId", &ppidv, pVC);
            int nm_ok   = p18_wmi_bstr_nonempty(pr_obj, L"Name", pVC);
            int cls_ok  = p18_wmi_bstr_eqi(pr_obj, L"__CLASS", L"Win32_Process", pVC);
            int path_ok = p18_wmi_bstr_nonempty(pr_obj, L"__PATH", pVC);
            _ret = (pid_ok && ppid_ok && nm_ok && cls_ok && path_ok) ? 1 : 0;
            snprintf(_extra, sizeof(_extra), "ok=%d%d%d%d%d", pid_ok, ppid_ok, nm_ok, cls_ok, path_ok);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.proc.self_eof");
        if (!pr_enum) { _ret = P18_MISSING; } else {
            void *ob = NULL; ULONG got = 99;
            HRESULT hr = ((fn_p18_WbemEnumNext)P18_VTBL(pr_enum)[4])(pr_enum, 2000, 1, &ob, &got);
            P18_REL(ob);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();
    { void *p = pr_obj; P18_REL(p); pr_obj = NULL; p = pr_enum; P18_REL(p); pr_enum = NULL; }

    PROBE_BEGIN("p18.wmi.compsys.query");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT Name, NumberOfLogicalProcessors, TotalPhysicalMemory FROM Win32_ComputerSystem");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            int nm = 0, nlp = 0, mem = 0;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                if (SUCCEEDED(hr) && got == 1 && ob) {
                    ULONGLONG v1 = 0, v2 = 0;
                    nm = p18_wmi_bstr_nonempty(ob, L"Name", pVC);
                    nlp = (p18_wmi_num_val(ob, L"NumberOfLogicalProcessors", &v1, pVC) && v1 >= 1);
                    mem = (p18_wmi_num_val(ob, L"TotalPhysicalMemory", &v2, pVC) && v2 > 0);
                    P18_REL(ob);
                }
                P18_REL(en);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu ok=%d%d%d", (unsigned long)got, nm, nlp, mem);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.cpu.query");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT Name, NumberOfCores, Architecture FROM Win32_Processor");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            int nm = 0, nc = 0;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                if (SUCCEEDED(hr) && got == 1 && ob) {
                    ULONGLONG v1 = 0;
                    nm = p18_wmi_bstr_nonempty(ob, L"Name", pVC);
                    nc = (p18_wmi_num_val(ob, L"NumberOfCores", &v1, pVC) && v1 >= 1);
                    P18_REL(ob);
                }
                P18_REL(en);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu ok=%d%d", (unsigned long)got, nm, nc);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.disk.c_drive");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT DeviceID, FileSystem, DriveType FROM Win32_LogicalDisk WHERE DeviceID = 'C:'");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            int did = 0, fs = 0, dt = 0;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                if (SUCCEEDED(hr) && got == 1 && ob) {
                    ULONGLONG dtv = 0;
                    did = p18_wmi_bstr_eqi(ob, L"DeviceID", L"C:", pVC);
                    fs  = p18_wmi_bstr_nonempty(ob, L"FileSystem", pVC);
                    dt  = (p18_wmi_num_val(ob, L"DriveType", &dtv, pVC) && dtv == 3);
                    P18_REL(ob);
                }
                P18_REL(en);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu ok=%d%d%d", (unsigned long)got, did, fs, dt);
        }
    PROBE_END();

    void * volatile c_obj = NULL;
    PROBE_BEGIN("p18.wmi.getobj.exact_path");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *p = pSysAlloc(L"Win32_LogicalDisk.DeviceID=\"C:\"");
            void *ob = NULL;
            HRESULT hr = ((fn_p18_WbemGetObj)P18_VTBL(svc)[6])(svc, p, 0, NULL, &ob, NULL);
            pSysFree(p);
            c_obj = ob;
            int did = (SUCCEEDED(hr) && ob) ? p18_wmi_bstr_eqi(ob, L"DeviceID", L"C:", pVC) : 0;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "did=%d", did);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.getobj.missing_prop");
        if (!c_obj) { _ret = P18_MISSING; } else {
            P18_VARIANT v; memset(&v, 0, sizeof(v));
            HRESULT hr = ((fn_p18_WbemObjGet)P18_VTBL(c_obj)[4])(c_obj, L"__NoSuchPropP18__", 0, &v, NULL, NULL);
            if (pVC) pVC(&v);
            _ret = (uint32_t)hr;
        }
    PROBE_END();
    { void *p = c_obj; P18_REL(p); c_obj = NULL; }

    /* ---- 5C. WQL Operators, Errors & Enumerator (12 probes) ---- */
    PROBE_BEGIN("p18.wmi.wql.op_like");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT DeviceID FROM Win32_LogicalDisk WHERE DeviceID LIKE 'C%'");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            int did = 0;
            if (SUCCEEDED(hr) && en) {
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                if (SUCCEEDED(hr) && got == 1 && ob) { did = p18_wmi_bstr_eqi(ob, L"DeviceID", L"C:", pVC); P18_REL(ob); }
                P18_REL(en);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu did=%d", (unsigned long)got, did);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.op_and_match");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR qbuf[128];
            swprintf(qbuf, P18_N(qbuf), L"SELECT ProcessId FROM Win32_Process WHERE ProcessId = %lu AND ProcessId != 0", (unsigned long)self_pid);
            WCHAR *q = pSysAlloc(qbuf); void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) { hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got); P18_REL(ob); P18_REL(en); }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.op_and_nomatch");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR qbuf[128];
            swprintf(qbuf, P18_N(qbuf), L"SELECT ProcessId FROM Win32_Process WHERE ProcessId = %lu AND ProcessId <> %lu",
                     (unsigned long)self_pid, (unsigned long)self_pid);
            WCHAR *q = pSysAlloc(qbuf); void *en = NULL, *ob = NULL; ULONG got = 99;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) { hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got); P18_REL(ob); P18_REL(en); }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.op_or_match");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR qbuf[128];
            swprintf(qbuf, P18_N(qbuf), L"SELECT ProcessId FROM Win32_Process WHERE ProcessId = 999999999 OR ProcessId = %lu", (unsigned long)self_pid);
            WCHAR *q = pSysAlloc(qbuf); void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) { hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got); P18_REL(ob); P18_REL(en); }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.op_ne_angle");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT DeviceID FROM Win32_LogicalDisk WHERE DeviceID = 'C:' AND DeviceID <> 'Z:'");
            void *en = NULL, *ob = NULL; ULONG got = 0;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) { hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got); P18_REL(ob); P18_REL(en); }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "got=%lu", (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.invalid_syntax");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT FROM WHERE ???"); void *en = NULL;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) {
                void *ob = NULL; ULONG got = 0;
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                P18_REL(ob); P18_REL(en);
            }
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.unknown_class");
        if (!svc || !bWql || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *q = pSysAlloc(L"SELECT * FROM Win32___NoSuchClassP18__"); void *en = NULL;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, bWql, q, 0, NULL, &en);
            pSysFree(q);
            if (SUCCEEDED(hr) && en) {
                void *ob = NULL; ULONG got = 0;
                hr = ((fn_p18_WbemEnumNext)P18_VTBL(en)[4])(en, 2000, 1, &ob, &got);
                P18_REL(ob); P18_REL(en);
            }
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.wql.bad_lang");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *lang = pSysAlloc(L"NOT_WQL"), *q = pSysAlloc(L"SELECT * FROM Win32_OperatingSystem");
            void *en = NULL;
            HRESULT hr = ((fn_p18_WbemExecQ)P18_VTBL(svc)[20])(svc, lang, q, 0, NULL, &en);
            pSysFree(lang); pSysFree(q); P18_REL(en);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.getobj.not_found_inst");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *p = pSysAlloc(L"Win32_LogicalDisk.DeviceID=\"@:\""); void *ob = NULL;
            HRESULT hr = ((fn_p18_WbemGetObj)P18_VTBL(svc)[6])(svc, p, 0, NULL, &ob, NULL);
            pSysFree(p); P18_REL(ob);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.getobj.unknown_class");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P18_MISSING; } else {
            WCHAR *p = pSysAlloc(L"Win32___NoSuchClassP18__"); void *ob = NULL;
            HRESULT hr = ((fn_p18_WbemGetObj)P18_VTBL(svc)[6])(svc, p, 0, NULL, &ob, NULL);
            pSysFree(p); P18_REL(ob);
            _ret = (uint32_t)hr;
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.enum.reset_rewind");
        if (!os_enum) { _ret = P18_MISSING; } else {
            HRESULT h1 = ((fn_p18_WbemEnumReset)P18_VTBL(os_enum)[3])(os_enum);
            void *ob = NULL; ULONG got = 0;
            HRESULT h2 = SUCCEEDED(h1) ? ((fn_p18_WbemEnumNext)P18_VTBL(os_enum)[4])(os_enum, 2000, 1, &ob, &got) : h1;
            P18_REL(ob);
            _ret = (uint32_t)h2;
            snprintf(_extra, sizeof(_extra), "r1=0x%lx got=%lu", (unsigned long)(uint32_t)h1, (unsigned long)got);
        }
    PROBE_END();

    PROBE_BEGIN("p18.wmi.enum.next_null_out");
        if (!os_enum) { _ret = P18_MISSING; } else {
            ULONG got = 0;
            _ret = (uint32_t)((fn_p18_WbemEnumNext)P18_VTBL(os_enum)[4])(os_enum, 2000, 1, NULL, &got);
        }
    PROBE_END();

    { void *p = os_enum; P18_REL(p); os_enum = NULL; p = svc; P18_REL(p); svc = NULL; p = loc; P18_REL(p); loc = NULL; }
    if (bWql && pSysFree) pSysFree(bWql);
    if (SUCCEEDED(co) && pCoUninit) pCoUninit();
}

/* ================================================================== Entry Point */

static void probe_pass18_all(void)
{
    p18_net_deep();
    p18_iphlp_deep();
    p18_com_deep();
    p18_rpc_deep();
    p18_wmi_deep();
}

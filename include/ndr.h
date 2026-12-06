/*
 * rpcrt4's NDR engine (src/ndr.cpp, src/ndr_call.cpp) and RPC runtime (src/rpc_rt.cpp): the structures of
 * rpcndr.h/rpcdcep.h/rpcproxy.h that MIDL-generated code reads and writes (their layout is the SDK's), the
 * engine's entry points shared by the three files and by rpcproxy.cpp and orpc.cpp.
 */
#pragma once
#include "titania.h"
#include "com.h"

struct MIDL_STUB_MESSAGE_;
struct MIDL_STUB_DESC_;
struct IRpcChannelBuffer_;

struct RPC_VERSION_ { uint16_t major, minor; };
struct RPC_SYNTAX_IDENTIFIER_ { GUID guid; RPC_VERSION_ ver; };
struct RPC_MESSAGE_ {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned BufferLength, ProcNum;
    RPC_SYNTAX_IDENTIFIER_ *TransferSyntax;
    void *RpcInterfaceInformation, *ReservedForRuntime, *ManagerEpv, *ImportContext;
    ULONG RpcFlags;
};
/* objidl.h's RPCOLEMESSAGE has RPC_MESSAGE's layout */
typedef RPC_MESSAGE_ RPCOLEMESSAGE_;
typedef void (WINAPI *RPC_DISPATCH_FUNCTION_)(RPC_MESSAGE_ *);
struct RPC_DISPATCH_TABLE_ { unsigned DispatchTableCount; RPC_DISPATCH_FUNCTION_ *DispatchTable; LONG_PTR Reserved; };
struct RPC_PROTSEQ_ENDPOINT_ { unsigned char *RpcProtocolSequence, *Endpoint; };
/* RPC_SERVER_INTERFACE and RPC_CLIENT_INTERFACE (Reserved where the server has DefaultManagerEpv) */
struct RPC_INTERFACE_ {
    unsigned Length;
    RPC_SYNTAX_IDENTIFIER_ InterfaceId, TransferSyntax;
    RPC_DISPATCH_TABLE_ *DispatchTable;
    unsigned RpcProtseqEndpointCount;
    RPC_PROTSEQ_ENDPOINT_ *RpcProtseqEndpoint;
    void *DefaultManagerEpv;
    const void *InterpreterInfo;
    unsigned Flags;
};
struct MIDL_SYNTAX_INFO_ {
    RPC_SYNTAX_IDENTIFIER_ TransferSyntax;
    RPC_DISPATCH_TABLE_ *DispatchTable;
    const uint8_t *ProcString;
    const unsigned short *FmtStringOffset;
    const uint8_t *TypeString;
    const void *aUserMarshalQuadruple;
    const void *pMethodProperties;
    ULONG_PTR pReserved2;
};
struct MIDL_SERVER_INFO_ {
    const MIDL_STUB_DESC_ *pStubDesc;
    void *const *DispatchTable;          /* SERVER_ROUTINE */
    const uint8_t *ProcString;
    const unsigned short *FmtStringOffset;
    void *const *ThunkTable;
    RPC_SYNTAX_IDENTIFIER_ *pTransferSyntax;
    ULONG_PTR nCount;
    MIDL_SYNTAX_INFO_ *pSyntaxInfo;
};
struct MIDL_STUBLESS_PROXY_INFO_ {
    const MIDL_STUB_DESC_ *pStubDesc;
    const uint8_t *ProcFormatString;
    const unsigned short *FormatStringOffset;
    RPC_SYNTAX_IDENTIFIER_ *pTransferSyntax;
    ULONG_PTR nCount;
    MIDL_SYNTAX_INFO_ *pSyntaxInfo;
};
struct USER_MARSHAL_ROUTINE_QUADRUPLE_ {
    ULONG (WINAPI *size)(ULONG *, ULONG, void *);
    uint8_t *(WINAPI *marshal)(ULONG *, uint8_t *, void *);
    uint8_t *(WINAPI *unmarshal)(ULONG *, uint8_t *, void *);
    void (WINAPI *free)(ULONG *, void *);
};
struct GENERIC_BINDING_ROUTINE_PAIR_ { void *(WINAPI *bind)(void *); void (WINAPI *unbind)(void *, void *); };
struct COMM_FAULT_OFFSETS_ { short CommOffset, FaultOffset; };
struct MIDL_STUB_DESC_ {
    const RPC_INTERFACE_ *RpcInterfaceInformation;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    void *implicit_handle;               /* handle_t * (auto, primitive) or GENERIC_BINDING_INFO * */
    void (WINAPI *const *apfnNdrRundownRoutines)(void *);
    const GENERIC_BINDING_ROUTINE_PAIR_ *aGenericBindingRoutinePairs;
    void (WINAPI *const *apfnExprEval)(MIDL_STUB_MESSAGE_ *);
    const void *aXmitQuintuple;
    const uint8_t *pFormatTypes;
    int fCheckBounds;
    ULONG Version;
    void *pMallocFreeStruct;
    LONG MIDLVersion;
    const COMM_FAULT_OFFSETS_ *CommFaultOffsets;
    const USER_MARSHAL_ROUTINE_QUADRUPLE_ *aUserMarshalQuadruple;
    const void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    const void *CsRoutineTables, *ProxyServerInfo, *pExprInfo;
};
struct GENERIC_BINDING_INFO_ { void *pObj; unsigned Size; void *(WINAPI *bind)(void *); void (WINAPI *unbind)(void *, void *); };
struct NDR_SCONTEXT_ { void *pad[2]; void *userContext; };
struct MIDL_STUB_MESSAGE_ {
    RPC_MESSAGE_ *RpcMsg;
    uint8_t *Buffer, *BufferStart, *BufferEnd, *BufferMark;
    ULONG BufferLength, MemorySize;
    uint8_t *Memory;
    uint8_t IsClient, Pad;
    uint16_t uFlags2;
    int ReuseBuffer;
    void *pAllocAllNodesContext, *pPointerQueueState;
    int IgnoreEmbeddedPointers;
    uint8_t *PointerBufferMark;
    uint8_t CorrDespIncrement, uFlags;
    uint16_t UniquePtrCount;
    ULONG_PTR MaxCount;
    ULONG Offset, ActualCount;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    uint8_t *StackTop, *pPresentedType, *pTransmitType;
    void *SavedHandle;
    const MIDL_STUB_DESC_ *StubDesc;
    void *FullPtrXlatTables;
    ULONG FullPtrRefId, PointerLength;
    unsigned bits;                       /* fInDontFree ... fUnused3 */
    ULONG dwDestContext;
    void *pvDestContext;
    NDR_SCONTEXT_ **SavedContextHandles;
    LONG ParamNumber;
    IRpcChannelBuffer_ *pRpcChannelBuffer;
    void *pArrayInfo;
    ULONG *SizePtrCountArray, *SizePtrOffsetArray, *SizePtrLengthArray;
    void *pArgQueue;
    ULONG dwStubPhase;
    void *LowStackMark, *pAsyncMsg, *pCorrInfo;
    uint8_t *pCorrMemory;
    void *pMemoryList, *pCSInfo;
    uint8_t *ConformanceMark, *VarianceMark;
    INT_PTR Unused;
    void *pContext, *ContextHandleHash, *pUserMarshalList;
    uint8_t *pFullPtrFormat;
    INT_PTR Reserved51_4, Reserved51_5;
};
static_assert(sizeof(void *) != 8 || sizeof(MIDL_STUB_MESSAGE_) == 0x190, "MIDL_STUB_MESSAGE (x64)");
static_assert(sizeof(void *) != 4 || sizeof(MIDL_STUB_MESSAGE_) == 0xdc, "MIDL_STUB_MESSAGE (i386)");
struct USER_MARSHAL_CB_ { ULONG Flags; MIDL_STUB_MESSAGE_ *pStubMsg; const uint8_t *pReserve; ULONG Signature; int CBType; const uint8_t *pFormat, *pTypeFormat; };

/* IRpcChannelBuffer (objidl.h order); external linkage: builtins call it on channels of other code */
struct IRpcChannelBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI GetBuffer(RPCOLEMESSAGE_ *msg, const GUID &iid) = 0;
    virtual HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *msg, ULONG *status) = 0;
    virtual HRESULT WINAPI FreeBuffer(RPCOLEMESSAGE_ *msg) = 0;
    virtual HRESULT WINAPI GetDestCtx(DWORD *ctx, void **pv) = 0;
    virtual HRESULT WINAPI IsConnected() = 0;
};

namespace ndr {
constexpr DWORD RPC_S_OK = 0, RPC_S_OUT_OF_MEMORY = 14, RPC_S_INVALID_ARG = 87, RPC_S_INVALID_BINDING = 1702,
                RPC_S_PROTSEQ_NOT_SUPPORTED = 1703, RPC_S_INVALID_RPC_PROTSEQ = 1704, RPC_S_INVALID_STRING_BINDING = 1700,
                RPC_S_WRONG_KIND_OF_BINDING = 1701, RPC_S_INVALID_ENDPOINT_FORMAT = 1706, RPC_S_INVALID_NET_ADDR = 1707,
                RPC_S_NO_ENDPOINT_FOUND = 1708, RPC_S_ALREADY_REGISTERED = 1711, RPC_S_TYPE_ALREADY_REGISTERED = 1712,
                RPC_S_ALREADY_LISTENING = 1713, RPC_S_NO_PROTSEQS_REGISTERED = 1714, RPC_S_NOT_LISTENING = 1715,
                RPC_S_UNKNOWN_IF = 1717, RPC_S_NO_BINDINGS = 1718, RPC_S_NO_PROTSEQS = 1719, RPC_S_CANT_CREATE_ENDPOINT = 1720,
                RPC_S_OUT_OF_RESOURCES = 1721,
                RPC_S_SERVER_UNAVAILABLE = 1722, RPC_S_INVALID_NETWORK_OPTIONS = 1724, RPC_S_CALL_FAILED = 1726,
                RPC_S_PROTOCOL_ERROR = 1728, RPC_S_UNSUPPORTED_TYPE = 1732, RPC_S_INVALID_TAG = 1733, RPC_S_INVALID_BOUND = 1734,
                RPC_S_NO_ENTRY_NAME = 1735, RPC_S_PROCNUM_OUT_OF_RANGE = 1745, RPC_S_STRING_TOO_LONG = 1743,
                RPC_S_NOTHING_TO_EXPORT = 1754, RPC_S_UNKNOWN_AUTHN_SERVICE = 1747, RPC_S_INVALID_OBJECT = 1900,
                RPC_S_NOT_ALL_OBJS_UNEXPORTED = 1758,
                RPC_S_CANNOT_SUPPORT = 1764, RPC_S_NO_CONTEXT_AVAILABLE = 1765, RPC_X_NULL_REF_POINTER = 1780,
                RPC_X_ENUM_VALUE_OUT_OF_RANGE = 1781, RPC_X_BYTE_COUNT_TOO_SMALL = 1782, RPC_X_BAD_STUB_DATA = 1783,
                RPC_S_NO_CALL_ACTIVE = 1725, RPC_X_SS_CONTEXT_MISMATCH = 6, RPC_X_SS_IN_NULL_CONTEXT = 1775,
                RPC_X_SS_CANNOT_GET_CALL_HANDLE = 1779, RPC_X_INVALID_BOUND = 1734, RPC_S_UNKNOWN_MGR_TYPE = 1716,
                RPC_S_CALL_IN_PROGRESS = 1791, RPC_S_INTERNAL_ERROR = 1766, RPC_X_WRONG_STUB_VERSION = 1829,
                RPC_S_INVALID_ASYNC_HANDLE = 1914, EPT_S_NOT_REGISTERED = 1753, RPC_S_INVALID_BOUND_ = 1734;

/* the engine's call interpreters, for the runtime and the ORPC channel. They return a status instead of
 * raising it (builtins cannot catch SEH exceptions; the exported entry points raise). */
struct ClientResult { DWORD status; bool fault; uint64_t ret; };
/* NdrStubCall2 for a call that arrived in msg (Buffer/BufferLength: the request); object: the stub buffer
 * (CStdStubBuffer) and its channel, else msg->RpcInterfaceInformation's MIDL_SERVER_INFO. On success the reply
 * is in msg->Buffer/BufferLength (from the channel's GetBuffer, or tt_heap_alloc for plain RPC). */
DWORD stub_call(void *stub_buffer, IRpcChannelBuffer_ *channel, RPC_MESSAGE_ *msg);
/* the server routine of a plain RPC call: the dispatch table's function (NdrServerCall2 is interpreted here) */
void *through_thunk(void *fn);
DWORD dispatch(RPC_MESSAGE_ *msg, RPC_DISPATCH_FUNCTION_ fn);
}

/* ---- the plain RPC runtime (src/rpc_rt.cpp) for the engine ---- */
/* the binding of a client call (a context handle's binding included): sends msg->Buffer and puts the reply in
 * msg->Buffer/BufferLength (tt_heap_alloc); fault: the server's fault status in *fault */
DWORD tt_rpc_send_receive(void *binding, RPC_MESSAGE_ *msg, DWORD *fault);
/* client context handles: NDR wire form (20 bytes) <-> the client's handle */
void tt_rpc_cctx_marshal(void *ctx, uint8_t *wire20);
DWORD tt_rpc_cctx_unmarshal(void **ctx, void *binding, const uint8_t *wire20);
void *tt_rpc_cctx_binding(void *ctx);
/* server context handles of the current call's association */
NDR_SCONTEXT_ *tt_rpc_sctx_unmarshal(const uint8_t *wire20, bool in, DWORD *status);
void tt_rpc_sctx_marshal(NDR_SCONTEXT_ *s, uint8_t *wire20, void (WINAPI *rundown)(void *));
void tt_rpc_sctx_done(NDR_SCONTEXT_ *s);   /* a received context handle not sent back: another call may use it */
/* auto-handle and implicit binding when the stub has none yet: resolve through the endpoint mapper */
DWORD tt_rpc_auto_binding(const RPC_INTERFACE_ *itf, void **binding);

/* internal NDR / RPC runtime hooks for src/ndr_ext.cpp and src/rpcrt4_ext.cpp */
uint64_t tt_ndr_client_entry(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs);
bool tt_ndr_proxy_format(const MIDL_STUBLESS_PROXY_INFO_ *info, unsigned n, const uint8_t **f, const uint8_t **types);
IRpcChannelBuffer_ *tt_ndr_proxy_channel(void *itf, const GUID **iid);
NDR_SCONTEXT_ *tt_rpc_sctx_alloc_standalone(void);
void tt_rpc_async_notify(void *as);

struct tt_rpc_auth_snapshot {
    bool has_auth;
    char princ[260];
    ULONG level;
    ULONG svc;
    void *identity;
    ULONG authz;
    ULONG qos_ver;
    ULONG qos_caps;
    ULONG qos_tracking;
    ULONG qos_impersonation;
};
LONG tt_rpc_binding_inq_auth(void *h, tt_rpc_auth_snapshot *out);
LONG tt_rpc_binding_transport_type(void *h, unsigned int *type);
LONG tt_rpc_binding_server_from_client(void *client_h, void **server_out);
void *tt_rpc_current_call_handle(void);
LONG tt_rpc_server_inq_if_ids(void **vec_out);
LONG tt_rpc_server_is_valid_binding(void *h);
LONG tt_rpc_use_protseq_ep(const char *ps, const char *ep);

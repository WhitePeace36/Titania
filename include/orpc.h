/*
 * Out-of-process COM (src/orpc.cpp, src/orpc_types.cpp): Titania's own object RPC between the Titania
 * processes of one prefix and user. Interfaces are described by type trees (orpc::Iface) that come from
 * builtin descriptions, MIDL proxy/stub DLLs (their /Oicf format strings) or type libraries; the
 * marshaller below turns a call frame into an architecture-neutral byte stream and back, so 32- and
 * 64-bit processes talk to each other.
 */
#pragma once
#include "com.h"
#include "../src/util/try_alloc.h"
#include <vector>

namespace orpc {

enum Kind : uint8_t {
    K_I1 = 1, K_I2, K_I4, K_I8, K_R4, K_R8,
    K_PTRINT,      /* pointer-sized integer (HWND, HANDLE values, LONG_PTR): 8 bytes on the wire */
    K_BSTR, K_WSTR, K_CSTR,   /* BSTR, NUL-terminated UTF-16 / 8-bit strings (memory: the pointer) */
    K_VARIANT, K_IFACE,       /* VARIANT (memory: the VARIANT), interface pointer (memory: the pointer) */
    K_PTR,         /* pointer to `sub` (memory: the pointer) */
    K_STRUCT,      /* `count` fields */
    K_CARRAY,      /* pointer to `size_is` elements of `sub` (memory: the pointer) */
    K_FLAT,        /* `mem` bytes without pointers (GUID, RECT, flat structs, fixed arrays of scalars) */
    K_SAFEARRAY,   /* SAFEARRAY * */
    K_DISPPARAMS,  /* DISPPARAMS * (IDispatch::Invoke: by-reference arguments travel back) */
    K_SKIP,        /* pointer-sized field that is not transmitted (EXCEPINFO's pvReserved, pfnDeferredFillIn) */
};

/* where a count or an IID comes from: a parameter of the call or a field of the enclosing structure */
struct Corr {
    int16_t src = -1;          /* parameter index (field = 0) or field index (field = 1); -1: none */
    uint8_t field = 0, deref = 0, width = 4;
    uint8_t op = 0;            /* 0 or the NDR operator: FC_DIV_2 0x55, FC_MULT_2 0x56, FC_ADD_1 0x57, FC_SUB_1 0x58 */
    int32_t constant = -1;     /* a constant count (FC_CONSTANT_CONFORMANCE) when >= 0 */
};
struct Type;
struct Field { const Type *t; uint32_t off; };
struct Type {
    uint8_t kind = 0, unique = 0;
    uint16_t vt = 0;           /* K_SAFEARRAY: element type when known (0: from the array) */
    uint32_t mem = 0, align = 1;
    const GUID *iid = nullptr; /* K_IFACE: constant IID (else iid_is) */
    Corr iid_is, size_is;
    uint32_t count = 0;        /* K_STRUCT: fields */
    const Type *sub = nullptr; /* K_PTR pointee, K_CARRAY element */
    const Field *fields = nullptr;
};
struct Param {
    const Type *t;
    uint8_t in, out;
    uint8_t indirect;          /* x64: a by-value argument larger than 8 bytes arrives as a pointer */
    uint8_t fp;                /* a float/double argument (x64: in xmm1-3 for the first parameters) */
    uint16_t off;              /* byte offset in the argument frame (this at 0) */
};
/* stack: the argument bytes including this (i386: what the method pops), also for a method that cannot be
 * marshalled (its proxy returns E_NOTIMPL); 0: unknown */
struct Method { uint16_t n = 0; Param *p = nullptr; uint16_t stack = 0; bool ok = false; };
/* proxyable: every method's stack size is known (i386: a proxy whose stub could not pop its arguments
 * is never handed out; QueryInterface answers E_NOINTERFACE) */
/* ps: the interface's IPSFactoryBuffer (a MIDL proxy/stub DLL): its proxies and stubs marshal the calls (NDR,
 * src/ndr_call.cpp) and orpc only carries the bytes (m is unused then) */
struct Iface { GUID iid; uint32_t nmethods = 0; Method *m = nullptr; void **vtbl = nullptr; bool proxyable = true; tt::IUnknown *ps = nullptr; };

/* the description of an interface, from the builtin table, a registered proxy/stub DLL or a type
 * library; cached for the process. Null: no marshaller for it (QueryInterface answers E_NOINTERFACE). */
const Iface *lookup(const GUID &iid);

/* ---- object references (src/orpc.cpp) ---- */
enum : uint8_t { REF_NOREF = 1, REF_UNCLAIMED = 2, REF_TABLE = 4 /* table-marshalled data: each unmarshal adds a reference */,
                 REF_SENDER = 8 /* a proxy's data back to its owner: the reference counts for the process that sent it */ };
#pragma pack(push, 4)
struct ObjRef { DWORD pid; uint64_t oid; GUID iid; uint32_t flags; };
#pragma pack(pop)
static_assert(sizeof(ObjRef) == 32 && offsetof(ObjRef, oid) == 4 && offsetof(ObjRef, iid) == 12, "one layout for 32- and 64-bit processes (the wire and the ROT files)");

/* ---- the wire ---- */
constexpr unsigned MAX_DEPTH = 64;   /* nested VARIANTs / SAFEARRAYs in one value */
struct Wr {
    tt::TryBuf b;
    DWORD peer = 0;            /* the process the stream goes to (object references count for it) */
    HRESULT err = S_OK;
    unsigned depth = 0;
    std::vector<ObjRef> *exported = nullptr;   /* when set: references put in the stream that this process holds (its objects, REF_SENDER) */
    void put(const void *p, size_t n) {
        if (err < 0 || !n) return;
        if (b.size() > 0x7FFFFFFFu || n > 0x7FFFFFFFu - b.size() || !b.append(p, n)) err = E_OUTOFMEMORY;
    }
    template <class T> void v(T x) { put(&x, sizeof x); }
};
struct Rd {
    const uint8_t *p = nullptr, *e = nullptr;
    DWORD peer = 0;
    HRESULT err = S_OK;
    unsigned depth = 0;
    bool get(void *d, size_t n) { if ((size_t)(e - p) < n) { err = (HRESULT)0x800706F7 /* RPC_X_BAD_STUB_DATA */; memset(d, 0, n); return false; } memcpy(d, p, n); p += n; return true; }
    template <class T> T v() { T x; get(&x, sizeof x); return x; }
};

/* serialisation of one value of type t at mem; frame: the call's argument frame (top-level counts and
 * IIDs), params: its parameters; parent: the enclosing structure (field counts) */
struct Ctx { uint8_t *frame = nullptr; const Method *m = nullptr; const uint8_t *parent = nullptr; bool client = false; };
void put(Wr &w, const Type *t, const void *mem, const Ctx &c);
void get(Rd &r, const Type *t, void *mem, const Ctx &c);
void release(const Type *t, void *mem);   /* frees what a value owns (strings, interfaces, arrays, variants) */
uint32_t eval(const Corr &k, const Ctx &c);

/* ---- object references (src/orpc.cpp) ---- */
HRESULT export_itf(tt::IUnknown *itf, const GUID &iid, DWORD dest, ObjRef *out, bool extconn = true, bool table = false);   /* dest 0: a stream */
HRESULT import_itf(const ObjRef &ref, const GUID &iid, void **out, DWORD from = 0);   /* from: the process the data came from */
void unexport_ref(const ObjRef &ref, DWORD dest);   /* undoes export_itf for dest (data that was never sent or used) */
void drop_ref(const ObjRef &ref);           /* CoReleaseMarshalData of an exported reference */
/* Runs f on STA apt's thread, waiting for it (RPC_E_DISCONNECTED: the apartment ended); a caller that is itself in an
 * STA keeps serving its messages meanwhile. apt's thread made itself reachable with sta_ready(). */
HRESULT call_sta(long apt, void (*f)(void *), void *arg);
bool sta_ready(void);
/* for a wait of an STA thread: its apartment's window (null: none yet), which gets a WM_ORPC for each queued call, and those
 * calls themselves, run here (false: there was none) */
constexpr UINT WM_ORPC = 0x0400 + 0x2C7;   /* WM_USER + n: a program's own windows may use the same number */
HWND sta_window(void);
bool run_sta_calls(void);
bool is_proxy(tt::IUnknown *u, DWORD *pid, uint64_t *oid);
/* private: answered only by the proxies between two apartments of one process (src/marshal.cpp) and by objects that are in
 * another process on Windows but in this one here */
TT_GUID(IID_TitaniaInprocProxy, 0x7469746e, 0x6961, 0x5058, 0x49, 0x4e, 0x50, 0x52, 0x4f, 0x43, 0x00, 0x01);
/* private: ApplicationActivationManager as CLSCTX_LOCAL_SERVER makes it */
TT_GUID(CLSID_TitaniaServerAam, 0x7469746e, 0x6961, 0x5058, 0x49, 0x4e, 0x50, 0x52, 0x4f, 0x43, 0x00, 0x02);

/* activation (com_runtime.cpp calls these) */
HRESULT local_class_object(const GUID &clsid, const GUID &iid, void **out);
void publish_class(const GUID &clsid, bool on);
void apartment_ended(long apt);
void prepare_apartment(void);   /* the calling STA can receive calls (CoRegisterClassObject for other processes) */
/* runs f(arg) on apartment apt's thread (tt_com_apartment) through its message loop, in order, without waiting
 * (now when that is the caller's or the MTA); false: the apartment is gone. When the apartment ends, fail(arg) runs
 * if provided, else f(arg). */
bool apartment_run_async(long apt, void (*f)(void *), void *arg, void (*fail)(void *) = nullptr);
/* <runtime dir>/titania-<prefix hash>/com, a 0700 directory of this user; null: none that is safe
 * (out-of-process COM is off) */
const char *com_directory(void);

} // namespace orpc

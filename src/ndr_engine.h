/* the NDR engine's walker (src/ndr.cpp), for src/ndr_call.cpp and the exported Ndr* routines */
#pragma once
#include "ndr.h"
#include <unordered_map>
#include <vector>

namespace ndr {

enum : uint8_t {
    FC_BYTE = 1, FC_CHAR, FC_SMALL, FC_USMALL, FC_WCHAR, FC_SHORT, FC_USHORT, FC_LONG, FC_ULONG, FC_FLOAT, FC_HYPER, FC_DOUBLE,
    FC_ENUM16, FC_ENUM32, FC_IGNORE, FC_ERROR_STATUS_T, FC_RP, FC_UP, FC_OP, FC_FP, FC_STRUCT, FC_PSTRUCT, FC_CSTRUCT, FC_CPSTRUCT,
    FC_CVSTRUCT, FC_BOGUS_STRUCT, FC_CARRAY, FC_CVARRAY, FC_SMFARRAY, FC_LGFARRAY, FC_SMVARRAY, FC_LGVARRAY, FC_BOGUS_ARRAY,
    FC_C_CSTRING = 0x22, FC_C_WSTRING = 0x25, FC_CSTRING = 0x26, FC_WSTRING = 0x29, FC_ENCAPSULATED_UNION = 0x2a,
    FC_NON_ENCAPSULATED_UNION = 0x2b, FC_BYTE_COUNT_POINTER = 0x2c, FC_TRANSMIT_AS = 0x2d, FC_REPRESENT_AS = 0x2e, FC_IP = 0x2f,
    FC_BIND_CONTEXT = 0x30, FC_BIND_GENERIC = 0x31, FC_BIND_PRIMITIVE = 0x32, FC_AUTO_HANDLE = 0x33, FC_CALLBACK_HANDLE = 0x34,
    FC_POINTER = 0x36, FC_ALIGNM2 = 0x37, FC_ALIGNM4 = 0x38, FC_ALIGNM8 = 0x39, FC_STRUCTPAD1 = 0x3d, FC_STRUCTPAD7 = 0x43,
    FC_STRING_SIZED = 0x44, FC_NO_REPEAT = 0x46, FC_FIXED_REPEAT = 0x47, FC_VARIABLE_REPEAT = 0x48, FC_FIXED_OFFSET = 0x49,
    FC_VARIABLE_OFFSET = 0x4a, FC_PP = 0x4b, FC_EMBEDDED_COMPLEX = 0x4c, FC_DEREFERENCE = 0x54, FC_DIV_2 = 0x55, FC_MULT_2 = 0x56,
    FC_ADD_1 = 0x57, FC_SUB_1 = 0x58, FC_CALLBACK = 0x59, FC_CONSTANT_IID = 0x5a, FC_END = 0x5b, FC_PAD = 0x5c,
    FC_HARD_STRUCT = 0xb1 /* FC_FORCED_BOGUS_STRUCT */, FC_USER_MARSHAL = 0xb4, FC_RANGE = 0xb7, FC_INT3264 = 0xb8, FC_UINT3264 = 0xb9,
};
enum : uint8_t { FC_ALLOCATE_ALL_NODES = 0x01, FC_DONT_FREE = 0x02, FC_ALLOCED_ON_STACK = 0x04, FC_SIMPLE_POINTER = 0x08, FC_POINTER_DEREF = 0x10 };
enum Mode : uint8_t { M_MARSHAL, M_UNMARSHAL, M_FREE };

uint32_t base_wire_size(uint8_t fc);
uint32_t base_mem_size(uint8_t fc);

/* full pointers: referent ids per address and addresses (with the referent's type) per id (one table per call) */
struct FullRef { void *p; const uint8_t *target; };
struct FullPtr {
    std::unordered_map<void *, uint32_t> ids;
    std::unordered_map<uint32_t, FullRef> ptrs;
    std::unordered_map<void *, uint8_t> freed;
    uint32_t next = 0;
};
struct Deferred { const uint8_t *target; uint8_t *slot; uint8_t attr, kind; uint32_t id; uint8_t *sbase; };
struct Check { const uint8_t *d; uint8_t *cbase, *sbase; uint64_t wire; bool sw; };
/* what one unmarshalling produced, undone in reverse order when it fails (rollback): memory (with the slot that got it and
 * the slot's previous value), interface references, user_marshal objects (their format) */
enum : uint8_t { LOG_MEM, LOG_IFACE, LOG_USER };
struct LogEntry { uint8_t kind; void *p; void **slot; void *old; const uint8_t *f; };
/* client: the element capacity of the caller's memory the request described (UINT32_MAX: a referent, no array) */
typedef std::unordered_map<const void *, uint32_t> Caps;

constexpr DWORD ERR_TRIAL_UNKNOWN = 0xFFFFFFFF;   /* Eng::err of a trial: only the program's code knows the end */
struct Eng {
    MIDL_STUB_MESSAGE_ *m;
    Mode mode = M_MARSHAL;
    bool dry = false;              /* sizing: marshalling that only advances Buffer (from BufferLength) */
    bool trial = false;            /* unmarshalling only to learn where the value ends on the wire: calls no program code */
    bool must_alloc = false;       /* unmarshalling: no memory below here is the caller's */
    bool out_only = false;         /* client [out]-only param: reuse caller's writable pre-allocated pointers, never Release/free */
    DWORD err = 0;
    std::vector<Deferred> *defer = nullptr;   /* the referents of the constructed type being walked */
    std::vector<Check> *checks = nullptr;     /* conformances to compare once every parameter is in */
    FullPtr *full = nullptr;
    uint8_t *cur_struct = nullptr;            /* FC_POINTER_CONFORMANCE's base */
    uint32_t unique_ids = 0;
    std::vector<LogEntry> *log = nullptr;     /* unmarshalling: what was produced (rollback) */
    Caps *caps = nullptr;                     /* client: marshalling records, unmarshalling checks (record_cap, cap_ok) */
    const uint8_t *hoist_arr = nullptr;       /* the array of an enclosing structure that carries its conformance (mx) */
    uint32_t hoist_mx = 0;
    uint8_t *hoist_pos = nullptr;             /* marshalling: where that count goes */
    uintptr_t stack_floor = 0;                /* pointee recursion stops above it (deep lists) */

    uint64_t *mem_tally = nullptr;            /* trial memsize: sum of child referent allocations */

    explicit Eng(MIDL_STUB_MESSAGE_ *msg, Mode md) : m(msg), mode(md) {}
    void fail(DWORD s, int line = __builtin_LINE(), const char *file = __builtin_FILE());
    void align(uint32_t n);
    void put(const void *p, uint64_t n);
    bool get(void *p, size_t n);
    size_t left(void) const;
    void *alloc(size_t n);
    void release(void *p);
    void note_slot(void **slot, void *old);
    void rollback(void);
    void record_cap(const void *mem, uint64_t n);
    bool cap_ok(uint8_t *mem, uint64_t n, const uint8_t *cd, uint8_t *sbase);
    bool stack_ok(void);

    uint64_t eval(const uint8_t *d, uint8_t *cbase, uint8_t *sbase, bool *none, bool *known, bool sw = false, bool is_var = false);
    void check_corr(const uint8_t *d, uint8_t *cbase, uint8_t *sbase, uint64_t wire, bool sw = false);
    void finish_checks(void);
    uint32_t corr_len(void) const { return 4u + m->CorrDespIncrement; }

    uint32_t memsize(const uint8_t *f);
    uint32_t elem_memsize(const uint8_t *el);
    size_t wire_memsize(const uint8_t *f);
    bool peek_count(uint32_t *n);
    bool count_fits(uint64_t n, uint32_t wire);

    void walk(uint8_t *mem, const uint8_t *f);
    void base(uint8_t *mem, uint8_t fc);
    void range(uint8_t *mem, const uint8_t *f);
    void pointer(uint8_t *slot, const uint8_t *f, bool top, bool referent = false);
    void pointee(uint8_t *slot, const uint8_t *target, uint8_t attr);
    void unmarshal_pointee(uint8_t *slot, const uint8_t *target, uint8_t attr, uint8_t kind, uint32_t id);
    void run_deferred(std::vector<Deferred> &list);
    void pointer_member(uint8_t *slot, const uint8_t *f, uint8_t *sbase);
    uint32_t full_id(void *p, bool *first);
    void iface(uint8_t *slot, const uint8_t *f, bool top);
    void iface_data(uint8_t *slot, const uint8_t *f, uint8_t *sbase);
    void user_marshal(uint8_t *mem, const uint8_t *f);
    void user_marshal_data(uint8_t *mem, const uint8_t *f);
    void cstring(uint8_t *mem, const uint8_t *f, uint8_t *sbase, bool hoisted, uint32_t mx);
    void fstring(uint8_t *mem, const uint8_t *f);
    void pointer_layout(const uint8_t *pp, uint8_t *mem, uint8_t *wire, uint32_t count, const uint8_t *old = nullptr, size_t old_len = 0);
    void get_flat(uint8_t *mem, size_t n, const uint8_t *pp, uint32_t count);
    void free_layout(const uint8_t *pp, uint8_t *mem, uint32_t count);
    void members(uint8_t *mem, const uint8_t *p, const uint8_t *ptrs);
    void structure(uint8_t *mem, const uint8_t *f);
    bool embeds(const uint8_t *p, const uint8_t *arr);
    bool hoisted_count(const uint8_t *arr, uint8_t *amem, uint8_t *mem, uint32_t *mx);
    uint64_t conformance_of(const uint8_t *arr, uint8_t *amem, uint8_t *sbase);
    void array(uint8_t *mem, const uint8_t *f, uint8_t *sbase, bool hoisted, uint32_t mx, uint32_t *out_act = nullptr, std::vector<uint8_t> *save_old = nullptr);
    void union_(uint8_t *mem, const uint8_t *f);
    void union_body(uint8_t *mem, const uint8_t *arms, int64_t tag);
};

/* Full pointer translation table helpers (implemented in src/ndr_ext.cpp) */
int fp_query_ptr(void *tables, void *ptr, uint8_t query_type, ULONG *ref_id);
int fp_query_refid(void *tables, ULONG ref_id, uint8_t query_type, void **pp);
void fp_insert_refid(void *tables, ULONG ref_id, void *ptr);
int fp_free(void *tables, void *ptr);

/* Tracked RPC message buffer helpers (implemented in src/rpc_rt.cpp) */
void *rpc_alloc_buf(size_t len);
void rpc_free_buf(void *p);

}

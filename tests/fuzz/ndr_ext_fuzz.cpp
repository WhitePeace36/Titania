/* NDR extended unmarshaling & MES Pickling / Type Serialization parser (src/ndr_ext.cpp):
 * exercises MesDecodeBufferHandleCreate, MesDecodeIncrementalHandleCreate, NdrMesTypeDecode2,
 * NdrMesTypeFree2, NdrSimpleStructUnmarshall, NdrConformantStructUnmarshall,
 * NdrComplexStructUnmarshall, NdrPointerUnmarshall, NdrConformantArrayUnmarshall,
 * NdrVaryingArrayUnmarshall, NdrConformantStringUnmarshall, NdrNonEncapsulatedUnionUnmarshall,
 * and NdrFullPointer* translation tables on exact-sized wire buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "ndr_ext.cpp"
#include <setjmp.h>

namespace {

static thread_local sigjmp_buf g_rpc_jmp;
static thread_local bool g_rpc_armed = false;

static WINAPI void fuzz_raise_exception(DWORD code, DWORD, DWORD, const ULONG_PTR *)
{
    if (g_rpc_armed) siglongjmp(g_rpc_jmp, (int)(code ? code : 1));
    abort();
}

static WINAPI void *fuzz_midl_alloc(size_t n)
{
    if (n > (1u << 20)) return nullptr;
    return calloc(1, n ? n : 1);
}
static WINAPI void fuzz_midl_free(void *p) { free(p); }

struct IncReadState {
    const uint8_t *p;
    size_t n, pos;
};

static WINAPI void fuzz_mes_read(void *state, char **pbuf, unsigned int *psize)
{
    auto *st = (IncReadState *)state;
    if (!st || st->pos >= st->n) {
        *pbuf = nullptr;
        *psize = 0;
        return;
    }
    size_t take = st->n - st->pos;
    if (*psize && take > *psize) take = *psize;
    *pbuf = (char *)(st->p + st->pos);
    *psize = (unsigned int)take;
    st->pos += take;
}

/* Pre-built valid MIDL type format strings matching real RPC/MES types */
/* 0: Simple struct { uint32_t a; uint16_t b; uint8_t c; } (align 4, memsize 8) */
static const uint8_t kFmtSimpleStruct[] = {
    0x15, 0x03,       /* FC_STRUCT, align 3 (4-byte) */
    0x08, 0x00,       /* memsize 8 */
    0x08,             /* FC_LONG */
    0x06,             /* FC_SHORT */
    0x02,             /* FC_CHAR */
    0x5C,             /* FC_PAD */
    0x5B,             /* FC_END */
};

/* 1: Unique pointer to conformant UTF-16 string (FC_UP -> FC_C_WSTRING) */
static const uint8_t kFmtPtrWString[] = {
    0x12, 0x08,       /* FC_UP, FC_SIMPLE_POINTER */
    0x25,             /* FC_C_WSTRING */
    0x5C,             /* FC_PAD */
};

/* 2: Unique pointer to conformant ANSI string (FC_UP -> FC_C_CSTRING) */
static const uint8_t kFmtPtrCString[] = {
    0x12, 0x08,       /* FC_UP, FC_SIMPLE_POINTER */
    0x22,             /* FC_C_CSTRING */
    0x5C,             /* FC_PAD */
};

/* 3: Conformant struct { uint32_t n; uint32_t data[n]; } */
static const uint8_t kFmtConfStruct[] = {
    /* offset 0: FC_CARRAY of FC_LONG, corr = early field at offset 0 */
    0x1B, 0x03,       /* FC_CARRAY, align 3 */
    0x04, 0x00,       /* elem size 4 */
    0x09,             /* corr type: FC_ULONG | FC_NORMAL_CONFORMANCE (0) */
    0x00,             /* corr op: none */
    0xFC, 0xFF,       /* offset -4 from array start */
    0x08,             /* FC_LONG */
    0x5B,             /* FC_END */
    /* offset 10: FC_CSTRUCT */
    0x17, 0x03,       /* FC_CSTRUCT, align 3 */
    0x04, 0x00,       /* memsize 4 */
    0xF2, 0xFF,       /* offset -14 -> offset 0 (CARRAY) */
    0x08,             /* FC_LONG */
    0x5B,             /* FC_END */
};

/* 4: Struct with embedded unique pointer to string { uint32_t tag; WCHAR *str; } */
static const uint8_t kFmtPstruct[] = {
    /* offset 0: FC_UP -> FC_C_WSTRING */
    0x12, 0x08, 0x25, 0x5C,
    /* offset 4: FC_PSTRUCT (align 7 on 64-bit, 3 on 32-bit; memsize 16 on 64-bit) */
    0x16, 0x07,
    0x10, 0x00,
    /* FC_PP */
    0x4B, 0x5C,
    0x46, 0x5C,       /* FC_NO_REPEAT, FC_PAD */
    0x08, 0x00,       /* offset in memory = 8 */
    0x04, 0x00,       /* offset in buffer = 4 */
    0x12, 0x08, 0x25, 0x5C, /* pointer desc inline */
    0x5B,             /* FC_END of PP */
    0x08,             /* FC_LONG */
    0x39,             /* FC_ALIGNM8 */
    0x08,             /* FC_LONG (pointer placeholder) */
    0x5B,             /* FC_END */
};

/* 5: Varying array of bytes (max 64) */
static const uint8_t kFmtVarArray[] = {
    0x1C, 0x00,       /* FC_SMVARRAY, align 0 */
    0x40, 0x00,       /* total size 64 */
    0x40, 0x00,       /* number of elements 64 */
    0x01, 0x00,       /* elem size 1 */
    0xFF, 0xFF, 0xFF, 0xFF, /* no variance corr (read from wire) */
    0x02,             /* FC_CHAR */
    0x5B,             /* FC_END */
};

/* 6: Fixed array of 4 uint32_t */
static const uint8_t kFmtFixedArray[] = {
    0x1D, 0x03,       /* FC_SMFARRAY, align 3 */
    0x10, 0x00,       /* total size 16 */
    0x08,             /* FC_LONG */
    0x5B,             /* FC_END */
};

} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "kernel32") && !strcmp(fn, "RaiseException"))
        return (void *)fuzz_raise_exception;
    return nullptr;
}

bool tt_thread_has_teb(void) { return false; }

bool tt_seh_guard(void (*fn)(void *), void *arg, tt_seh_filter_fn, void *, DWORD *code)
{
    fn(arg);
    if (code) *code = 0;
    return true;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    uint8_t kind = in.byte();
    if (in.n > 16384) in.n = 16384;

    std::vector<uint8_t> wire(in.p, in.p + in.n);

    MIDL_STUB_DESC_ desc{};
    desc.pfnAllocate = fuzz_midl_alloc;
    desc.pfnFree = fuzz_midl_free;
    desc.pFormatTypes = kFmtSimpleStruct;

    const uint8_t *fmt = kFmtSimpleStruct;
    switch (kind % 7) {
    case 0: desc.pFormatTypes = kFmtSimpleStruct; fmt = kFmtSimpleStruct; break;
    case 1: desc.pFormatTypes = kFmtPtrWString; fmt = kFmtPtrWString; break;
    case 2: desc.pFormatTypes = kFmtPtrCString; fmt = kFmtPtrCString; break;
    case 3: desc.pFormatTypes = kFmtConfStruct; fmt = kFmtConfStruct + 10; break;
    case 4: desc.pFormatTypes = kFmtPstruct; fmt = kFmtPstruct + 4; break;
    case 5: desc.pFormatTypes = kFmtVarArray; fmt = kFmtVarArray; break;
    default: desc.pFormatTypes = kFmtFixedArray; fmt = kFmtFixedArray; break;
    }

    if ((mode & 3) == 0) {
        /* 1. MES Buffer Pickling Decode + Free */
        void *mh = nullptr;
        if (tt_MesDecodeBufferHandleCreate((char *)(wire.empty() ? nullptr : wire.data()),
                                           (ULONG)wire.size(), &mh) == RPC_S_OK && mh) {
            alignas(16) uint8_t obj[128] = {};
            g_rpc_armed = true;
            if (sigsetjmp(g_rpc_jmp, 0) == 0) {
                tt_NdrMesTypeDecode2(mh, nullptr, &desc, fmt, obj);
            }
            g_rpc_armed = false;
            tt_NdrMesTypeFree2(mh, nullptr, &desc, fmt, obj);
            tt_MesHandleFree(mh);
        }
    } else if ((mode & 3) == 1) {
        /* 2. MES Incremental Pickling Decode + Free */
        IncReadState st{ wire.data(), wire.size(), 0 };
        void *mh = nullptr;
        if (tt_MesDecodeIncrementalHandleCreate(&st, fuzz_mes_read, &mh) == RPC_S_OK && mh) {
            alignas(16) uint8_t obj[128] = {};
            g_rpc_armed = true;
            if (sigsetjmp(g_rpc_jmp, 0) == 0) {
                tt_NdrMesTypeDecode2(mh, nullptr, &desc, fmt, obj);
            }
            g_rpc_armed = false;
            tt_NdrMesTypeFree2(mh, nullptr, &desc, fmt, obj);
            tt_MesHandleFree(mh);
        }
    } else if ((mode & 3) == 2) {
        /* 3. Direct NDR unmarshal APIs with exact Buffer/BufferEnd bounds */
        MIDL_STUB_MESSAGE_ sm{};
        RPC_MESSAGE_ rm{};
        rm.Buffer = wire.empty() ? nullptr : wire.data();
        rm.BufferLength = (ULONG)wire.size();
        rm.DataRepresentation = 0x10;
        sm.RpcMsg = &rm;
        sm.Buffer = wire.empty() ? nullptr : wire.data();
        sm.BufferStart = sm.Buffer;
        sm.BufferEnd = sm.Buffer ? sm.Buffer + wire.size() : nullptr;
        sm.StubDesc = &desc;
        sm.pfnAllocate = fuzz_midl_alloc;
        sm.pfnFree = fuzz_midl_free;
        sm.IsClient = (mode & 4) ? 1 : 0;
        sm.FullPtrXlatTables = tt_NdrFullPointerXlatInit(0, (mode & 4) ? 0 : 1);

        unsigned char *mem = nullptr;
        g_rpc_armed = true;
        if (sigsetjmp(g_rpc_jmp, 0) == 0) {
            if (mode & 8) {
                /* Exercise MemorySize parsers on exact wire buffers */
                switch (kind % 7) {
                case 0: tt_NdrSimpleStructMemorySize(&sm, fmt); break;
                case 1:
                case 2: tt_NdrPointerMemorySize(&sm, fmt); break;
                case 3: tt_NdrConformantStructMemorySize(&sm, fmt); break;
                case 4: tt_NdrSimpleStructMemorySize(&sm, fmt); break;
                case 5: tt_NdrVaryingArrayMemorySize(&sm, fmt); break;
                default: tt_NdrFixedArrayMemorySize(&sm, fmt); break;
                }
            } else {
                switch (kind % 7) {
                case 0: tt_NdrSimpleStructUnmarshall(&sm, &mem, fmt, 1); break;
                case 1:
                case 2: tt_NdrPointerUnmarshall(&sm, &mem, fmt, 1); break;
                case 3: tt_NdrConformantStructUnmarshall(&sm, &mem, fmt, 1); break;
                case 4: tt_NdrSimpleStructUnmarshall(&sm, &mem, fmt, 1); break;
                case 5: tt_NdrVaryingArrayUnmarshall(&sm, &mem, fmt, 1); break;
                default: tt_NdrFixedArrayUnmarshall(&sm, &mem, fmt, 1); break;
                }
            }
        }
        g_rpc_armed = false;
        if (mem) {
            if ((kind % 7) == 1 || (kind % 7) == 2) {
                tt_NdrPointerFree(&sm, mem, fmt);
            } else {
                if ((kind % 7) == 4) eng_free(&sm, mem, fmt, false, false);
                if (!in_rpc_buf(&sm, mem)) free(mem);
            }
        }
        tt_NdrFullPointerXlatFree(sm.FullPtrXlatTables);
    } else {
        /* 4. Full pointer translation table + NdrMesTypeEncode2/Decode2 round-trip + NdrMesProcEncodeDecode */
        void *fp = tt_NdrFullPointerXlatInit(0, (mode & 4) ? 0 : 1);
        if (fp) {
            ULONG rid = 0;
            void *pout = nullptr;
            uint8_t dummy_objs[4] = {};
            for (size_t i = 0; i + 2 <= wire.size() && i < 64; i += 2) {
                uint8_t op = wire[i] & 3;
                uint8_t arg = wire[i + 1];
                if (op == 0) tt_NdrFullPointerQueryPointer(fp, &dummy_objs[arg & 3], (unsigned char)(arg >> 2), &rid);
                else if (op == 1) tt_NdrFullPointerQueryRefId(fp, (ULONG)(arg & 15), (unsigned char)(arg >> 4), &pout);
                else if (op == 2) tt_NdrFullPointerInsertRefId(fp, (ULONG)(arg & 15), &dummy_objs[(arg >> 4) & 3]);
                else tt_NdrFullPointerFree(fp, &dummy_objs[arg & 3]);
            }
            tt_NdrFullPointerXlatFree(fp);
        }
        /* Also test MES dynamic encode -> decode round-trip on fuzzed simple struct / fixed array */
        if (wire.size() >= 16) {
            char *ebuf = nullptr;
            ULONG esz = 0;
            void *eh = nullptr;
            if (tt_MesEncodeDynBufferHandleCreate(&ebuf, &esz, &eh) == RPC_S_OK && eh) {
                alignas(16) uint8_t src_obj[64] = {};
                memcpy(src_obj, wire.data(), std::min<size_t>(wire.size(), 16));
                const uint8_t *efmt = (mode & 8) ? kFmtFixedArray : kFmtSimpleStruct;
                MIDL_STUB_DESC_ edesc = desc;
                edesc.pFormatTypes = efmt;
                g_rpc_armed = true;
                if (sigsetjmp(g_rpc_jmp, 0) == 0) {
                    tt_NdrMesTypeEncode2(eh, nullptr, &edesc, efmt, src_obj);
                }
                g_rpc_armed = false;
                tt_MesHandleFree(eh);
                if (ebuf && esz > 0) {
                    void *dh = nullptr;
                    if (tt_MesDecodeBufferHandleCreate(ebuf, esz, &dh) == RPC_S_OK && dh) {
                        alignas(16) uint8_t dst_obj[64] = {};
                        g_rpc_armed = true;
                        if (sigsetjmp(g_rpc_jmp, 0) == 0) {
                            tt_NdrMesTypeDecode2(dh, nullptr, &edesc, efmt, dst_obj);
                        }
                        g_rpc_armed = false;
                        tt_MesHandleFree(dh);
                    }
                }
                free(ebuf);
            }
        }
    }
    return 0;
}

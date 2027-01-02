/*
 * d3dcompiler_47 / _46:
 *   - D3DAssemble (SM1.x / SM2.x / SM3.0 Direct3D shader assembler);
 *   - D3DLoadModule (ID3D11Module, ID3D11ModuleInstance with resource slot rebinding);
 *   - D3DCreateLinker (ID3D11Linker: Link, UseLibrary, AddClipPlaneFromCBuffer);
 *   - D3DCreateFunctionLinkingGraph (ID3D11FunctionLinkingGraph, ID3D11LinkingNode);
 *   - D3DReflectLibrary (ID3D11LibraryReflection, ID3D11FunctionReflection, ID3D11FunctionParameterReflection).
 */
#include "d3dcompiler_int.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/live_com.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/sysv_lock.h"
#include <pthread.h>
#include <algorithm>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_d3dc {
/* ---- D3D11 Shader Reflection / Linking ABI structs & COM interfaces (outside anonymous namespace) ---- */
struct D3D11_PARAMETER_DESC_ {
    const char *Name;
    const char *SemanticName;
    UINT Type;
    UINT Class;
    UINT Rows;
    UINT Columns;
    UINT InterpolationMode;
    UINT Flags;
    UINT FirstInRegister;
    UINT FirstInComponent;
    UINT FirstOutRegister;
    UINT FirstOutComponent;
};
static_assert(sizeof(D3D11_PARAMETER_DESC_) == (TT_64 ? 56 : 48), "D3D11_PARAMETER_DESC layout");

struct D3D11_FUNCTION_DESC_ {
    UINT Version;
    const char *Creator;
    UINT Flags;
    UINT ConstantBuffers;
    UINT BoundResources;
    UINT InstructionCount;
    UINT TempRegisterCount;
    UINT TempArrayCount;
    UINT DefCount;
    UINT DclCount;
    UINT TextureNormalInstructions;
    UINT TextureLoadInstructions;
    UINT TextureCompInstructions;
    UINT TextureBiasInstructions;
    UINT TextureGradientInstructions;
    UINT FloatInstructionCount;
    UINT IntInstructionCount;
    UINT UintInstructionCount;
    UINT StaticFlowControlCount;
    UINT DynamicFlowControlCount;
    UINT MacroInstructionCount;
    UINT ArrayInstructionCount;
    UINT MovInstructionCount;
    UINT MovcInstructionCount;
    UINT ConversionInstructionCount;
    UINT BitwiseInstructionCount;
    UINT MinFeatureLevel;
    alignas(8) uint64_t RequiredFeatureFlags;
    const char *Name;
    INT FunctionParameterCount;
    BOOL HasReturn;
    BOOL Has10Level9VertexShader;
    BOOL Has10Level9PixelShader;
};
static_assert(offsetof(D3D11_FUNCTION_DESC_, RequiredFeatureFlags) == (TT_64 ? 120 : 112), "D3D11_FUNCTION_DESC 64-bit alignment");
static_assert(sizeof(D3D11_FUNCTION_DESC_) == (TT_64 ? 152 : 144), "D3D11_FUNCTION_DESC layout");

struct D3D11_LIBRARY_DESC_ {
    const char *Creator;
    UINT Flags;
    UINT FunctionCount;
};
static_assert(sizeof(D3D11_LIBRARY_DESC_) == (TT_64 ? 16 : 12), "D3D11_LIBRARY_DESC layout");

struct D3D11_SHADER_BUFFER_DESC_ {
    const char *Name;
    UINT Type;
    UINT Variables;
    UINT Size;
    UINT uFlags;
};
static_assert(sizeof(D3D11_SHADER_BUFFER_DESC_) == (TT_64 ? 24 : 20), "D3D11_SHADER_BUFFER_DESC layout");
struct D3D11_SHADER_VARIABLE_DESC_ {
    const char *Name;
    UINT StartOffset;
    UINT Size;
    UINT uFlags;
    void *DefaultValue;
    UINT StartTexture;
    UINT TextureSize;
    UINT StartSampler;
    UINT SamplerSize;
};
static_assert(sizeof(D3D11_SHADER_VARIABLE_DESC_) == (TT_64 ? 48 : 36), "D3D11_SHADER_VARIABLE_DESC layout");
struct D3D11_SHADER_TYPE_DESC_ {
    UINT Class;
    UINT Type;
    UINT Rows;
    UINT Columns;
    UINT Elements;
    UINT Members;
    UINT Offset;
    const char *Name;
};
static_assert(sizeof(D3D11_SHADER_TYPE_DESC_) == (TT_64 ? 40 : 32), "D3D11_SHADER_TYPE_DESC layout");
struct D3D11_SHADER_INPUT_BIND_DESC_ {
    const char *Name;
    UINT Type;
    UINT BindPoint;
    UINT BindCount;
    UINT uFlags;
    UINT ReturnType;
    UINT Dimension;
    UINT NumSamples;
};
static_assert(sizeof(D3D11_SHADER_INPUT_BIND_DESC_) == (TT_64 ? 40 : 32), "D3D11_SHADER_INPUT_BIND_DESC layout");

struct ID3D11ShaderReflectionType_ {
    virtual HRESULT WINAPI GetDesc(D3D11_SHADER_TYPE_DESC_ *desc) = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByIndex(UINT index) = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByName(const char *name) = 0;
    virtual const char *WINAPI GetMemberTypeName(UINT index) = 0;
    virtual HRESULT WINAPI IsEqual(ID3D11ShaderReflectionType_ *type) = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetSubType() = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetBaseClass() = 0;
    virtual UINT WINAPI GetNumInterfaces() = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetInterfaceByIndex(UINT index) = 0;
    virtual HRESULT WINAPI IsOfType(ID3D11ShaderReflectionType_ *type) = 0;
    virtual HRESULT WINAPI ImplementsInterface(ID3D11ShaderReflectionType_ *base) = 0;
};
struct ID3D11ShaderReflectionConstantBuffer_;
struct ID3D11ShaderReflectionVariable_ {
    virtual HRESULT WINAPI GetDesc(D3D11_SHADER_VARIABLE_DESC_ *desc) = 0;
    virtual ID3D11ShaderReflectionType_ *WINAPI GetType() = 0;
    virtual ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetBuffer() = 0;
    virtual UINT WINAPI GetInterfaceSlot(UINT index) = 0;
};
struct ID3D11ShaderReflectionConstantBuffer_ {
    virtual HRESULT WINAPI GetDesc(D3D11_SHADER_BUFFER_DESC_ *desc) = 0;
    virtual ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByIndex(UINT index) = 0;
    virtual ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *name) = 0;
};
struct ID3D11FunctionParameterReflection_ {
    virtual HRESULT WINAPI GetDesc(D3D11_PARAMETER_DESC_ *desc) = 0;
};
struct ID3D11FunctionReflection_ {
    virtual HRESULT WINAPI GetDesc(D3D11_FUNCTION_DESC_ *desc) = 0;
    virtual ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT index) = 0;
    virtual ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByName(const char *name) = 0;
    virtual HRESULT WINAPI GetResourceBindingDesc(UINT index, D3D11_SHADER_INPUT_BIND_DESC_ *desc) = 0;
    virtual ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *name) = 0;
    virtual HRESULT WINAPI GetResourceBindingDescByName(const char *name, D3D11_SHADER_INPUT_BIND_DESC_ *desc) = 0;
    virtual ID3D11FunctionParameterReflection_ *WINAPI GetFunctionParameter(INT index) = 0;
};
struct ID3D11LibraryReflection_ : tt::IUnknown {
    virtual HRESULT WINAPI GetDesc(D3D11_LIBRARY_DESC_ *desc) = 0;
    virtual ID3D11FunctionReflection_ *WINAPI GetFunctionByIndex(INT index) = 0;
};

struct ID3D11ModuleInstance_ : tt::IUnknown {
    virtual HRESULT WINAPI BindConstantBuffer(UINT src_slot, UINT dst_slot, UINT dst_offset) = 0;
    virtual HRESULT WINAPI BindConstantBufferByName(const char *name, UINT dst_slot, UINT dst_offset) = 0;
    virtual HRESULT WINAPI BindResource(UINT src_slot, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindResourceByName(const char *name, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindSampler(UINT src_slot, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindSamplerByName(const char *name, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindResourceAsUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) = 0;
    virtual HRESULT WINAPI BindResourceAsUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) = 0;
};
struct ID3D11Module_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(const char *instance_namespace, ID3D11ModuleInstance_ **instance) = 0;
};
struct ID3D11Linker_ : tt::IUnknown {
    virtual HRESULT WINAPI Link(ID3D11ModuleInstance_ *instance, const char *instance_name, const char *target_name,
                                UINT flags, ID3DBlob_ **shader, ID3DBlob_ **messages) = 0;
    virtual HRESULT WINAPI UseLibrary(ID3D11ModuleInstance_ *instance) = 0;
    virtual HRESULT WINAPI AddClipPlaneFromCBuffer(UINT slot, UINT entry) = 0;
};
struct ID3D11LinkingNode_ : tt::IUnknown {};
struct ID3D11FunctionLinkingGraph_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateModuleInstance(ID3D11ModuleInstance_ **instance, ID3DBlob_ **messages) = 0;
    virtual HRESULT WINAPI SetInputSignature(const D3D11_PARAMETER_DESC_ *parameter_desc, UINT parameter_count,
                                             ID3D11LinkingNode_ **input_node) = 0;
    virtual HRESULT WINAPI SetOutputSignature(const D3D11_PARAMETER_DESC_ *parameter_desc, UINT parameter_count,
                                              ID3D11LinkingNode_ **output_node) = 0;
    virtual HRESULT WINAPI CallFunction(const char *instance_namespace, ID3D11Module_ *function_module,
                                        const char *function_name, ID3D11LinkingNode_ **call_node) = 0;
    virtual HRESULT WINAPI PassValue(ID3D11LinkingNode_ *src_node, INT src_parameter_index,
                                     ID3D11LinkingNode_ *dst_node, INT dst_parameter_index) = 0;
    virtual HRESULT WINAPI PassValueWithSwizzle(ID3D11LinkingNode_ *src_node, INT src_parameter_index, const char *src_swizzle,
                                                ID3D11LinkingNode_ *dst_node, INT dst_parameter_index, const char *dst_swizzle) = 0;
    virtual HRESULT WINAPI GetLastError(ID3DBlob_ **error) = 0;
    virtual HRESULT WINAPI GenerateHlsl(UINT flags, ID3DBlob_ **hlsl) = 0;
};
} // namespace tt_d3dc
using namespace tt_d3dc;

namespace {

constexpr HRESULT D3DXERR_INVALIDDATA_ = (HRESULT)0x88760b59;
constexpr uint32_t TAG_DXBC_ = 0x43425844, TAG_SHDR_ = 0x52444853, TAG_SHEX_ = 0x58454853;
constexpr uint32_t TAG_RDEF_ = 0x46454452, TAG_STAT_ = 0x54415453, TAG_SFI0_ = 0x30494653;
constexpr uint32_t TAG_LIBH_ = 0x4842494C, TAG_LIBF_ = 0x4642494C, TAG_LFS0_ = 0x3053464C;
constexpr uint32_t TAG_OSGN_ = 0x4E47534F, TAG_OSG1_ = 0x3147534F;

TT_GUID(IID_ID3D11LibraryReflection_, 0x54384f1b, 0x5b3e, 0x4bb7, 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6);
TT_GUID(IID_ID3D11ModuleInstance_, 0x469e07f7, 0x045a, 0x48d5, 0xaa, 0x12, 0x68, 0xa4, 0x78, 0xcd, 0xf7, 0x5d);
TT_GUID(IID_ID3D11Module_, 0xcac701ee, 0x80fc, 0x4122, 0x82, 0x42, 0x10, 0xb3, 0x9c, 0x8c, 0xec, 0x34);
TT_GUID(IID_ID3D11Linker_, 0x59a6cd0e, 0xe10d, 0x4c1f, 0x88, 0xc0, 0x63, 0xab, 0xa1, 0xda, 0xf3, 0x0e);
TT_GUID(IID_ID3D11LinkingNode_, 0xd80dd70c, 0x8d2f, 0x4751, 0x94, 0xa1, 0x03, 0xc7, 0x9b, 0x35, 0x56, 0xdb);
TT_GUID(IID_ID3D11FunctionLinkingGraph_, 0x54133220, 0x1ce8, 0x43d3, 0x82, 0x36, 0x98, 0x55, 0xc5, 0xce, 0xec, 0xff);

inline uint32_t rd32(const unsigned char *p) { return tt_rd32_le(p); }
inline void wr32(unsigned char *p, uint32_t v) { tt_wr32_le(p, v); }
inline bool str_append(std::string &s, const char *p, size_t n)
{
    if (!n) return true;
    size_t need = 0;
    if (!tt::checked_add(s.size(), n, &need) || !tt::try_str_reserve(s, need)) return false;
    s.append(p, n);
    return true;
}
inline bool str_append(std::string &s, const char *p) { return str_append(s, p, strlen(p)); }
inline bool str_append(std::string &s, const std::string &o) { return str_append(s, o.data(), o.size()); }
inline bool str_append_ch(std::string &s, char c) { return str_append(s, &c, 1); }
inline bool str_assign(std::string &s, const char *p, size_t n) { s.clear(); return str_append(s, p, n); }
inline bool str_assign(std::string &s, const char *p) { return str_assign(s, p, strlen(p)); }
inline bool str_assign(std::string &s, const std::string &o) { return str_assign(s, o.data(), o.size()); }
template <typename V, typename U>
inline bool try_push(V &v, U &&x)
{
    size_t need = 0;
    if (!tt::checked_add(v.size(), (size_t)1u, &need) || !tt::try_vec_grow(v, need)) return false;
    v.push_back(std::forward<U>(x));
    return true;
}
template <typename M>
inline bool try_copy_map(const M &src, M &dst)
{
    dst.clear();
    for (const auto &kv : src) {
        if (!tt::try_hash_insert_probe(dst)) { dst.clear(); return false; }
        dst.emplace(kv.first, kv.second);
    }
    return true;
}
inline bool buf_append_cstr(tt::TryBuf &b, const char *s) { return b.append(s, strlen(s)); }
inline bool buf_append_str(tt::TryBuf &b, const std::string &s) { return b.append(s.data(), s.size()); }
inline bool buf_append_ch(tt::TryBuf &b, char c) { return b.append(&c, 1); }

inline bool read_cstr(const unsigned char *base, size_t size, uint32_t off, std::string &out)
{
    if (off >= size) return false;
    const unsigned char *end = (const unsigned char *)memchr(base + off, 0, size - off);
    if (!end) return false;
    return str_assign(out, (const char *)(base + off), (size_t)(end - (base + off)));
}

/* ============================================================================
 * 1. D3DAssemble: Direct3D SM1.x / SM2.x / SM3.0 shader bytecode assembler
 * ============================================================================ */
struct asm_state {
    std::string file;
    int line = 1;
    std::string errors;
    bool is_ps = false;
    int major = 0, minor = 0;
    bool has_version = false;
    bool oom = false;
    std::vector<uint32_t> code;

    void err(const char *msg)
    {
        char buf[64];
        snprintf(buf, sizeof buf, "(%d): error: ", line);
        if (!str_append(errors, file.empty() ? "memory" : file.c_str()) ||
            !str_append(errors, buf) ||
            !str_append(errors, msg) ||
            !str_append_ch(errors, '\n'))
            oom = true;
    }
    void err_q(const char *prefix, const std::string &arg, const char *suffix = "")
    {
        char buf[64];
        snprintf(buf, sizeof buf, "(%d): error: ", line);
        if (!str_append(errors, file.empty() ? "memory" : file.c_str()) ||
            !str_append(errors, buf) ||
            !str_append(errors, prefix) ||
            !str_append(errors, arg) ||
            !str_append(errors, suffix) ||
            !str_append_ch(errors, '\n'))
            oom = true;
    }
};

bool try_to_lower_ascii(const std::string &s, std::string &out)
{
    if (!str_assign(out, s)) return false;
    for (char &c : out) c = (char)tolower((unsigned char)c);
    return true;
}

struct GuestCStr {
    std::unique_ptr<char[]> buf;
    size_t len = 0;
    const char *c_str() const { return buf ? buf.get() : ""; }
    bool empty() const { return len == 0; }
    bool eq(const std::string &s) const { return s.size() == len && (!len || memcmp(s.data(), buf.get(), len) == 0); }
};

bool read_guest_cstr_buf(const char *p, GuestCStr &out)
{
    out.buf.reset();
    out.len = 0;
    std::string s;
    if (!tt_peek_guest_astr(p, s)) return false;
    size_t need = 0;
    if (!tt::checked_add(s.size(), (size_t)1u, &need)) return false;
    std::unique_ptr<char[]> tmp(new (std::nothrow) char[need]);
    if (!tmp) return false;
    if (!s.empty()) memcpy(tmp.get(), s.data(), s.size());
    tmp[s.size()] = '\0';
    out.buf = std::move(tmp);
    out.len = s.size();
    return true;
}

bool read_guest_str_unbounded(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
}

bool expand_macros_buf(const std::string &in, const std::unordered_map<std::string, std::string> &macros,
                       std::unordered_set<std::string> &active, tt::TryBuf &dst)
{
    if (tt_stack_ends(32768)) return false;
    bool in_q = false;
    std::string id;
    for (size_t i = 0; i < in.size(); ) {
        if (in[i] == '"') {
            in_q = !in_q;
            if (!dst.append(&in[i++], 1)) return false;
        } else if (!in_q && (isalpha((unsigned char)in[i]) || in[i] == '_')) {
            size_t j = i + 1;
            while (j < in.size() && (isalnum((unsigned char)in[j]) || in[j] == '_')) j++;
            if (!str_assign(id, in.data() + i, j - i)) return false;
            auto it = macros.find(id);
            if (it != macros.end() && !active.count(id)) {
                if (!tt::try_hash_insert_probe(active, id.size() + 1u)) return false;
                active.insert(std::move(id));
                bool ok = expand_macros_buf(it->second, macros, active, dst);
                active.erase(it->first);
                if (!ok) return false;
            } else {
                if (!dst.append(id.data(), id.size())) return false;
            }
            i = j;
        } else {
            if (!dst.append(&in[i++], 1)) return false;
        }
    }
    return true;
}

/* Recursive-descent integer evaluator for #if / #elif expressions */
struct pp_expr_eval {
    const char *p;
    bool ok = true;
    void skip() { while (*p == ' ' || *p == '\t') p++; }
    int64_t parse_or()
    {
        int64_t v = parse_and();
        while (ok) { skip(); if (p[0] == '|' && p[1] == '|') { p += 2; int64_t r = parse_and(); v = (v || r) ? 1 : 0; } else break; }
        return v;
    }
    int64_t parse_and()
    {
        int64_t v = parse_eq();
        while (ok) { skip(); if (p[0] == '&' && p[1] == '&') { p += 2; int64_t r = parse_eq(); v = (v && r) ? 1 : 0; } else break; }
        return v;
    }
    int64_t parse_eq()
    {
        int64_t v = parse_rel();
        while (ok) {
            skip();
            if (p[0] == '=' && p[1] == '=') { p += 2; v = (v == parse_rel()) ? 1 : 0; }
            else if (p[0] == '!' && p[1] == '=') { p += 2; v = (v != parse_rel()) ? 1 : 0; }
            else break;
        }
        return v;
    }
    int64_t parse_rel()
    {
        int64_t v = parse_add();
        while (ok) {
            skip();
            if (p[0] == '<' && p[1] == '=') { p += 2; v = (v <= parse_add()) ? 1 : 0; }
            else if (p[0] == '>' && p[1] == '=') { p += 2; v = (v >= parse_add()) ? 1 : 0; }
            else if (p[0] == '<') { p++; v = (v < parse_add()) ? 1 : 0; }
            else if (p[0] == '>') { p++; v = (v > parse_add()) ? 1 : 0; }
            else break;
        }
        return v;
    }
    int64_t parse_add()
    {
        int64_t v = parse_mul();
        while (ok) {
            skip();
            if (*p == '+') { p++; v = (int64_t)((uint64_t)v + (uint64_t)parse_mul()); }
            else if (*p == '-') { p++; v = (int64_t)((uint64_t)v - (uint64_t)parse_mul()); }
            else break;
        }
        return v;
    }
    int64_t parse_mul()
    {
        int64_t v = parse_unary();
        while (ok) {
            skip();
            if (*p == '*') { p++; v = (int64_t)((uint64_t)v * (uint64_t)parse_unary()); }
            else if (*p == '/') {
                p++;
                int64_t r = parse_unary();
                if (!r || (v == INT64_MIN && r == -1)) { ok = false; return 0; }
                v /= r;
            } else if (*p == '%') {
                p++;
                int64_t r = parse_unary();
                if (!r || (v == INT64_MIN && r == -1)) { ok = false; return 0; }
                v %= r;
            } else break;
        }
        return v;
    }
    int64_t parse_unary()
    {
        if (tt_stack_ends(32768)) { ok = false; return 0; }
        skip();
        int64_t r = 0;
        if (*p == '!') { p++; r = !parse_unary(); }
        else if (*p == '~') { p++; r = (int64_t)(~(uint64_t)parse_unary()); }
        else if (*p == '+') { p++; r = parse_unary(); }
        else if (*p == '-') { p++; r = (int64_t)(0u - (uint64_t)parse_unary()); }
        else if (*p == '(') {
            p++;
            r = parse_or();
            skip();
            if (*p != ')') ok = false;
            else p++;
        } else if (isdigit((unsigned char)*p)) {
            char *ep = nullptr;
            unsigned long long uv = strtoull(p, &ep, 0);
            if (ep == p) ok = false;
            else {
                r = (int64_t)uv;
                p = ep;
                while (*p == 'u' || *p == 'U' || *p == 'l' || *p == 'L') p++;
            }
        } else if (isalpha((unsigned char)*p) || *p == '_') {
            /* Undefined identifiers evaluate to 0 per C/HLSL preprocessor rules */
            while (isalnum((unsigned char)*p) || *p == '_') p++;
            r = 0;
        } else {
            ok = false;
        }
        return r;
    }
};

bool eval_pp_cond(const std::string &raw, const std::unordered_map<std::string, std::string> &macros,
                  bool &result, std::string &errors)
{
    /* First resolve defined(X) / defined X before macro expansion */
    std::string pre, id, sym;
    for (size_t i = 0; i < raw.size(); ) {
        if (isalpha((unsigned char)raw[i]) || raw[i] == '_') {
            size_t j = i + 1;
            while (j < raw.size() && (isalnum((unsigned char)raw[j]) || raw[j] == '_')) j++;
            if (!str_assign(id, raw.data() + i, j - i)) { str_append(errors, "error: out of memory\n"); return false; }
            if (id == "defined") {
                size_t k = j;
                while (k < raw.size() && (raw[k] == ' ' || raw[k] == '\t')) k++;
                bool paren = false;
                if (k < raw.size() && raw[k] == '(') { paren = true; k++; while (k < raw.size() && (raw[k] == ' ' || raw[k] == '\t')) k++; }
                size_t ne = k;
                while (ne < raw.size() && (isalnum((unsigned char)raw[ne]) || raw[ne] == '_')) ne++;
                if (ne == k) { str_append(errors, "error: malformed defined() in #if\n"); return false; }
                if (!str_assign(sym, raw.data() + k, ne - k)) { str_append(errors, "error: out of memory\n"); return false; }
                if (paren) {
                    while (ne < raw.size() && (raw[ne] == ' ' || raw[ne] == '\t')) ne++;
                    if (ne >= raw.size() || raw[ne] != ')') { str_append(errors, "error: missing ')' in defined()\n"); return false; }
                    ne++;
                }
                if (!str_append(pre, macros.count(sym) ? " 1 " : " 0 ")) { str_append(errors, "error: out of memory\n"); return false; }
                i = ne;
                continue;
            }
            if (!str_append(pre, id)) { str_append(errors, "error: out of memory\n"); return false; }
            i = j;
        } else {
            if (!str_append_ch(pre, raw[i++])) { str_append(errors, "error: out of memory\n"); return false; }
        }
    }
    tt::TryBuf exp;
    std::unordered_set<std::string> active;
    if (!expand_macros_buf(pre, macros, active, exp) || !exp.append("", 1)) {
        str_append(errors, "error: macro expansion failed in #if\n");
        return false;
    }
    pp_expr_eval ev{ exp.data() };
    int64_t val = ev.parse_or();
    ev.skip();
    if (!ev.ok || *ev.p != '\0') {
        str_append(errors, "error: invalid #if expression\n");
        return false;
    }
    result = (val != 0);
    return true;
}

/* Lightweight preprocessor for SM1-3 assembly (handles comments, continuations, #define/#undef, #if/#ifdef/#ifndef/#elif/#else/#endif, #line, #include) */
static void asm_close_inc(ID3DInclude_ *h, const void *d, bool guest)
{
    if (guest) {
        if (tt_probe_com_iface(h, 2, true)) {
            tt::AppCall app;
            h->Close(d);
        }
    } else {
        h->Close(d);
    }
}

bool preprocess_asm_impl(const char *src, size_t len, const char *filename,
                         std::unordered_map<std::string, std::string> &macros, ID3DInclude_ *inc, bool is_guest_inc,
                         tt::TryBuf &out, std::string &errors, bool nested)
{
    if (tt_stack_ends(32768)) { str_append(errors, "error: #include nesting too deep\n"); return false; }
    if (len && (!src || !tt_mem_readable(src, len))) { str_append(errors, "error: unreadable shader source\n"); return false; }

    struct CondFrame { bool parent_active, this_active, any_taken, seen_else; };
    struct FrameState {
        std::unique_ptr<char[]> sbuf_heap;
        std::vector<CondFrame> conds;
        std::string line, dir, inc_name;
    };
    tt::Box<FrameState> fb;
    if (!fb) { str_append(errors, "error: out of memory\n"); return false; }

    char fixed[256];
    char *sbuf = fixed;
    if (len > sizeof(fixed)) {
        fb->sbuf_heap.reset(new (std::nothrow) char[len]);
        if (!fb->sbuf_heap) { str_append(errors, "error: out of memory\n"); return false; }
        sbuf = fb->sbuf_heap.get();
    }
    if (len && !tt_peek_copy(sbuf, src, len)) { str_append(errors, "error: unreadable shader source\n"); return false; }

    /* Strip block comments and splice backslash-newline continuations in-place (clean_len <= i) */
    size_t clean_len = 0;
    for (size_t i = 0; i < len; ) {
        if (i + 1 < len && sbuf[i] == '/' && sbuf[i + 1] == '*') {
            i += 2;
            bool closed = false;
            while (i + 1 < len) {
                if (sbuf[i] == '*' && sbuf[i + 1] == '/') { i += 2; closed = true; break; }
                if (sbuf[i] == '\n') sbuf[clean_len++] = '\n';
                i++;
            }
            if (!closed) { str_append(errors, "error: unterminated block comment\n"); return false; }
        } else if (sbuf[i] == '\\' && i + 1 < len && (sbuf[i + 1] == '\n' || (sbuf[i + 1] == '\r' && i + 2 < len && sbuf[i + 2] == '\n'))) {
            i += (sbuf[i + 1] == '\r') ? 3 : 2;
        } else if (sbuf[i] == '\r' || sbuf[i] == '\0') {
            i++;
        } else {
            sbuf[clean_len++] = sbuf[i++];
        }
    }

    auto &conds = fb->conds;
    auto &line = fb->line;
    auto &dir = fb->dir;
    auto &inc_name = fb->inc_name;
    auto is_active = [&]() { return conds.empty() || (conds.back().parent_active && conds.back().this_active); };
    auto append_nl = [&]() -> bool {
        if (!out.append("\n", 1)) {
            str_append(errors, "error: out of memory\n");
            return false;
        }
        return true;
    };

    size_t pos = 0;
    int line_no = 1;
    while (pos < clean_len) {
        const char *nlp = (const char *)memchr(sbuf + pos, '\n', clean_len - pos);
        size_t nl = nlp ? (size_t)(nlp - sbuf) : clean_len;
        if (!str_assign(line, sbuf + pos, nl - pos)) { str_append(errors, "error: out of memory\n"); return false; }
        pos = nl < clean_len ? nl + 1 : nl;

        /* Strip // and ; comments (outside quotes) */
        bool in_q = false;
        for (size_t i = 0; i < line.size(); i++) {
            if (line[i] == '"') in_q = !in_q;
            else if (!in_q && (line[i] == ';' || (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/'))) {
                line.resize(i);
                break;
            }
        }

        size_t s = 0;
        while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
        if (s < line.size() && line[s] == '#') {
            s++;
            while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
            size_t e = s;
            while (e < line.size() && isalpha((unsigned char)line[e])) e++;
            if (!str_assign(dir, line.data() + s, e - s)) { str_append(errors, "error: out of memory\n"); return false; }
            size_t a = e;
            while (a < line.size() && (line[a] == ' ' || line[a] == '\t')) a++;

            /* Conditional directives are tracked regardless of current active state */
            if (dir == "ifdef" || dir == "ifndef" || dir == "if") {
                bool parent = is_active();
                bool cond = false;
                if (parent) {
                    if (dir == "if") {
                        std::string expr;
                        if (!str_assign(expr, line.data() + a, line.size() - a)) { str_append(errors, "error: out of memory\n"); return false; }
                        if (!eval_pp_cond(expr, macros, cond, errors)) return false;
                    } else {
                        size_t ne = a;
                        while (ne < line.size() && (isalnum((unsigned char)line[ne]) || line[ne] == '_')) ne++;
                        if (ne == a) { str_append(errors, "error: missing identifier in #"); str_append(errors, dir); str_append_ch(errors, '\n'); return false; }
                        std::string sym;
                        if (!str_assign(sym, line.data() + a, ne - a)) { str_append(errors, "error: out of memory\n"); return false; }
                        bool defd = macros.count(sym) != 0;
                        cond = (dir == "ifdef") ? defd : !defd;
                    }
                }
                if (!try_push(conds, CondFrame{ parent, cond, cond, false })) { str_append(errors, "error: out of memory\n"); return false; }
                if (!append_nl()) return false;
                line_no++;
                continue;
            } else if (dir == "elif") {
                if (conds.empty() || conds.back().seen_else) { str_append(errors, "error: unexpected #elif\n"); return false; }
                auto &cf = conds.back();
                if (cf.parent_active && !cf.any_taken) {
                    bool cond = false;
                    std::string expr;
                    if (!str_assign(expr, line.data() + a, line.size() - a)) { str_append(errors, "error: out of memory\n"); return false; }
                    if (!eval_pp_cond(expr, macros, cond, errors)) return false;
                    cf.this_active = cond;
                    if (cond) cf.any_taken = true;
                } else {
                    cf.this_active = false;
                }
                if (!append_nl()) return false;
                line_no++;
                continue;
            } else if (dir == "else") {
                if (conds.empty() || conds.back().seen_else) { str_append(errors, "error: unexpected #else\n"); return false; }
                auto &cf = conds.back();
                cf.seen_else = true;
                cf.this_active = cf.parent_active && !cf.any_taken;
                cf.any_taken = true;
                if (!append_nl()) return false;
                line_no++;
                continue;
            } else if (dir == "endif") {
                if (conds.empty()) { str_append(errors, "error: unexpected #endif\n"); return false; }
                conds.pop_back();
                if (!append_nl()) return false;
                line_no++;
                continue;
            }

            if (!is_active()) {
                if (!append_nl()) return false;
                line_no++;
                continue;
            }

            if (dir == "define") {
                size_t ne = a;
                while (ne < line.size() && (isalnum((unsigned char)line[ne]) || line[ne] == '_')) ne++;
                std::string name, val;
                if (!str_assign(name, line.data() + a, ne - a)) { str_append(errors, "error: out of memory\n"); return false; }
                while (ne < line.size() && (line[ne] == ' ' || line[ne] == '\t')) ne++;
                if (!str_assign(val, line.data() + ne, line.size() - ne)) { str_append(errors, "error: out of memory\n"); return false; }
                while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
                if (!name.empty()) {
                    auto it = macros.find(name);
                    if (it != macros.end()) {
                        it->second = std::move(val);
                    } else {
                        if (!tt::try_hash_insert_probe(macros)) { str_append(errors, "error: out of memory\n"); return false; }
                        macros.emplace(std::move(name), std::move(val));
                    }
                }
                if (!append_nl()) return false;
            } else if (dir == "undef") {
                size_t ne = a;
                while (ne < line.size() && (isalnum((unsigned char)line[ne]) || line[ne] == '_')) ne++;
                std::string name;
                if (!str_assign(name, line.data() + a, ne - a)) { str_append(errors, "error: out of memory\n"); return false; }
                macros.erase(name);
                if (!append_nl()) return false;
            } else if (dir == "line") {
                if (!out.append(line.data(), line.size()) || !out.append("\n", 1)) {
                    str_append(errors, "error: out of memory\n");
                    return false;
                }
            } else if (dir == "include") {
                if (!inc || a >= line.size() || (line[a] != '"' && line[a] != '<')) {
                    str_append(errors, "error: invalid or unsupported #include directive\n");
                    return false;
                }
                char close = line[a] == '"' ? '"' : '>';
                size_t endq = line.find(close, a + 1);
                if (endq == std::string::npos) { str_append(errors, "error: unterminated #include\n"); return false; }
                if (!str_assign(inc_name, line.data() + a + 1, endq - a - 1)) { str_append(errors, "error: out of memory\n"); return false; }
                const void *idata = nullptr;
                UINT ibytes = 0;
                HRESULT ihr = E_FAIL;
                if (is_guest_inc) {
                    if (!tt_probe_com_iface(inc, 2, true)) {
                        str_append(errors, "error: invalid include handler\n");
                        return false;
                    }
                    struct IncOpenScratch {
                        const void *data;
                        UINT bytes;
                        char name[1];
                    };
                    size_t sc_sz = 0;
                    if (__builtin_add_overflow(offsetof(IncOpenScratch, name), inc_name.size() + 1u, &sc_sz)) {
                        str_append(errors, "error: out of memory\n");
                        return false;
                    }
                    auto *sc = (IncOpenScratch *)tt_heap_alloc(sc_sz, false);
                    if (!sc) {
                        str_append(errors, "error: out of memory\n");
                        return false;
                    }
                    sc->data = nullptr;
                    sc->bytes = 0;
                    memcpy(sc->name, inc_name.c_str(), inc_name.size() + 1u);
                    tt::UnwindUndo sc_undo(sc, [](void *p) { if (!tt_unwind_ending) tt_heap_free(p); });
                    {
                        tt::AppCall app;
                        ihr = inc->Open(close == '"' ? 0 : 1, sc->name, nested ? src : nullptr, &sc->data, &sc->bytes);
                    }
                    idata = sc->data;
                    ibytes = sc->bytes;
                    sc_undo.end();
                    tt_heap_free(sc);
                } else {
                    ihr = inc->Open(close == '"' ? 0 : 1, inc_name.c_str(), nested ? src : nullptr, &idata, &ibytes);
                }
                if (ihr < 0 || !idata) {
                    str_append(errors, "error: failed to open include '");
                    str_append(errors, inc_name);
                    str_append(errors, "'\n");
                    return false;
                }
                struct AsmIncUndo { ID3DInclude_ *inc; const void *data; bool guest; };
                auto *ug = new (std::nothrow) AsmIncUndo{ inc, idata, is_guest_inc };
                if (!ug) {
                    asm_close_inc(inc, idata, is_guest_inc);
                    str_append(errors, "error: out of memory\n");
                    return false;
                }
                bool ok = false;
                {
                    tt::UnwindUndo inc_undo(ug, [](void *p) {
                        AsmIncUndo g = *(AsmIncUndo *)p;
                        delete (AsmIncUndo *)p;
                        asm_close_inc(g.inc, g.data, g.guest);
                    });
                    if (ibytes && !tt_mem_readable(idata, ibytes)) {
                        str_append(errors, "error: unreadable include data\n");
                    } else {
                        ok = preprocess_asm_impl((const char *)idata, ibytes, inc_name.c_str(), macros, inc, is_guest_inc, out, errors, true);
                    }
                    inc_undo.end();
                }
                delete ug;
                asm_close_inc(inc, idata, is_guest_inc);
                if (!ok || !append_nl()) return false;
            } else if (dir == "error") {
                str_append(errors, "error: #error ");
                str_append(errors, line.data() + a, line.size() - a);
                str_append_ch(errors, '\n');
                return false;
            } else if (dir == "pragma" || dir.empty()) {
                if (!append_nl()) return false;
            } else {
                str_append(errors, "error: unsupported preprocessor directive '#");
                str_append(errors, dir);
                str_append(errors, "'\n");
                return false;
            }
        } else if (is_active()) {
            if (macros.empty()) {
                if (!out.append(line.data(), line.size()) || !out.append("\n", 1)) {
                    str_append(errors, "error: out of memory\n");
                    return false;
                }
            } else {
                std::unordered_set<std::string> active;
                if (!expand_macros_buf(line, macros, active, out)) {
                    str_append(errors, "error: macro expansion failed\n");
                    return false;
                }
                if (!append_nl()) return false;
            }
        } else {
            if (!append_nl()) return false;
        }
        line_no++;
    }
    if (!conds.empty()) {
        str_append(errors, "error: unterminated #if/#ifdef/#ifndef\n");
        return false;
    }
    (void)filename;
    (void)line_no;
    return true;
}

bool preprocess_asm(const char *src, size_t len, const char *filename, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                    bool is_guest_inc, tt::TryBuf &out, std::string &errors)
{
    tt::Box<std::unordered_map<std::string, std::string>> macros;
    if (!macros) { str_append(errors, "error: out of memory\n"); return false; }
    if (defs) {
        for (size_t i = 0; ; i++) {
            SHADER_MACRO m{};
            if (!tt_peek_copy(&m, defs + i, sizeof(m))) {
                str_append(errors, "error: unreadable macro definition\n");
                return false;
            }
            if (!m.Name) break;
            std::string name, val;
            if (!read_guest_str_unbounded(m.Name, name) || (m.Definition && !read_guest_str_unbounded(m.Definition, val))) {
                str_append(errors, "error: unreadable macro string\n");
                return false;
            }
            auto mit = macros->find(name);
            if (mit != macros->end()) {
                mit->second = std::move(val);
            } else {
                if (!tt::try_hash_insert_probe(*macros)) { str_append(errors, "error: out of memory\n"); return false; }
                macros->emplace(std::move(name), std::move(val));
            }
        }
    }
    return preprocess_asm_impl(src, len, filename, *macros, inc, is_guest_inc, out, errors, false);
}

bool parse_int_expr(const char *&p, int &out)
{
    auto skip = [&]() { while (*p == ' ' || *p == '\t') p++; };
    skip();
    int64_t acc = 0;
    bool any = false;
    int64_t sign = 1;
    while (true) {
        skip();
        if (*p == '+') { p++; skip(); }
        else if (*p == '-') { sign = -sign; p++; skip(); }
        char *end = nullptr;
        long long v = strtoll(p, &end, 0);
        if (end == p) return false;
        acc = (int64_t)((uint64_t)acc + (uint64_t)sign * (uint64_t)v);
        p = end;
        any = true;
        sign = 1;
        skip();
        if (*p == '+') { p++; continue; }
        if (*p == '-') { sign = -1; p++; continue; }
        break;
    }
    if (!any || acc < INT_MIN || acc > INT_MAX) return false;
    out = (int)acc;
    return true;
}

bool parse_reg_base(const std::string &tok, bool is_ps, int major, int minor, bool is_rel_base, uint32_t &reg_type, uint32_t &reg_num)
{
    std::string s;
    if (!try_to_lower_ascii(tok, s)) return false;
    if (s == "opos") { if (is_ps || major >= 3) return false; reg_type = 4; reg_num = 0; return true; }
    if (s == "ofog") { if (is_ps || major >= 3) return false; reg_type = 4; reg_num = 1; return true; }
    if (s == "opts") { if (is_ps || major >= 3) return false; reg_type = 4; reg_num = 2; return true; }
    if (s == "odepth") { if (!is_ps || major < 2) return false; reg_type = 9; reg_num = 0; return true; }
    if (s == "al") { if (major < 2 || (is_ps && major == 2 && minor == 0)) return false; reg_type = 15; reg_num = 0; return true; }
    if (s == "vpos") { if (!is_ps || major < 3) return false; reg_type = 17; reg_num = 0; return true; }
    if (s == "vface") { if (!is_ps || major < 3) return false; reg_type = 17; reg_num = 1; return true; }

    auto parse_num = [&](size_t off, uint32_t &num) {
        if (off >= s.size()) return false;
        for (size_t i = off; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false;
        unsigned long v = strtoul(s.c_str() + off, nullptr, 10);
        if (v > 8191) return false;
        num = (uint32_t)v;
        return true;
    };

    if (s.size() >= 3 && s[0] == 'o' && s[1] == 'c' && parse_num(2, reg_num)) {
        if (!is_ps || major < 2 || (!is_rel_base && reg_num > 3)) return false;
        reg_type = 8; return true;
    }
    if (s.size() >= 3 && s[0] == 'o' && s[1] == 'd' && parse_num(2, reg_num)) {
        if (is_ps || major >= 3 || reg_num > 1) return false;
        reg_type = 5; return true;
    }
    if (s.size() >= 3 && s[0] == 'o' && s[1] == 't' && parse_num(2, reg_num)) {
        if (is_ps || major >= 3 || reg_num > 7) return false;
        reg_type = 6; return true;
    }
    if (s.size() < 2 || !parse_num(1, reg_num)) return false;

    switch (s[0]) {
    case 'r':
        if (is_ps && major == 1 && reg_num > (uint32_t)(minor <= 3 ? 1 : 5)) return false;
        if (!is_rel_base && reg_num > 31) return false;
        reg_type = 0; return true;
    case 'v':
        if (!is_rel_base && reg_num > (uint32_t)(is_ps ? (major >= 3 ? 9 : 1) : 15)) return false;
        reg_type = 1; return true;
    case 'c':
        if (reg_num < 2048) reg_type = 2;
        else if (reg_num < 4096) { reg_type = 11; reg_num -= 2048; }
        else if (reg_num < 6144) { reg_type = 12; reg_num -= 4096; }
        else { reg_type = 13; reg_num -= 6144; }
        return true;
    case 'a': if (!is_ps && reg_num == 0) { reg_type = 3; return true; } return false;
    case 't':
        if (!is_ps || major >= 3) return false;
        if (!is_rel_base && reg_num > (uint32_t)(major == 1 ? (minor <= 3 ? 3 : 5) : 7)) return false;
        reg_type = 3; return true;
    case 'o':
        if (is_ps || major < 3) return false;
        if (!is_rel_base && reg_num > 11) return false;
        reg_type = 6; return true;
    case 'i': if (reg_num > 15) return false; reg_type = 7; return true;
    case 's':
        if (major < 2 || (!is_ps && major < 3)) return false;
        if (reg_num > (uint32_t)(is_ps ? 15 : 3)) return false;
        reg_type = 10; return true;
    case 'b': if (reg_num > 15) return false; reg_type = 14; return true;
    case 'l': if (reg_num > 2047) return false; reg_type = 18; return true;
    case 'p': if (reg_num == 0) { reg_type = 19; return true; } return false;
    default: return false;
    }
}

uint32_t encode_reg_base(uint32_t type, uint32_t num)
{
    return 0x80000000u | ((type & 7u) << 28) | (((type >> 3) & 3u) << 11) | (num & 0x7FFu);
}

bool parse_swizzle(const char *sw, size_t n, uint32_t &out)
{
    if (!n || n > 4) return false;
    uint32_t comps[4] = {};
    for (size_t i = 0; i < n; i++) {
        char c = (char)tolower((unsigned char)sw[i]);
        if (c == 'x' || c == 'r') comps[i] = 0;
        else if (c == 'y' || c == 'g') comps[i] = 1;
        else if (c == 'z' || c == 'b') comps[i] = 2;
        else if (c == 'w' || c == 'a') comps[i] = 3;
        else return false;
    }
    for (size_t i = n; i < 4; i++) comps[i] = comps[n - 1];
    out = comps[0] | (comps[1] << 2) | (comps[2] << 4) | (comps[3] << 6);
    return true;
}

bool parse_writemask(const char *wm, size_t n, uint32_t &out)
{
    if (!n || n > 4) return false;
    uint32_t mask = 0;
    for (size_t i = 0; i < n; i++) {
        char c = (char)tolower((unsigned char)wm[i]);
        uint32_t bit = 0;
        if (c == 'x' || c == 'r') bit = 1;
        else if (c == 'y' || c == 'g') bit = 2;
        else if (c == 'z' || c == 'b') bit = 4;
        else if (c == 'w' || c == 'a') bit = 8;
        else return false;
        if (mask & bit) return false;
        mask |= bit;
    }
    out = mask;
    return true;
}

struct asm_operand {
    uint32_t tok = 0;
    bool has_rel = false;
    uint32_t rel_tok = 0;
};

bool parse_operand(const std::string &raw, bool is_dst, bool is_ps, int major, int minor, uint32_t dst_mods, uint32_t dst_shift, asm_operand &out, bool *out_oom = nullptr)
{
    auto fail_oom = [&]() -> bool { if (out_oom) *out_oom = true; return false; };
    std::string s;
    if (!str_assign(s, raw)) return fail_oom();
    auto trim = [](std::string &x) {
        size_t a = 0;
        while (a < x.size() && (x[a] == ' ' || x[a] == '\t')) a++;
        size_t b = x.size();
        while (b > a && (x[b - 1] == ' ' || x[b - 1] == '\t')) b--;
        x.erase(b);
        x.erase(0, a);
    };
    trim(s);
    if (s.empty()) return false;

    bool neg = false, comp = false, log_not = false, is_abs = false;
    uint32_t src_mod = 0;
    if (!is_dst) {
        if (s[0] == '1') {
            size_t k = 1;
            while (k < s.size() && (s[k] == ' ' || s[k] == '\t')) k++;
            if (k < s.size() && s[k] == '-') {
                if (!is_ps || major != 1) return false;
                comp = true;
                s.erase(0, k + 1);
                trim(s);
                if (s.empty()) return false;
            }
        }
        if (!comp && s[0] == '-') { neg = true; s.erase(0, 1); trim(s); }
        else if (!comp && s[0] == '!') { log_not = true; s.erase(0, 1); trim(s); }
        /* Handle |reg| and |reg|.swizzle abs syntax */
        if (s.size() >= 2 && s.front() == '|') {
            size_t bar = s.find('|', 1);
            if (bar == std::string::npos) return false;
            std::string inner, after;
            if (!str_assign(inner, s.data() + 1, bar - 1) ||
                !str_assign(after, s.data() + bar + 1, s.size() - bar - 1))
                return fail_oom();
            trim(inner);
            trim(after);
            if (inner.empty() || (!after.empty() && after[0] != '.')) return false;
            is_abs = true;
            if (!str_assign(s, inner) || !str_append(s, after)) return fail_oom();
        }
    }

    /* Separate [relative/index] expression before checking dot swizzle/writemask */
    std::string rel_expr;
    size_t lb = s.find('[');
    std::string base_part, tail_part;
    if (lb != std::string::npos) {
        size_t rb = s.find(']', lb + 1);
        if (rb == std::string::npos) return false;
        if (!str_assign(base_part, s.data(), lb) ||
            !str_assign(rel_expr, s.data() + lb + 1, rb - lb - 1) ||
            !str_assign(tail_part, s.data() + rb + 1, s.size() - rb - 1))
            return fail_oom();
    } else {
        size_t dot = s.find('.');
        if (dot != std::string::npos) {
            if (!str_assign(base_part, s.data(), dot) ||
                !str_assign(tail_part, s.data() + dot, s.size() - dot))
                return fail_oom();
        } else {
            base_part = std::move(s);
        }
    }
    trim(base_part);
    trim(tail_part);

    /* Extract trailing _bias, _bx2, _x2, _dz, _dw, _abs modifiers from base_part (if no dot) or tail_part */
    if (!is_dst) {
        auto strip_mod = [&](std::string &target, bool &oom) -> bool {
            std::string lo;
            if (!try_to_lower_ascii(target, lo)) { oom = true; return false; }
            struct { const char *sfx; uint32_t mod; } mods[] = {
                { "_bias", 2 }, { "_bx2", 4 }, { "_x2", 7 }, { "_dz", 9 }, { "_dw", 10 }, { "_abs", 11 }
            };
            for (auto &m : mods) {
                size_t ml = strlen(m.sfx);
                if (lo.size() > ml && lo.compare(lo.size() - ml, ml, m.sfx) == 0) {
                    target.resize(target.size() - ml);
                    if (m.mod == 11) is_abs = true;
                    else src_mod = m.mod;
                    return true;
                }
            }
            return false;
        };
        bool mod_oom = false;
        if (!strip_mod(base_part, mod_oom)) {
            if (mod_oom) return fail_oom();
            strip_mod(tail_part, mod_oom);
            if (mod_oom) return fail_oom();
        }
        if (is_abs && major < 3) return false;
        if (src_mod != 0 && (!is_ps || major != 1)) return false;
        if (neg && (src_mod == 9 || src_mod == 10)) return false;
    }

    /* Allow bare register prefixes (c[0], c[a0.x], v[a0.x], etc.) when [...] index is present */
    if (lb != std::string::npos) {
        std::string lo;
        if (!try_to_lower_ascii(base_part, lo)) return fail_oom();
        if (lo == "c" || lo == "v" || lo == "r" || lo == "o" || lo == "i" || lo == "b" ||
            lo == "t" || lo == "s" || lo == "oc" || lo == "od" || lo == "ot") {
            if (!str_append_ch(base_part, '0')) return fail_oom();
        }
    }

    /* Pre-scan [...] to know if it uses a relative register (skips reg_num cap per D3D asm rules) */
    bool rel_has_reg = false;
    if (lb != std::string::npos) {
        trim(rel_expr);
        if (rel_expr.empty()) return false;
        const char *rp = rel_expr.c_str();
        int dummy = 0;
        if (!(parse_int_expr(rp, dummy) && *rp == '\0')) rel_has_reg = true;
    }

    uint32_t reg_type = 0, reg_num = 0;
    if (!parse_reg_base(base_part, is_ps, major, minor, rel_has_reg, reg_type, reg_num)) return false;

    auto apply_reg_offset = [&](int delta) -> bool {
        if (reg_type == 2 || reg_type == 11 || reg_type == 12 || reg_type == 13) {
            int64_t abs_num = (int64_t)reg_num + (reg_type == 11 ? 2048 : reg_type == 12 ? 4096 : reg_type == 13 ? 6144 : 0) + (int64_t)delta;
            if (abs_num < 0 || abs_num > 8191) return false;
            if (abs_num < 2048) { reg_type = 2; reg_num = (uint32_t)abs_num; }
            else if (abs_num < 4096) { reg_type = 11; reg_num = (uint32_t)(abs_num - 2048); }
            else if (abs_num < 6144) { reg_type = 12; reg_num = (uint32_t)(abs_num - 4096); }
            else { reg_type = 13; reg_num = (uint32_t)(abs_num - 6144); }
            return true;
        }
        int64_t nn = (int64_t)reg_num + (int64_t)delta;
        if (nn < 0 || nn > 2047) return false;
        reg_num = (uint32_t)nn;
        return true;
    };

    auto check_reg_cap = [&](uint32_t rt, uint32_t rn) -> bool {
        switch (rt) {
        case 0: return (is_ps && major == 1) ? rn <= (uint32_t)(minor <= 3 ? 1 : 5) : rn <= 31;
        case 1: return rn <= (uint32_t)(is_ps ? (major >= 3 ? 9 : 1) : 15);
        case 2: case 11: case 12: case 13: return true;
        case 3: return is_ps ? rn <= (uint32_t)(major == 1 ? (minor <= 3 ? 3 : 5) : 7) : rn == 0;
        case 5: return rn <= 1;
        case 6: return rn <= (uint32_t)(major >= 3 ? 11 : 7);
        case 7: return rn <= 15;
        case 8: return rn <= 3;
        case 10: return rn <= (uint32_t)(is_ps ? 15 : 3);
        case 14: return rn <= 15;
        case 18: return rn <= 2047;
        case 19: return rn == 0;
        default: return false;
        }
    };

    /* Handle [...] relative addressing or constant expression */
    out.has_rel = false;
    out.rel_tok = 0;
    if (lb != std::string::npos) {
        const char *rp = rel_expr.c_str();
        int const_off = 0;
        if (!rel_has_reg && parse_int_expr(rp, const_off) && *rp == '\0') {
            if (!apply_reg_offset(const_off) || !check_reg_cap(reg_type, reg_num)) return false;
        } else {
            /* Only c# (VS), v# (SM3), o# (VS3) support relative addressing; '-' not allowed */
            bool can_rel = false;
            if (!is_ps && (reg_type == 2 || reg_type == 11 || reg_type == 12 || reg_type == 13)) can_rel = true;
            else if (major >= 3 && reg_type == 1) can_rel = true;
            else if (!is_ps && major >= 3 && reg_type == 6) can_rel = true;
            if (!can_rel || rel_expr.find('-') != std::string::npos) return false;

            /* Split '+'-separated terms: integer offsets + exactly one index register (a0 / aL) */
            std::string rreg, term;
            int64_t add_off = 0;
            size_t ti = 0;
            while (ti <= rel_expr.size()) {
                size_t plus = rel_expr.find('+', ti);
                size_t tlen = (plus == std::string::npos) ? (rel_expr.size() - ti) : (plus - ti);
                if (!str_assign(term, rel_expr.data() + ti, tlen)) return fail_oom();
                trim(term);
                if (term.empty()) return false;
                if (isdigit((unsigned char)term[0])) {
                    char *ep = nullptr;
                    long long v = strtoll(term.c_str(), &ep, 0);
                    if (ep == term.c_str() || *ep != '\0' || v < 0 || v > INT_MAX) return false;
                    add_off += v;
                    if (add_off > INT_MAX) return false;
                } else {
                    if (!rreg.empty()) return false;
                    rreg = std::move(term);
                }
                if (plus == std::string::npos) break;
                ti = plus + 1;
            }
            if (rreg.empty()) return false;
            if (add_off && !apply_reg_offset((int)add_off)) return false;

            std::string rbase, rsw;
            size_t rdot = rreg.find('.');
            if (rdot != std::string::npos) {
                if (!str_assign(rbase, rreg.data(), rdot) ||
                    !str_assign(rsw, rreg.data() + rdot + 1, rreg.size() - rdot - 1))
                    return fail_oom();
            } else {
                rbase = std::move(rreg);
            }
            uint32_t rtype = 0, rnum = 0;
            if (!parse_reg_base(rbase, is_ps, major, minor, false, rtype, rnum)) return false;
            if (rtype != 3 && rtype != 15) return false;
            if (rtype == 3 && is_ps) return false; /* t# is not an address register */
            if (rtype == 15 && !rsw.empty()) return false; /* aL is scalar: no swizzle */
            if (rtype == 3 && major == 1 && (rsw.size() != 1 || (rsw[0] != 'x' && rsw[0] != 'X'))) return false; /* vs_1_1 requires a0.x */
            uint32_t sw = 0xE4;
            if (!rsw.empty() && !parse_swizzle(rsw.data(), rsw.size(), sw)) return false;
            out.has_rel = true;
            out.rel_tok = encode_reg_base(rtype, rnum) | (sw << 16);
        }
    }

    uint32_t tok = encode_reg_base(reg_type, reg_num);
    if (out.has_rel) tok |= (1u << 13);

    if (is_dst) {
        uint32_t wm = 0xFu;
        if (!tail_part.empty()) {
            if (tail_part[0] != '.' || !parse_writemask(tail_part.data() + 1, tail_part.size() - 1, wm)) return false;
        }
        tok |= (wm << 16) | (dst_mods << 20) | ((dst_shift & 0xFu) << 24);
    } else {
        uint32_t sw = 0xE4u;
        if (!tail_part.empty()) {
            if (tail_part[0] != '.' || !parse_swizzle(tail_part.data() + 1, tail_part.size() - 1, sw)) return false;
        }
        if (is_abs) src_mod = neg ? 12 : 11;
        else if (comp) src_mod = 6;
        else if (log_not) src_mod = 13;
        else if (neg) {
            if (src_mod == 0) src_mod = 1;
            else if (src_mod == 2) src_mod = 3;
            else if (src_mod == 4) src_mod = 5;
            else if (src_mod == 7) src_mod = 8;
        }
        tok |= (sw << 16) | (src_mod << 24);
    }
    out.tok = tok;
    return true;
}

bool parse_dcl_usage(const std::string &sfx, bool &is_sampler, uint32_t &usage_tok)
{
    std::string s;
    if (!try_to_lower_ascii(sfx, s)) return false;
    is_sampler = false;
    if (s.empty()) { usage_tok = 0x80000000u; return true; }
    if (s == "2d") { is_sampler = true; usage_tok = 0x80000000u | (2u << 27); return true; }
    if (s == "cube") { is_sampler = true; usage_tok = 0x80000000u | (3u << 27); return true; }
    if (s == "volume") { is_sampler = true; usage_tok = 0x80000000u | (4u << 27); return true; }

    struct { const char *name; uint32_t u; } usages[] = {
        { "positiont", 9 }, { "position", 0 }, { "blendweight", 1 }, { "blendindices", 2 },
        { "normal", 3 }, { "psize", 4 }, { "texcoord", 5 }, { "tangent", 6 }, { "binormal", 7 },
        { "tessfactor", 8 }, { "color", 10 }, { "fog", 11 }, { "depth", 12 }, { "sample", 13 },
    };
    for (auto &u : usages) {
        size_t nl = strlen(u.name);
        if (s.compare(0, nl, u.name) == 0) {
            uint32_t idx = 0;
            if (s.size() > nl) {
                for (size_t i = nl; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false;
                idx = (uint32_t)strtoul(s.c_str() + nl, nullptr, 10);
                if (idx > 15) return false;
            }
            usage_tok = 0x80000000u | u.u | (idx << 16);
            return true;
        }
    }
    return false;
}

struct asm_op_info { const char *name; uint32_t op; int dsts; int srcs; uint32_t ctrl; };
const asm_op_info *find_asm_op(const std::string &name)
{
    static const asm_op_info ops[] = {
        { "nop", 0, 0, 0, 0 }, { "mov", 1, 1, 1, 0 }, { "add", 2, 1, 2, 0 }, { "sub", 3, 1, 2, 0 },
        { "mad", 4, 1, 3, 0 }, { "mul", 5, 1, 2, 0 }, { "rcp", 6, 1, 1, 0 }, { "rsq", 7, 1, 1, 0 },
        { "dp3", 8, 1, 2, 0 }, { "dp4", 9, 1, 2, 0 }, { "min", 10, 1, 2, 0 }, { "max", 11, 1, 2, 0 },
        { "slt", 12, 1, 2, 0 }, { "sge", 13, 1, 2, 0 }, { "exp", 14, 1, 1, 0 }, { "log", 15, 1, 1, 0 },
        { "lit", 16, 1, 1, 0 }, { "dst", 17, 1, 2, 0 }, { "lrp", 18, 1, 3, 0 }, { "frc", 19, 1, 1, 0 },
        { "m4x4", 20, 1, 2, 0 }, { "m4x3", 21, 1, 2, 0 }, { "m3x4", 22, 1, 2, 0 }, { "m3x3", 23, 1, 2, 0 },
        { "m3x2", 24, 1, 2, 0 }, { "call", 25, 0, 1, 0 }, { "callnz", 26, 0, 2, 0 }, { "loop", 27, 0, 2, 0 },
        { "ret", 28, 0, 0, 0 }, { "endloop", 29, 0, 0, 0 }, { "label", 30, 0, 1, 0 },
        { "pow", 32, 1, 2, 0 }, { "crs", 33, 1, 2, 0 }, { "sgn", 34, 1, 3, 0 }, { "abs", 35, 1, 1, 0 },
        { "nrm", 36, 1, 1, 0 }, { "sincos", 37, 1, -1, 0 }, { "rep", 38, 0, 1, 0 }, { "endrep", 39, 0, 0, 0 },
        { "if", 40, 0, 1, 0 }, { "ifc", 41, 0, 2, 0 }, { "else", 42, 0, 0, 0 }, { "endif", 43, 0, 0, 0 },
        { "break", 44, 0, 0, 0 }, { "breakc", 45, 0, 2, 0 }, { "mova", 46, 1, 1, 0 },
        { "texcoord", 64, 1, -1, 0 }, { "texcrd", 64, 1, 1, 0 }, { "texkill", 65, 1, 0, 0 }, { "tex", 66, 1, -1, 0 },
        { "texld", 66, 1, -1, 0 }, { "texldp", 66, 1, 2, 1 }, { "texldb", 66, 1, 2, 2 },
        { "texbem", 67, 1, 1, 0 }, { "texbeml", 68, 1, 1, 0 }, { "texreg2ar", 69, 1, 1, 0 },
        { "texreg2gb", 70, 1, 1, 0 }, { "texm3x2pad", 71, 1, 1, 0 }, { "texm3x2tex", 72, 1, 1, 0 },
        { "texm3x3pad", 73, 1, 1, 0 }, { "texm3x3tex", 74, 1, 1, 0 }, { "texm3x3spec", 76, 1, 2, 0 },
        { "texm3x3vspec", 77, 1, 1, 0 }, { "expp", 78, 1, 1, 0 }, { "logp", 79, 1, 1, 0 },
        { "cnd", 80, 1, 3, 0 }, { "texreg2rgb", 82, 1, 1, 0 }, { "texdp3tex", 83, 1, 1, 0 },
        { "texm3x2depth", 84, 1, 1, 0 }, { "texdp3", 85, 1, 1, 0 }, { "texm3x3", 86, 1, 1, 0 },
        { "texdepth", 87, 1, 0, 0 }, { "cmp", 88, 1, 3, 0 }, { "bem", 89, 1, 2, 0 },
        { "dp2add", 90, 1, 3, 0 }, { "dsx", 91, 1, 1, 0 }, { "dsy", 92, 1, 1, 0 },
        { "texldd", 93, 1, 4, 0 }, { "setp", 94, 1, 2, 0 }, { "texldl", 95, 1, 2, 0 },
        { "breakp", 96, 0, 1, 0 }, { "phase", 0xFFFD, 0, 0, 0 },
    };
    for (auto &o : ops) if (name == o.name) return &o;
    return nullptr;
}

HRESULT assemble_sm13(const char *src_data, size_t src_len, const char *filename, ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    asm_state st;
    if (filename && !str_assign(st.file, filename)) return E_OUTOFMEMORY;
    size_t pos = 0;
    std::string line;

    while (pos < src_len) {
        const char *nlp = (const char *)memchr(src_data + pos, '\n', src_len - pos);
        size_t nl = nlp ? (size_t)(nlp - src_data) : src_len;
        if (!str_assign(line, src_data + pos, nl - pos)) { st.oom = true; goto fail; }
        pos = nl < src_len ? nl + 1 : nl;

        size_t s = 0;
        while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
        size_t e = line.size();
        while (e > s && (line[e - 1] == ' ' || line[e - 1] == '\t')) e--;
        if (s == e) { st.line++; continue; }
        line.erase(e);
        line.erase(0, s);

        if (line[0] == '#') {
            /* #line N ["file"] */
            if (line.compare(0, 5, "#line") == 0) {
                const char *p = line.c_str() + 5;
                char *end = nullptr;
                long ln = strtol(p, &end, 10);
                if (end != p) st.line = (int)ln;
                const char *q1 = strchr(end, '"');
                const char *q2 = q1 ? strchr(q1 + 1, '"') : nullptr;
                if (q1 && q2) {
                    if (!str_assign(st.file, q1 + 1, (size_t)(q2 - q1 - 1))) { st.oom = true; goto fail; }
                }
                continue;
            }
            st.line++;
            continue;
        }

        bool coissue = false;
        if (line[0] == '+') {
            if (!st.has_version || !st.is_ps || st.major != 1) { st.err("coissue only allowed in ps_1_x"); goto fail; }
            coissue = true;
            line.erase(0, 1);
            size_t k = 0; while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) k++;
            line.erase(0, k);
        }

        bool predicated = false;
        asm_operand pred_op{};
        if (!line.empty() && line[0] == '(') {
            if (!st.has_version || st.major < 2 || (st.major == 2 && st.minor == 0)) {
                st.err("predicates require shader model 2_x or 3_0"); goto fail;
            }
            size_t rp = line.find(')');
            if (rp == std::string::npos) { st.err("unterminated predicate"); goto fail; }
            std::string pstr;
            if (!str_assign(pstr, line.data() + 1, rp - 1)) { st.oom = true; goto fail; }
            if (!parse_operand(pstr, false, st.is_ps, st.major, st.minor, 0, 0, pred_op, &st.oom)) {
                if (!st.oom) st.err("invalid predicate operand");
                goto fail;
            }
            predicated = true;
            line.erase(0, rp + 1);
            size_t k = 0; while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) k++;
            line.erase(0, k);
        }

        size_t sp = 0;
        while (sp < line.size() && line[sp] != ' ' && line[sp] != '\t') sp++;
        std::string head, rest;
        if (!str_assign(head, line.data(), sp)) { st.oom = true; goto fail; }
        for (char &c : head) c = (char)tolower((unsigned char)c);
        if (sp < line.size() && !str_assign(rest, line.data() + sp, line.size() - sp)) { st.oom = true; goto fail; }

        /* Parse version header if not yet seen */
        if (!st.has_version) {
            if (head.size() >= 6 && (head.compare(0, 3, "vs_") == 0 || head.compare(0, 3, "vs.") == 0 ||
                                     head.compare(0, 3, "ps_") == 0 || head.compare(0, 3, "ps.") == 0)) {
                st.is_ps = (head[0] == 'p');
                char sep = head[2];
                if (head[3] >= '1' && head[3] <= '3' && head[4] == sep) {
                    st.major = head[3] - '0';
                    const char *min_s = head.c_str() + 5;
                    if (!strcmp(min_s, "0")) st.minor = 0;
                    else if (!strcmp(min_s, "1")) st.minor = 1;
                    else if (!strcmp(min_s, "2")) st.minor = 2;
                    else if (!strcmp(min_s, "3")) st.minor = 3;
                    else if (!strcmp(min_s, "4")) st.minor = 4;
                    else if (!strcmp(min_s, "x")) st.minor = 1;
                    else if (!strcmp(min_s, "sw")) st.minor = 0xFF;
                    else { st.err_q("invalid shader version '", head, "'"); goto fail; }
                    uint32_t ver = (st.is_ps ? 0xFFFF0000u : 0xFFFE0000u) | ((uint32_t)st.major << 8) | (uint32_t)st.minor;
                    if (!try_push(st.code, ver)) { st.oom = true; goto fail; }
                    st.has_version = true;
                    st.line++;
                    continue;
                }
            }
            st.err_q("expected shader version header (e.g. vs_2_0 / ps_2_0 / vs_3_0 / ps_3_0), got '", head, "'");
            goto fail;
        }

        /* Split comma-separated operand list */
        std::vector<std::string> args;
        if (!rest.empty()) {
            size_t r0 = 0; while (r0 < rest.size() && (rest[r0] == ' ' || rest[r0] == '\t')) r0++;
            size_t r1 = rest.size(); while (r1 > r0 && (rest[r1 - 1] == ' ' || rest[r1 - 1] == '\t')) r1--;
            if (r1 > r0) {
                size_t i = r0;
                while (true) {
                    size_t comma = rest.find(',', i);
                    size_t seg_end = (comma == std::string::npos || comma > r1) ? r1 : comma;
                    size_t a0 = i; while (a0 < seg_end && (rest[a0] == ' ' || rest[a0] == '\t')) a0++;
                    size_t a1 = seg_end; while (a1 > a0 && (rest[a1 - 1] == ' ' || rest[a1 - 1] == '\t')) a1--;
                    if (a1 == a0) { st.err("empty operand in argument list"); goto fail; }
                    std::string arg;
                    if (!str_assign(arg, rest.data() + a0, a1 - a0) || !try_push(args, std::move(arg))) { st.oom = true; goto fail; }
                    if (comma == std::string::npos || comma >= r1) break;
                    i = comma + 1;
                }
            }
        }

        /* Special directives: def (0x51), defi (0x30), defb (0x2f), dcl* */
        if (head == "def" || head == "defi" || head == "defb") {
            size_t need = (head == "defb") ? 2 : 5;
            if (args.size() != need) {
                char msg[96];
                snprintf(msg, sizeof msg, "%s requires %zu arguments", head.c_str(), need);
                st.err(msg);
                goto fail;
            }
            asm_operand dst{};
            if (!parse_operand(args[0], true, st.is_ps, st.major, st.minor, 0, 0, dst, &st.oom)) { if (!st.oom) st.err_q("invalid destination in ", head); goto fail; }
            uint32_t op = (head == "def") ? 0x51u : (head == "defi") ? 0x30u : 0x2Fu;
            uint32_t plen = (uint32_t)need;
            if (!try_push(st.code, op | (st.major >= 2 ? (plen << 24) : 0)) || !try_push(st.code, dst.tok)) { st.oom = true; goto fail; }
            if (head == "def") {
                for (int k = 1; k <= 4; k++) {
                    char *ep = nullptr;
                    float f = strtof(args[k].c_str(), &ep);
                    if (ep != args[k].c_str() && (*ep == 'f' || *ep == 'F')) ep++;
                    if (ep == args[k].c_str() || *ep != '\0') { st.err("invalid float constant"); goto fail; }
                    uint32_t bits; memcpy(&bits, &f, 4);
                    if (!try_push(st.code, bits)) { st.oom = true; goto fail; }
                }
            } else if (head == "defi") {
                for (int k = 1; k <= 4; k++) {
                    const char *p = args[k].c_str();
                    bool neg = false;
                    if (*p == '-') { neg = true; p++; }
                    else if (*p == '+') { p++; }
                    while (*p == ' ' || *p == '\t') p++;
                    if (!isdigit((unsigned char)*p)) { st.err("invalid int constant"); goto fail; }
                    char *ep = nullptr;
                    unsigned long uv = strtoul(p, &ep, 0);
                    if (ep == p || *ep != '\0') { st.err("invalid int constant"); goto fail; }
                    int32_t iv = neg ? (int32_t)(0u - (uint32_t)uv) : (int32_t)(uint32_t)uv;
                    if (!try_push(st.code, (uint32_t)iv)) { st.oom = true; goto fail; }
                }
            } else {
                std::string bv;
                if (!try_to_lower_ascii(args[1], bv)) { st.oom = true; goto fail; }
                uint32_t v = (bv == "true" || bv == "1") ? 1u : (bv == "false" || bv == "0") ? 0u : 2u;
                if (v == 2u) { st.err("invalid bool constant"); goto fail; }
                if (!try_push(st.code, v)) { st.oom = true; goto fail; }
            }
            st.line++;
            continue;
        }

        if (head == "dcl" || head.compare(0, 4, "dcl_") == 0) {
            if (args.size() != 1) { st.err("dcl requires 1 register argument"); goto fail; }
            std::string sfx;
            if (head.size() > 4 && !str_assign(sfx, head.data() + 4, head.size() - 4)) { st.oom = true; goto fail; }
            uint32_t dst_mods = 0;
            /* strip trailing _pp / _centroid from dcl_* (requiring '_' delimiter or full suffix match) */
            auto strip_dcl_mod = [&](const char *m, uint32_t bit) {
                size_t ml = strlen(m);
                if (sfx == m) {
                    sfx.clear();
                    dst_mods |= bit;
                    return true;
                }
                if (sfx.size() > ml && sfx[sfx.size() - ml - 1] == '_' && sfx.compare(sfx.size() - ml, ml, m) == 0) {
                    sfx.resize(sfx.size() - ml - 1);
                    dst_mods |= bit;
                    return true;
                }
                return false;
            };
            while (strip_dcl_mod("pp", 2) || strip_dcl_mod("centroid", 4)) {}
            if (!st.is_ps && dst_mods != 0) { st.err("dcl modifiers not allowed in vertex shader"); goto fail; }
            bool is_sampler = false;
            uint32_t usage_tok = 0;
            if (!parse_dcl_usage(sfx, is_sampler, usage_tok)) { st.err_q("unknown dcl semantic '", head, "'"); goto fail; }
            asm_operand dst{};
            if (!parse_operand(args[0], true, st.is_ps, st.major, st.minor, dst_mods, 0, dst, &st.oom)) { if (!st.oom) st.err_q("invalid dcl register '", args[0], "'"); goto fail; }
            (void)is_sampler;
            if (!try_push(st.code, 31u | (st.major >= 2 ? (2u << 24) : 0)) ||
                !try_push(st.code, usage_tok) ||
                !try_push(st.code, dst.tok)) { st.oom = true; goto fail; }
            st.line++;
            continue;
        }

        /* Extract instruction modifiers: _sat, _pp, _centroid, _x2/_x4/_x8/_d2/_d4/_d8, and comparison ops _gt/_eq/... */
        uint32_t dst_mods = 0, dst_shift = 0, cmp_ctrl = 0;
        std::string base_op;
        if (!str_assign(base_op, head)) { st.oom = true; goto fail; }
        while (true) {
            size_t us = base_op.rfind('_');
            if (us == std::string::npos) break;
            const char *suf = base_op.c_str() + us + 1;
            if (!strcmp(suf, "sat")) { dst_mods |= 1; base_op.resize(us); }
            else if (!strcmp(suf, "pp")) { dst_mods |= 2; base_op.resize(us); }
            else if (!strcmp(suf, "centroid")) { dst_mods |= 4; base_op.resize(us); }
            else if (!strcmp(suf, "x2") || !strcmp(suf, "x4") || !strcmp(suf, "x8") ||
                     !strcmp(suf, "d2") || !strcmp(suf, "d4") || !strcmp(suf, "d8")) {
                if (dst_shift != 0 || !st.is_ps || st.major != 1) { st.err_q("invalid shift modifier on '", head, "'"); goto fail; }
                dst_shift = !strcmp(suf, "x2") ? 1 : !strcmp(suf, "x4") ? 2 : !strcmp(suf, "x8") ? 3 :
                            !strcmp(suf, "d2") ? 15 : !strcmp(suf, "d4") ? 14 : 13;
                base_op.resize(us);
            }
            else if (!strcmp(suf, "gt")) { cmp_ctrl = 1; base_op.resize(us); }
            else if (!strcmp(suf, "eq")) { cmp_ctrl = 2; base_op.resize(us); }
            else if (!strcmp(suf, "ge")) { cmp_ctrl = 3; base_op.resize(us); }
            else if (!strcmp(suf, "lt")) { cmp_ctrl = 4; base_op.resize(us); }
            else if (!strcmp(suf, "ne")) { cmp_ctrl = 5; base_op.resize(us); }
            else if (!strcmp(suf, "le")) { cmp_ctrl = 6; base_op.resize(us); }
            else break;
        }
        if (!st.is_ps && (dst_mods & 6u)) { st.err_q("invalid vertex shader modifier on '", head, "'"); goto fail; }
        if (cmp_ctrl != 0) {
            if (base_op == "if") base_op = "ifc";
            else if (base_op == "break") base_op = "breakc";
        }

        const asm_op_info *info = find_asm_op(base_op);
        if (!info) { st.err_q("unknown instruction '", head, "'"); goto fail; }
        if (st.major >= 2 && ((info->op >= 67 && info->op <= 77) || (info->op >= 82 && info->op <= 87) ||
                              info->op == 89 || info->op == 0xFFFD || base_op == "texcrd")) {
            st.err_q("SM1-only instruction '", head, "' not allowed in SM2+"); goto fail;
        }

        int expected_total = info->dsts + info->srcs;
        if (info->srcs == -1) {
            /* Variable arg count: sincos (2 in SM3, 4 in SM2), tex/texcoord (1 in SM1.1..1.3, 2 in SM1.4+) */
            if (base_op == "sincos") {
                if (args.size() != 2 && args.size() != 4) { st.err("sincos expects 2 or 4 operands"); goto fail; }
            } else if (base_op == "texld") {
                size_t want = (st.major == 1 && st.minor == 4) ? 2 : 3;
                if (args.size() != want) { st.err("wrong operand count for 'texld'"); goto fail; }
            } else {
                if (args.size() < 1 || args.size() > 2) { st.err_q("", base_op, " expects 1 or 2 operands"); goto fail; }
            }
        } else if ((int)args.size() != expected_total) {
            st.err_q("wrong operand count for '", head, "'");
            goto fail;
        }

        uint32_t params[16];
        size_t nparams = 0;
        if (predicated && info->dsts == 0) {
            params[nparams++] = pred_op.tok;
            predicated = false;
        }
        for (size_t a = 0; a < args.size(); a++) {
            bool is_dst = ((int)a < info->dsts);
            asm_operand op{};
            if (!parse_operand(args[a], is_dst, st.is_ps, st.major, st.minor, is_dst ? dst_mods : 0, is_dst ? dst_shift : 0, op, &st.oom)) {
                if (!st.oom) st.err_q("invalid operand '", args[a], "'");
                goto fail;
            }
            if (nparams >= 14) { st.err("too many operand tokens"); goto fail; }
            params[nparams++] = op.tok;
            if (op.has_rel && st.major >= 2) params[nparams++] = op.rel_tok;
            if (is_dst && predicated) { params[nparams++] = pred_op.tok; predicated = false; }
        }
        if (predicated && nparams < 16) params[nparams++] = pred_op.tok;

        uint32_t ctrl = info->ctrl | cmp_ctrl;
        uint32_t op_tok = info->op | ((ctrl & 0xFFu) << 16);
        if (st.major >= 2 && info->op != 0xFFFD) op_tok |= ((uint32_t)nparams & 0xFu) << 24;
        if (coissue) op_tok |= (1u << 30);
        if (pred_op.tok) op_tok |= (1u << 28);
        if (!try_push(st.code, op_tok)) { st.oom = true; goto fail; }
        for (size_t pi = 0; pi < nparams; pi++) {
            if (!try_push(st.code, params[pi])) { st.oom = true; goto fail; }
        }
        st.line++;
    }

    if (!st.has_version) {
        st.err("empty shader or missing shader version header");
        goto fail;
    }
    if (!try_push(st.code, 0x0000FFFFu)) { st.oom = true; goto fail; } /* D3DSIO_END */
    if (shader) {
        HRESULT hr = new_blob(st.code.data(), st.code.size() * 4, shader);
        if (hr != S_OK) return hr;
    }
    return S_OK;

fail:
    if (errors && !st.errors.empty()) new_blob(st.errors.c_str(), st.errors.size() + 1, errors);
    return st.oom ? E_OUTOFMEMORY : D3DXERR_INVALIDDATA_;
}

/* ============================================================================
 * 2. Bounds-checked DXBC RDEF / STAT / LIBH / LIBF / LFS0 reflection parser
 * ============================================================================ */
template <class T> struct FallibleArr {
    std::unique_ptr<T[]> p;
    size_t n = 0;
    FallibleArr() = default;
    FallibleArr(FallibleArr &&o) noexcept : p(std::move(o.p)), n(o.n) { o.n = 0; }
    FallibleArr &operator=(FallibleArr &&o) noexcept
    {
        if (this != &o) { p = std::move(o.p); n = o.n; o.n = 0; }
        return *this;
    }
    void clear() { p.reset(); n = 0; }
    bool alloc(size_t cnt)
    {
        clear();
        if (!cnt) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(cnt, sizeof(T), &bytes)) return false;
        p.reset(new (std::nothrow) T[cnt]());
        if (!p) return false;
        n = cnt;
        return true;
    }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T *data() { return p.get(); }
    const T *data() const { return p.get(); }
    T *begin() { return p.get(); }
    T *end() { return p.get() + n; }
    const T *begin() const { return p.get(); }
    const T *end() const { return p.get() + n; }
    T &operator[](size_t i) { return p[i]; }
    const T &operator[](size_t i) const { return p[i]; }
};

struct parsed_type {
    D3D11_SHADER_TYPE_DESC_ desc{};
    std::string name;
    struct member { std::string name; uint32_t offset; std::shared_ptr<parsed_type> type; };
    FallibleArr<member> members;
};

struct parsed_var {
    std::string name;
    UINT start_offset = 0, size = 0, flags = 0;
    UINT start_tex = 0xffffffffu, tex_size = 0, start_samp = 0xffffffffu, samp_size = 0;
    tt::TryBuf default_val;
    std::shared_ptr<parsed_type> type;
};

struct parsed_cb {
    std::string name;
    UINT type = 0, size = 0, flags = 0;
    FallibleArr<parsed_var> vars;
};

struct parsed_binding {
    std::string name;
    UINT type = 0, bind_point = 0, bind_count = 0, flags = 0;
    UINT return_type = 0, dimension = 0, num_samples = 0;
    uint32_t rdef_bindpoint_off = 0; /* offset of BindPoint DWORD inside RDEF chunk for patching */
};

struct parsed_rdef {
    uint32_t target = 0, flags = 0;
    std::string creator;
    FallibleArr<parsed_cb> cbs;
    FallibleArr<parsed_binding> bindings;
};

struct parsed_param {
    std::string name, semantic;
    D3D11_PARAMETER_DESC_ desc{};
};

struct parsed_func {
    std::string name;
    D3D11_FUNCTION_DESC_ desc{};
    parsed_rdef rdef;
    FallibleArr<parsed_param> params; /* [0..N-1] = parameters */
    bool has_return = false;
    parsed_param ret_param;
    tt::TryBuf dxbc_bytes; /* nested DXBC if LIBF */
};

std::shared_ptr<parsed_type> parse_rdef_type(const unsigned char *d, size_t n, uint32_t off, uint32_t target_ver,
                                             std::unordered_map<uint32_t, std::shared_ptr<parsed_type>> &cache,
                                             std::unordered_set<uint32_t> &in_progress)
{
    if (tt_stack_ends(32768) || off > n || n - off < 16) return nullptr;
    if (in_progress.count(off)) return nullptr; /* reject cyclic RDEF type graphs */
    auto it = cache.find(off);
    if (it != cache.end()) return it->second;

    if (!tt::try_hash_insert_probe(in_progress)) return nullptr;
    in_progress.insert(off);
    struct prog_guard {
        std::unordered_set<uint32_t> &s;
        uint32_t k;
        ~prog_guard() { s.erase(k); }
    } pg{ in_progress, off };
    auto cache_put = [&](uint32_t k, std::shared_ptr<parsed_type> v) {
        if (cache.find(k) != cache.end() || tt::try_hash_insert_probe(cache))
            cache[k] = std::move(v);
    };

    auto t = tt::try_make_shared<parsed_type>();
    if (!t) return nullptr;
    uint32_t w0 = rd32(d + off + 0), w1 = rd32(d + off + 4), w2 = rd32(d + off + 8), mem_off = rd32(d + off + 12);
    t->desc.Class = w0 & 0xffffu;
    t->desc.Type = w0 >> 16;
    t->desc.Rows = w1 & 0xffffu;
    t->desc.Columns = w1 >> 16;
    t->desc.Elements = w2 & 0xffffu;
    t->desc.Members = w2 >> 16;

    if (target_ver >= 0x500 && n - off >= 36) {
        uint32_t name_off = rd32(d + off + 32);
        if (name_off && read_cstr(d, n, name_off, t->name)) t->desc.Name = t->name.c_str();
    }
    if (t->desc.Members > 0) {
        size_t mem_bytes = 0;
        if (!tt::checked_mul((size_t)t->desc.Members, (size_t)12u, &mem_bytes) || mem_off > n || mem_bytes > n - mem_off) {
            cache_put(off, nullptr);
            return nullptr;
        }
        if (!t->members.alloc(t->desc.Members)) {
            cache_put(off, nullptr);
            return nullptr;
        }
        for (uint32_t i = 0; i < t->desc.Members; i++) {
            size_t mo = mem_off + (size_t)i * 12;
            parsed_type::member &m = t->members[i];
            read_cstr(d, n, rd32(d + mo), m.name);
            m.type = parse_rdef_type(d, n, rd32(d + mo + 4), target_ver, cache, in_progress);
            if (!m.type) {
                cache_put(off, nullptr);
                return nullptr;
            }
            m.offset = rd32(d + mo + 8);
        }
    }
    cache_put(off, t);
    return t;
}

bool parse_rdef_chunk(const unsigned char *d, size_t n, parsed_rdef &out)
{
    if (!d || n < 28) return false;
    uint32_t cb_count = rd32(d + 0), cb_off = rd32(d + 4);
    uint32_t res_count = rd32(d + 8), res_off = rd32(d + 12);
    out.target = rd32(d + 16);
    out.flags = rd32(d + 20);
    uint32_t creator_off = rd32(d + 24);
    read_cstr(d, n, creator_off, out.creator);

    uint32_t target_ver = out.target & 0xffffu;
    uint32_t res_stride = (target_ver >= 0x501) ? 40u : 32u;

    out.bindings.clear();
    if (res_count) {
        size_t res_bytes = 0;
        if (!tt::checked_mul((size_t)res_count, (size_t)res_stride, &res_bytes) || res_off > n || res_bytes > n - res_off) return false;
        if (!out.bindings.alloc(res_count)) return false;
        for (uint32_t i = 0; i < res_count; i++) {
            size_t o = res_off + (size_t)i * res_stride;
            parsed_binding &b = out.bindings[i];
            read_cstr(d, n, rd32(d + o + 0), b.name);
            b.type = rd32(d + o + 4);
            b.return_type = rd32(d + o + 8);
            b.dimension = rd32(d + o + 12);
            b.num_samples = rd32(d + o + 16);
            b.bind_point = rd32(d + o + 20);
            b.bind_count = rd32(d + o + 24);
            b.flags = rd32(d + o + 28);
            b.rdef_bindpoint_off = (uint32_t)(o + 20);
        }
    }

    out.cbs.clear();
    std::unordered_map<uint32_t, std::shared_ptr<parsed_type>> type_cache;
    std::unordered_set<uint32_t> in_progress;
    uint32_t var_stride = (target_ver >= 0x500) ? 40u : 24u;
    if (cb_count) {
        size_t cb_bytes = 0;
        if (!tt::checked_mul((size_t)cb_count, (size_t)24u, &cb_bytes) || cb_off > n || cb_bytes > n - cb_off) return false;
        if (!out.cbs.alloc(cb_count)) return false;
        for (uint32_t i = 0; i < cb_count; i++) {
            size_t o = cb_off + (size_t)i * 24;
            parsed_cb &cb = out.cbs[i];
            read_cstr(d, n, rd32(d + o + 0), cb.name);
            uint32_t vcount = rd32(d + o + 4), voff = rd32(d + o + 8);
            cb.size = rd32(d + o + 12);
            cb.flags = rd32(d + o + 16);
            cb.type = rd32(d + o + 20);
            if (vcount) {
                size_t var_bytes = 0;
                if (!tt::checked_mul((size_t)vcount, (size_t)var_stride, &var_bytes) || voff > n || var_bytes > n - voff) return false;
                if (!cb.vars.alloc(vcount)) return false;
                for (uint32_t j = 0; j < vcount; j++) {
                    size_t vo = voff + (size_t)j * var_stride;
                    parsed_var &v = cb.vars[j];
                    read_cstr(d, n, rd32(d + vo + 0), v.name);
                    v.start_offset = rd32(d + vo + 4);
                    v.size = rd32(d + vo + 8);
                    v.flags = rd32(d + vo + 12);
                    uint32_t type_off = rd32(d + vo + 16);
                    if (type_off) {
                        v.type = parse_rdef_type(d, n, type_off, target_ver, type_cache, in_progress);
                        if (!v.type) return false;
                    }
                    uint32_t def_off = rd32(d + vo + 20);
                    if (def_off && v.size && def_off <= n && v.size <= n - def_off) {
                        if (!v.default_val.append(d + def_off, v.size)) return false;
                    }
                    if (target_ver >= 0x500) {
                        v.start_tex = rd32(d + vo + 24);
                        v.tex_size = rd32(d + vo + 28);
                        v.start_samp = rd32(d + vo + 32);
                        v.samp_size = rd32(d + vo + 36);
                    }
                }
            }
        }
    }
    return true;
}

void parse_stat_into_func(const unsigned char *d, size_t n, D3D11_FUNCTION_DESC_ &f)
{
    size_t nw = n / 4;
    if (nw >= 22) {
        f.InstructionCount = rd32(d + 0);
        f.TempRegisterCount = rd32(d + 4);
        f.DefCount = rd32(d + 8);
        f.DclCount = rd32(d + 12);
        f.FloatInstructionCount = rd32(d + 16);
        f.IntInstructionCount = rd32(d + 20);
        f.UintInstructionCount = rd32(d + 24);
        f.StaticFlowControlCount = rd32(d + 28);
        f.DynamicFlowControlCount = rd32(d + 32);
        f.MacroInstructionCount = rd32(d + 36);
        f.TempArrayCount = rd32(d + 40);
        f.ArrayInstructionCount = rd32(d + 44);
        f.TextureNormalInstructions = rd32(d + 56);
        f.TextureLoadInstructions = rd32(d + 60);
        f.TextureCompInstructions = rd32(d + 64);
        f.TextureBiasInstructions = rd32(d + 68);
        f.TextureGradientInstructions = rd32(d + 72);
        f.MovInstructionCount = rd32(d + 76);
        f.MovcInstructionCount = rd32(d + 80);
        f.ConversionInstructionCount = rd32(d + 84);
    }
    if (nw >= 23) f.BitwiseInstructionCount = rd32(d + 88);
}

/* Parse LFS0 (Library Function Signature): name_off, param_count, param_off, has_return_flag + 48-byte param entries */
bool parse_lfs0_into_func(const unsigned char *d, size_t n, parsed_func &fn)
{
    if (!d || n < 16) return true;
    uint32_t name_off = rd32(d + 0);
    uint32_t flags = rd32(d + 4);
    uint32_t pcount = rd32(d + 8);
    uint32_t poff = rd32(d + 12);
    read_cstr(d, n, name_off, fn.name);
    size_t pbytes = 0;
    if (!tt::checked_mul((size_t)pcount, (size_t)48u, &pbytes) || poff > n || pbytes > n - poff) return true;
    fn.has_return = (flags & 1u) != 0;
    size_t param_cnt = (fn.has_return && pcount > 0) ? (size_t)pcount - 1u : (size_t)pcount;
    if (!fn.params.alloc(param_cnt)) return false;
    size_t out_idx = 0;
    for (uint32_t i = 0; i < pcount; i++) {
        size_t o = poff + (size_t)i * 48;
        parsed_param p{};
        if (read_cstr(d, n, rd32(d + o + 0), p.name)) p.desc.Name = p.name.c_str();
        if (read_cstr(d, n, rd32(d + o + 4), p.semantic)) p.desc.SemanticName = p.semantic.c_str();
        p.desc.Type = rd32(d + o + 8);
        p.desc.Class = rd32(d + o + 12);
        p.desc.Rows = rd32(d + o + 16);
        p.desc.Columns = rd32(d + o + 20);
        p.desc.InterpolationMode = rd32(d + o + 24);
        p.desc.Flags = rd32(d + o + 28);
        p.desc.FirstInRegister = rd32(d + o + 32);
        p.desc.FirstInComponent = rd32(d + o + 36);
        p.desc.FirstOutRegister = rd32(d + o + 40);
        p.desc.FirstOutComponent = rd32(d + o + 44);
        if (i == 0 && fn.has_return) fn.ret_param = std::move(p);
        else fn.params[out_idx++] = std::move(p);
    }
    return true;
}

bool parse_library_dxbc(const void *src, SIZE_T size, std::string &lib_creator, UINT &lib_flags,
                        std::vector<parsed_func> &funcs, bool keep_dxbc)
{
    std::vector<dxbc_chunk> cs;
    if (!parse_dxbc(src, size, cs)) return false;
    bool has_lib = false;
    for (auto &c : cs) {
        if (c.tag == TAG_LIBH_) {
            has_lib = true;
            if (c.size >= 8) {
                read_cstr(c.data, c.size, rd32(c.data + 0), lib_creator);
                lib_flags = rd32(c.data + 4);
            }
        } else if (c.tag == TAG_LIBF_) {
            has_lib = true;
            parsed_func fn{};
            if (c.size >= 32 && rd32(c.data) == TAG_DXBC_) {
                if (keep_dxbc && !fn.dxbc_bytes.append(c.data, c.size)) return false;
                std::vector<dxbc_chunk> sub;
                if (!parse_dxbc(c.data, c.size, sub)) return false;
                for (auto &sc : sub) {
                    if (sc.tag == TAG_RDEF_) {
                        if (!parse_rdef_chunk(sc.data, sc.size, fn.rdef)) return false;
                    } else if (sc.tag == TAG_STAT_) {
                        parse_stat_into_func(sc.data, sc.size, fn.desc);
                    } else if (sc.tag == TAG_LFS0_) {
                        if (!parse_lfs0_into_func(sc.data, sc.size, fn)) return false;
                    } else if (sc.tag == TAG_SFI0_ && sc.size >= 8) {
                        uint64_t req = 0; memcpy(&req, sc.data, 8);
                        fn.desc.RequiredFeatureFlags = req;
                    }
                }
            }
            if (lib_creator.empty() && !fn.rdef.creator.empty() && !str_assign(lib_creator, fn.rdef.creator)) return false;
            fn.desc.Version = fn.rdef.target;
            fn.desc.Flags = fn.rdef.flags;
            fn.desc.ConstantBuffers = (UINT)fn.rdef.cbs.size();
            fn.desc.BoundResources = (UINT)fn.rdef.bindings.size();
            fn.desc.MinFeatureLevel = 0xb000; /* D3D_FEATURE_LEVEL_11_0 */
            fn.desc.FunctionParameterCount = (INT)fn.params.size();
            fn.desc.HasReturn = fn.has_return ? TRUE : FALSE;
            if (!try_push(funcs, std::move(fn))) return false;
        }
    }
    return has_lib;
}

/* ============================================================================
 * 3. D3DReflectLibrary: ID3D11LibraryReflection & sub-interfaces
 * ============================================================================ */
struct InvalidReflType final : ID3D11ShaderReflectionType_ {
    HRESULT WINAPI GetDesc(D3D11_SHADER_TYPE_DESC_ *) override { return E_FAIL; }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByIndex(UINT) override { return this; }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByName(const char *) override { return this; }
    const char *WINAPI GetMemberTypeName(UINT) override { return nullptr; }
    HRESULT WINAPI IsEqual(ID3D11ShaderReflectionType_ *) override { return S_FALSE; }
    ID3D11ShaderReflectionType_ *WINAPI GetSubType() override { return this; }
    ID3D11ShaderReflectionType_ *WINAPI GetBaseClass() override { return this; }
    UINT WINAPI GetNumInterfaces() override { return 0; }
    ID3D11ShaderReflectionType_ *WINAPI GetInterfaceByIndex(UINT) override { return this; }
    HRESULT WINAPI IsOfType(ID3D11ShaderReflectionType_ *) override { return S_FALSE; }
    HRESULT WINAPI ImplementsInterface(ID3D11ShaderReflectionType_ *) override { return S_FALSE; }
};
InvalidReflType g_invalid_type;

struct InvalidReflCB;
struct InvalidReflVar final : ID3D11ShaderReflectionVariable_ {
    HRESULT WINAPI GetDesc(D3D11_SHADER_VARIABLE_DESC_ *) override { return E_FAIL; }
    ID3D11ShaderReflectionType_ *WINAPI GetType() override { return &g_invalid_type; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetBuffer() override;
    UINT WINAPI GetInterfaceSlot(UINT) override { return 0xffffffffu; }
};
InvalidReflVar g_invalid_var;

struct InvalidReflCB final : ID3D11ShaderReflectionConstantBuffer_ {
    HRESULT WINAPI GetDesc(D3D11_SHADER_BUFFER_DESC_ *) override { return E_FAIL; }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByIndex(UINT) override { return &g_invalid_var; }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *) override { return &g_invalid_var; }
};
InvalidReflCB g_invalid_cb;
ID3D11ShaderReflectionConstantBuffer_ *WINAPI InvalidReflVar::GetBuffer() { return &g_invalid_cb; }

struct InvalidParamRefl final : ID3D11FunctionParameterReflection_ {
    HRESULT WINAPI GetDesc(D3D11_PARAMETER_DESC_ *) override { return E_FAIL; }
};
InvalidParamRefl g_invalid_param;

struct InvalidFuncRefl final : ID3D11FunctionReflection_ {
    HRESULT WINAPI GetDesc(D3D11_FUNCTION_DESC_ *) override { return E_FAIL; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT) override { return &g_invalid_cb; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByName(const char *) override { return &g_invalid_cb; }
    HRESULT WINAPI GetResourceBindingDesc(UINT, D3D11_SHADER_INPUT_BIND_DESC_ *) override { return E_FAIL; }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *) override { return &g_invalid_var; }
    HRESULT WINAPI GetResourceBindingDescByName(const char *, D3D11_SHADER_INPUT_BIND_DESC_ *) override { return E_FAIL; }
    ID3D11FunctionParameterReflection_ *WINAPI GetFunctionParameter(INT) override { return &g_invalid_param; }
};
InvalidFuncRefl g_invalid_func;

struct LibReflType;
void drain_refl_types(std::unique_ptr<LibReflType> &head);

struct LibTypeCache {
    struct Key {
        const parsed_type *t;
        UINT off;
        bool operator==(const Key &o) const { return t == o.t && off == o.off; }
    };
    struct Hash {
        size_t operator()(const Key &k) const { return std::hash<const void *>()(k.t) ^ (std::hash<UINT>()(k.off) * 2654435761u); }
    };
    std::unique_ptr<LibReflType> pool;
    std::unordered_map<Key, LibReflType *, Hash> memo;
    ~LibTypeCache();
};

struct LibReflType final : ID3D11ShaderReflectionType_ {
    std::unique_ptr<LibReflType> next;
    std::shared_ptr<parsed_type> data;
    FallibleArr<LibReflType *> member_objs;
    UINT offset_override = 0;

    static LibReflType *build(const std::shared_ptr<parsed_type> &d, UINT offset, LibTypeCache &cache)
    {
        if (tt_stack_ends(32768)) return nullptr;
        LibTypeCache::Key k{ d.get(), offset };
        auto it = cache.memo.find(k);
        if (it != cache.memo.end()) return it->second;
        auto obj = tt::try_make_unique<LibReflType>();
        if (!obj) return nullptr;
        LibReflType *raw = obj.get();
        raw->data = d;
        raw->offset_override = offset;
        raw->next = std::move(cache.pool);
        cache.pool = std::move(obj);
        if (!tt::try_hash_insert_probe(cache.memo)) return nullptr;
        cache.memo.emplace(k, raw);
        if (d) {
            if (!raw->member_objs.alloc(d->members.size())) return nullptr;
            for (size_t i = 0; i < d->members.size(); i++) {
                LibReflType *mo = build(d->members[i].type, d->members[i].offset, cache);
                if (!mo) return nullptr;
                raw->member_objs[i] = mo;
            }
        }
        return raw;
    }
    HRESULT WINAPI GetDesc(D3D11_SHADER_TYPE_DESC_ *desc) override
    {
        if (!desc || !data || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        *desc = data->desc;
        desc->Offset = offset_override;
        desc->Name = data->name.empty() ? nullptr : data->name.c_str();
        return S_OK;
    }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByIndex(UINT i) override
    { return i < member_objs.size() ? member_objs[i] : (ID3D11ShaderReflectionType_ *)&g_invalid_type; }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByName(const char *n) override
    {
        GuestCStr nc;
        if (!n || !data || !read_guest_cstr_buf(n, nc)) return &g_invalid_type;
        for (size_t i = 0; i < data->members.size(); i++)
            if (nc.eq(data->members[i].name)) return member_objs[i];
        return &g_invalid_type;
    }
    const char *WINAPI GetMemberTypeName(UINT i) override
    { return (data && i < data->members.size()) ? data->members[i].name.c_str() : nullptr; }
    HRESULT WINAPI IsEqual(ID3D11ShaderReflectionType_ *o) override { return o == this ? S_OK : S_FALSE; }
    ID3D11ShaderReflectionType_ *WINAPI GetSubType() override { return &g_invalid_type; }
    ID3D11ShaderReflectionType_ *WINAPI GetBaseClass() override { return &g_invalid_type; }
    UINT WINAPI GetNumInterfaces() override { return 0; }
    ID3D11ShaderReflectionType_ *WINAPI GetInterfaceByIndex(UINT) override { return &g_invalid_type; }
    HRESULT WINAPI IsOfType(ID3D11ShaderReflectionType_ *o) override { return o == this ? S_OK : S_FALSE; }
    HRESULT WINAPI ImplementsInterface(ID3D11ShaderReflectionType_ *) override { return S_FALSE; }
};

void drain_refl_types(std::unique_ptr<LibReflType> &head)
{
    while (head) {
        auto nx = std::move(head->next);
        head = std::move(nx);
    }
}
LibTypeCache::~LibTypeCache() { drain_refl_types(pool); }

struct LibReflCB;
struct LibReflVar final : ID3D11ShaderReflectionVariable_ {
    const parsed_var *v = nullptr;
    ID3D11ShaderReflectionConstantBuffer_ *cb = nullptr;
    LibReflType *type_obj = nullptr;
    HRESULT WINAPI GetDesc(D3D11_SHADER_VARIABLE_DESC_ *desc) override
    {
        if (!desc || !v || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        desc->Name = v->name.c_str();
        desc->StartOffset = v->start_offset;
        desc->Size = v->size;
        desc->uFlags = v->flags;
        desc->DefaultValue = v->default_val.size() == 0 ? nullptr : (void *)v->default_val.data();
        desc->StartTexture = v->start_tex;
        desc->TextureSize = v->tex_size;
        desc->StartSampler = v->start_samp;
        desc->SamplerSize = v->samp_size;
        return S_OK;
    }
    ID3D11ShaderReflectionType_ *WINAPI GetType() override { return type_obj ? (ID3D11ShaderReflectionType_ *)type_obj : &g_invalid_type; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetBuffer() override { return cb ? cb : &g_invalid_cb; }
    UINT WINAPI GetInterfaceSlot(UINT) override { return 0xffffffffu; }
};

struct LibReflCB final : ID3D11ShaderReflectionConstantBuffer_ {
    const parsed_cb *cb = nullptr;
    FallibleArr<std::unique_ptr<LibReflVar>> vars;
    bool init(const parsed_cb *c, LibTypeCache &cache)
    {
        cb = c;
        if (!vars.alloc(c->vars.size())) return false;
        for (size_t i = 0; i < c->vars.size(); i++) {
            const auto &pv = c->vars[i];
            auto vo = tt::try_make_unique<LibReflVar>();
            if (!vo) return false;
            vo->v = &pv;
            vo->cb = this;
            if (pv.type) {
                vo->type_obj = LibReflType::build(pv.type, 0, cache);
                if (!vo->type_obj) return false;
            }
            vars[i] = std::move(vo);
        }
        return true;
    }
    HRESULT WINAPI GetDesc(D3D11_SHADER_BUFFER_DESC_ *desc) override
    {
        if (!desc || !cb || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        desc->Name = cb->name.c_str();
        desc->Type = cb->type;
        desc->Variables = (UINT)cb->vars.size();
        desc->Size = cb->size;
        desc->uFlags = cb->flags;
        return S_OK;
    }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByIndex(UINT i) override
    { return i < vars.size() ? (ID3D11ShaderReflectionVariable_ *)vars[i].get() : &g_invalid_var; }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *n) override
    {
        GuestCStr nc;
        if (!n || !read_guest_cstr_buf(n, nc)) return &g_invalid_var;
        for (auto &vo : vars) if (nc.eq(vo->v->name)) return vo.get();
        return &g_invalid_var;
    }
};

struct LibParamRefl final : ID3D11FunctionParameterReflection_ {
    const parsed_param *p = nullptr;
    HRESULT WINAPI GetDesc(D3D11_PARAMETER_DESC_ *desc) override
    {
        if (!desc || !p || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        *desc = p->desc;
        desc->Name = p->name.empty() ? nullptr : p->name.c_str();
        desc->SemanticName = p->semantic.empty() ? nullptr : p->semantic.c_str();
        return S_OK;
    }
};

struct LibFuncRefl final : ID3D11FunctionReflection_ {
    parsed_func fn;
    std::unique_ptr<LibReflType> type_pool;
    FallibleArr<std::unique_ptr<LibReflCB>> cbs;
    FallibleArr<std::unique_ptr<LibParamRefl>> params;
    std::unique_ptr<LibParamRefl> ret_param;
    ~LibFuncRefl()
    {
        ret_param.reset();
        params.clear();
        cbs.clear();
        drain_refl_types(type_pool);
    }

    bool init(parsed_func &&f)
    {
        fn = std::move(f);
        fn.desc.Creator = fn.rdef.creator.empty() ? nullptr : fn.rdef.creator.c_str();
        fn.desc.Name = fn.name.empty() ? nullptr : fn.name.c_str();
        LibTypeCache cache;
        if (!cbs.alloc(fn.rdef.cbs.size())) return false;
        for (size_t i = 0; i < fn.rdef.cbs.size(); i++) {
            auto obj = tt::try_make_unique<LibReflCB>();
            if (!obj || !obj->init(&fn.rdef.cbs[i], cache)) return false;
            cbs[i] = std::move(obj);
        }
        type_pool = std::move(cache.pool);
        if (!params.alloc(fn.params.size())) return false;
        for (size_t i = 0; i < fn.params.size(); i++) {
            auto obj = tt::try_make_unique<LibParamRefl>();
            if (!obj) return false;
            obj->p = &fn.params[i];
            params[i] = std::move(obj);
        }
        if (fn.has_return) {
            ret_param = tt::try_make_unique<LibParamRefl>();
            if (!ret_param) return false;
            ret_param->p = &fn.ret_param;
        }
        return true;
    }
    HRESULT WINAPI GetDesc(D3D11_FUNCTION_DESC_ *desc) override
    {
        if (!desc || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        *desc = fn.desc;
        return S_OK;
    }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT i) override
    { return i < cbs.size() ? (ID3D11ShaderReflectionConstantBuffer_ *)cbs[i].get() : &g_invalid_cb; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByName(const char *n) override
    {
        GuestCStr nc;
        if (!n || !read_guest_cstr_buf(n, nc)) return &g_invalid_cb;
        for (auto &c : cbs) if (nc.eq(c->cb->name)) return c.get();
        return &g_invalid_cb;
    }
    HRESULT WINAPI GetResourceBindingDesc(UINT i, D3D11_SHADER_INPUT_BIND_DESC_ *desc) override
    {
        if (!desc || !tt_mem_writable(desc, sizeof(*desc)) || i >= fn.rdef.bindings.size()) return E_INVALIDARG;
        const auto &b = fn.rdef.bindings[i];
        desc->Name = b.name.c_str();
        desc->Type = b.type;
        desc->BindPoint = b.bind_point;
        desc->BindCount = b.bind_count;
        desc->uFlags = b.flags;
        desc->ReturnType = b.return_type;
        desc->Dimension = b.dimension;
        desc->NumSamples = b.num_samples;
        return S_OK;
    }
    ID3D11ShaderReflectionVariable_ *WINAPI GetVariableByName(const char *n) override
    {
        GuestCStr nc;
        if (!n || !read_guest_cstr_buf(n, nc)) return &g_invalid_var;
        for (auto &c : cbs)
            for (auto &v : c->vars) if (nc.eq(v->v->name)) return v.get();
        return &g_invalid_var;
    }
    HRESULT WINAPI GetResourceBindingDescByName(const char *n, D3D11_SHADER_INPUT_BIND_DESC_ *desc) override
    {
        GuestCStr nc;
        if (!n || !desc || !tt_mem_writable(desc, sizeof(*desc)) || !read_guest_cstr_buf(n, nc)) return E_INVALIDARG;
        for (UINT i = 0; i < (UINT)fn.rdef.bindings.size(); i++)
            if (nc.eq(fn.rdef.bindings[i].name)) return GetResourceBindingDesc(i, desc);
        return E_INVALIDARG;
    }
    ID3D11FunctionParameterReflection_ *WINAPI GetFunctionParameter(INT idx) override
    {
        if (idx == -1 /* D3D_RETURN_PARAMETER_INDEX */) return ret_param ? (ID3D11FunctionParameterReflection_ *)ret_param.get() : &g_invalid_param;
        if (idx < 0 || (size_t)idx >= params.size()) return &g_invalid_param;
        return params[(size_t)idx].get();
    }
};

struct LibraryReflection final : tt::Com<LibraryReflection, ID3D11LibraryReflection_> {
    std::string creator;
    UINT flags = 0;
    std::vector<std::unique_ptr<LibFuncRefl>> funcs;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11LibraryReflection_ }); }
    HRESULT WINAPI GetDesc(D3D11_LIBRARY_DESC_ *desc) override
    {
        if (!desc || !tt_mem_writable(desc, sizeof(*desc))) return E_INVALIDARG;
        desc->Creator = creator.empty() ? nullptr : creator.c_str();
        desc->Flags = flags;
        desc->FunctionCount = (UINT)funcs.size();
        return S_OK;
    }
    ID3D11FunctionReflection_ *WINAPI GetFunctionByIndex(INT idx) override
    {
        if (idx < 0 || (size_t)idx >= funcs.size()) return &g_invalid_func;
        return funcs[(size_t)idx].get();
    }
};

/* ============================================================================
 * 4. D3DLoadModule / ID3D11Module / ID3D11ModuleInstance
 * ============================================================================ */
struct cb_rebind { UINT dst_slot = 0, dst_offset = 0; };
struct slot_rebind { UINT dst_slot = 0; };

struct ModuleData {
    DxbcBuf dxbc;
    bool has_rdef = false;
    parsed_rdef rdef;
    bool is_library = false;
    std::vector<parsed_func> lib_funcs;
};

struct SlotBindings {
    std::unordered_map<UINT, cb_rebind> cb_map;
    std::unordered_map<UINT, slot_rebind> srv_map;
    std::unordered_map<UINT, slot_rebind> samp_map;
    std::unordered_map<UINT, slot_rebind> uav_map;
    std::unordered_map<UINT, slot_rebind> srv_as_uav_map;
    bool empty() const
    {
        return cb_map.empty() && srv_map.empty() && samp_map.empty() && uav_map.empty() && srv_as_uav_map.empty();
    }
};

struct FlgCallRef {
    std::string ns, func_name, ret_type;
    bool has_return = true;
    std::vector<std::pair<std::string, std::string>> params; /* (hlsl_type, name) */
};

struct ModuleInstance final : tt::LiveCom<ModuleInstance, ID3D11ModuleInstance_> {
    std::shared_ptr<ModuleData> mod; /* null if created by FunctionLinkingGraph */
    std::string ns;
    /* FLG-originated module instance */
    bool is_flg = false;
    bool flg_has_calls = false;
    bool flg_has_out = false;
    std::string flg_pos_field;
    std::string flg_hlsl_body;       /* HLSL code with %ENTRY%, %EXT_FUNCS%, and %CLIP_*% placeholders */
    std::vector<FlgCallRef> flg_calls;
    /* Slot rebindings (guarded by bind_lock for concurrent Bind* vs Linker::Link) */
    mutable pthread_mutex_t bind_lock = PTHREAD_MUTEX_INITIALIZER;
    SlotBindings binds;
    ~ModuleInstance() { pthread_mutex_destroy(&bind_lock); }

    bool try_snapshot_bindings(SlotBindings &out) const
    {
        tt::SysvScopedLock lk(bind_lock);
        return try_copy_map(binds.cb_map, out.cb_map) &&
               try_copy_map(binds.srv_map, out.srv_map) &&
               try_copy_map(binds.samp_map, out.samp_map) &&
               try_copy_map(binds.uav_map, out.uav_map) &&
               try_copy_map(binds.srv_as_uav_map, out.srv_as_uav_map);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID3D11ModuleInstance_ });
    }

    static bool binding_matches_kind(UINT bind_type, int kind)
    {
        /* kind: 0=cbuffer, 1=SRV, 2=sampler, 3=UAV */
        switch (kind) {
        case 0: return bind_type == 0 /* CBUFFER */;
        case 1: return bind_type == 1 /* TBUFFER */ || bind_type == 2 /* TEXTURE */ || bind_type == 5 /* STRUCTURED */ || bind_type == 7 /* BYTEADDRESS */;
        case 2: return bind_type == 3 /* SAMPLER */;
        case 3: return bind_type == 4 /* UAV_RWTYPED */ || bind_type == 6 /* UAV_RWSTRUCTURED */ ||
                       bind_type == 8 /* UAV_RWBYTEADDRESS */ || bind_type == 9 /* UAV_APPEND_STRUCTURED */ ||
                       bind_type == 10 /* UAV_CONSUME_STRUCTURED */ || bind_type == 11 /* UAV_RWSTRUCTURED_WITH_COUNTER */;
        default: return false;
        }
    }

    bool find_slot_by_name(const char *name, int kind, UINT &src_slot) const
    {
        if (!mod || !name) return false;
        auto scan = [&](const parsed_rdef &r) {
            for (const auto &b : r.bindings) {
                if (binding_matches_kind(b.type, kind) && b.name == name) { src_slot = b.bind_point; return true; }
            }
            return false;
        };
        if (mod->has_rdef && scan(mod->rdef)) return true;
        for (const auto &f : mod->lib_funcs) if (scan(f.rdef)) return true;
        return false;
    }

    bool has_slot(UINT src_slot, int kind) const
    {
        if (!mod) return false;
        auto scan = [&](const parsed_rdef &r) {
            for (const auto &b : r.bindings) {
                UINT span = std::max(1u, b.bind_count);
                if (binding_matches_kind(b.type, kind) && src_slot >= b.bind_point && src_slot - b.bind_point < span)
                    return true;
            }
            return false;
        };
        if (mod->has_rdef && scan(mod->rdef)) return true;
        for (const auto &f : mod->lib_funcs) if (scan(f.rdef)) return true;
        return false;
    }

    HRESULT WINAPI BindConstantBuffer(UINT src_slot, UINT dst_slot, UINT dst_offset) override
    {
        if (src_slot >= 14 || dst_slot >= 14 || dst_offset >= 65536u || (dst_offset & 15u) != 0) return E_FAIL;
        {
            tt::SysvScopedLock lk(bind_lock);
            if (!binds.cb_map.count(src_slot) && !tt::try_hash_insert_probe(binds.cb_map))
                return E_OUTOFMEMORY;
            binds.cb_map[src_slot] = { dst_slot, dst_offset };
        }
        return has_slot(src_slot, 0) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI BindConstantBufferByName(const char *name, UINT dst_slot, UINT dst_offset) override
    {
        GuestCStr ncopy;
        if (!name || !read_guest_cstr_buf(name, ncopy)) return E_INVALIDARG;
        if (dst_slot >= 14 || dst_offset >= 65536u || (dst_offset & 15u) != 0) return E_FAIL;
        UINT src = 0;
        if (!find_slot_by_name(ncopy.c_str(), 0, src)) return S_FALSE;
        {
            tt::SysvScopedLock lk(bind_lock);
            if (!binds.cb_map.count(src) && !tt::try_hash_insert_probe(binds.cb_map))
                return E_OUTOFMEMORY;
            binds.cb_map[src] = { dst_slot, dst_offset };
        }
        return S_OK;
    }
    HRESULT WINAPI bind_range(std::unordered_map<UINT, slot_rebind> &map, int kind, UINT max_src_slots, UINT max_dst_slots,
                       UINT src_slot, UINT dst_slot, UINT count)
    {
        if (count == 0 || src_slot >= max_src_slots || count > max_src_slots - src_slot ||
            dst_slot >= max_dst_slots || count > max_dst_slots - dst_slot)
            return E_FAIL;
        bool any = false;
        {
            tt::SysvScopedLock lk(bind_lock);
            bool inserted[128] = {};
            for (UINT i = 0; i < count; i++) {
                UINT k = src_slot + i;
                if (map.find(k) == map.end()) {
                    if (!tt::try_hash_insert_probe(map)) {
                        for (UINT j = 0; j < i; j++)
                            if (j < 128u && inserted[j]) map.erase(src_slot + j);
                        return E_OUTOFMEMORY;
                    }
                    map.emplace(k, slot_rebind{});
                    if (i < 128u) inserted[i] = true;
                }
            }
            for (UINT i = 0; i < count; i++) {
                UINT k = src_slot + i;
                map.find(k)->second = { dst_slot + i };
                if (has_slot(k, kind)) any = true;
            }
        }
        return any ? S_OK : S_FALSE;
    }
    HRESULT bind_range_by_name(std::unordered_map<UINT, slot_rebind> &map, int kind, UINT max_src_slots, UINT max_dst_slots,
                               const char *name, UINT dst_slot, UINT count)
    {
        GuestCStr ncopy;
        if (!name || !read_guest_cstr_buf(name, ncopy)) return E_INVALIDARG;
        if (count == 0 || dst_slot >= max_dst_slots || count > max_dst_slots - dst_slot) return E_FAIL;
        UINT src = 0;
        if (!find_slot_by_name(ncopy.c_str(), kind, src)) return S_FALSE;
        if (src >= max_src_slots || count > max_src_slots - src) return E_FAIL;
        {
            tt::SysvScopedLock lk(bind_lock);
            bool inserted[128] = {};
            for (UINT i = 0; i < count; i++) {
                UINT k = src + i;
                if (map.find(k) == map.end()) {
                    if (!tt::try_hash_insert_probe(map)) {
                        for (UINT j = 0; j < i; j++)
                            if (j < 128u && inserted[j]) map.erase(src + j);
                        return E_OUTOFMEMORY;
                    }
                    map.emplace(k, slot_rebind{});
                    if (i < 128u) inserted[i] = true;
                }
            }
            for (UINT i = 0; i < count; i++)
                map.find(src + i)->second = { dst_slot + i };
        }
        return S_OK;
    }
    HRESULT WINAPI BindResource(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(binds.srv_map, 1, 128, 128, src_slot, dst_slot, count); }
    HRESULT WINAPI BindResourceByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(binds.srv_map, 1, 128, 128, name, dst_slot, count); }
    HRESULT WINAPI BindSampler(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(binds.samp_map, 2, 16, 16, src_slot, dst_slot, count); }
    HRESULT WINAPI BindSamplerByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(binds.samp_map, 2, 16, 16, name, dst_slot, count); }
    HRESULT WINAPI BindUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(binds.uav_map, 3, 64, 64, src_slot, dst_slot, count); }
    HRESULT WINAPI BindUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(binds.uav_map, 3, 64, 64, name, dst_slot, count); }
    HRESULT WINAPI BindResourceAsUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(binds.srv_as_uav_map, 1, 128, 64, src_slot, dst_slot, count); }
    HRESULT WINAPI BindResourceAsUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(binds.srv_as_uav_map, 1, 128, 64, name, dst_slot, count); }
};

struct Module final : tt::LiveCom<Module, ID3D11Module_> {
    std::shared_ptr<ModuleData> data;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID3D11Module_ });
    }
    HRESULT WINAPI CreateInstance(const char *ns, ID3D11ModuleInstance_ **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_INVALIDARG;
        std::string ns_copy;
        if (ns && !read_guest_str_unbounded(ns, ns_copy)) return E_INVALIDARG;
        auto *inst = new (std::nothrow) ModuleInstance();
        if (!inst) return E_OUTOFMEMORY;
        inst->mod = data;
        inst->ns = std::move(ns_copy);
        if (!inst->publish()) { inst->Release(); return E_OUTOFMEMORY; }
        ID3D11ModuleInstance_ *iface = static_cast<ID3D11ModuleInstance_ *>(inst);
        if (!tt_probe_poke_copy(out, &iface, sizeof iface)) { inst->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ---- Patch SHDR/SHEX resource operands and RDEF BindPoints according to ModuleInstance bindings ---- */
bool patch_sm4_operand(uint32_t *dw, uint32_t &p, uint32_t end, uint32_t &inst_tok, bool has_ext_inst_tok,
                       const SlotBindings &inst, std::string &err)
{
    if (p >= end || tt_stack_ends(65536)) { err = "error: malformed shader operand\n"; return false; }
    uint32_t op_pos = p;
    uint32_t op = dw[p++];
    uint32_t num_comps = op & 3u;
    uint32_t op_type = (op >> 12) & 0xFFu;
    uint32_t index_dim = (op >> 20) & 3u;
    bool ext = (op & 0x80000000u) != 0;
    while (ext) {
        if (p >= end) { err = "error: truncated extended shader operand\n"; return false; }
        ext = (dw[p++] & 0x80000000u) != 0;
    }
    if (index_dim == 0) {
        if (op_type == 4 /* IMM32 */) {
            uint32_t skip = (num_comps == 1) ? 1u : (num_comps == 2) ? 4u : 0u;
            if (skip > end - p) { err = "error: truncated IMM32 operand\n"; return false; }
            p += skip;
        } else if (op_type == 5 /* IMM64 */) {
            uint32_t skip = (num_comps == 1) ? 2u : (num_comps == 2) ? 4u : 0u;
            if (skip > end - p) { err = "error: truncated IMM64 operand\n"; return false; }
            p += skip;
        }
        return true;
    }
    UINT cb_off_vec4 = 0;
    auto remap_dim0 = [&](uint32_t &slot) -> bool {
        if (op_type == 8 /* CB */) {
            auto it = inst.cb_map.find(slot);
            if (it != inst.cb_map.end()) { slot = it->second.dst_slot; cb_off_vec4 = it->second.dst_offset / 16u; }
        } else if (op_type == 7 /* SRV */) {
            auto uit = inst.srv_as_uav_map.find(slot);
            if (uit != inst.srv_as_uav_map.end()) {
                uint32_t cur_op = inst_tok & 0x7FFu;
                if (cur_op == 45 /* ld */) {
                    if (has_ext_inst_tok) {
                        err = "error: cannot rebind SRV as UAV on ld instruction with extended modifier\n";
                        return false;
                    }
                    inst_tok = (inst_tok & ~0x00FFFFFFu) | 163u /* ld_uav_typed */;
                } else if (cur_op != 61 /* resinfo */ && cur_op != 165 /* ld_raw */ && cur_op != 167 /* ld_structured */) {
                    err = "error: SRV bound as UAV is used by an instruction incompatible with UAVs\n";
                    return false;
                }
                dw[op_pos] = (dw[op_pos] & ~(0xFFu << 12)) | (30u << 12);
                slot = uit->second.dst_slot;
            } else {
                auto it = inst.srv_map.find(slot);
                if (it != inst.srv_map.end()) slot = it->second.dst_slot;
            }
        } else if (op_type == 6 /* SAMPLER */) {
            auto it = inst.samp_map.find(slot);
            if (it != inst.samp_map.end()) slot = it->second.dst_slot;
        } else if (op_type == 30 /* UAV */) {
            auto it = inst.uav_map.find(slot);
            if (it != inst.uav_map.end()) slot = it->second.dst_slot;
        }
        return true;
    };
    for (uint32_t d = 0; d < index_dim; d++) {
        uint32_t rep = (op >> (22 + d * 3)) & 7u;
        if (rep == 0 /* IMM32 */) {
            if (p >= end) { err = "error: truncated IMM32 index\n"; return false; }
            if (d == 0) {
                if (!remap_dim0(dw[p])) return false;
            } else if (d == 1 && op_type == 8 && cb_off_vec4) {
                if (cb_off_vec4 > 0xffffffffu - dw[p]) { err = "error: constant buffer offset overflow\n"; return false; }
                dw[p] += cb_off_vec4;
            }
            p++;
        } else if (rep == 1 /* IMM64 */) {
            if (end - p < 2) { err = "error: truncated IMM64 index\n"; return false; }
            p += 2;
        } else if (rep == 2 /* REL */) {
            if (d == 1 && op_type == 8 && cb_off_vec4) {
                err = "error: cannot apply non-zero constant buffer offset to dynamically indexed cbuffer operand\n";
                return false;
            }
            if (!patch_sm4_operand(dw, p, end, inst_tok, has_ext_inst_tok, inst, err)) return false;
        } else if (rep == 3 /* IMM32+REL */) {
            if (p >= end) { err = "error: truncated IMM32+REL index\n"; return false; }
            if (d == 0) {
                if (!remap_dim0(dw[p])) return false;
            } else if (d == 1 && op_type == 8 && cb_off_vec4) {
                if (cb_off_vec4 > 0xffffffffu - dw[p]) { err = "error: constant buffer offset overflow\n"; return false; }
                dw[p] += cb_off_vec4;
            }
            p++;
            if (!patch_sm4_operand(dw, p, end, inst_tok, has_ext_inst_tok, inst, err)) return false;
        } else if (rep == 4 /* IMM64+REL */) {
            if (end - p < 2) { err = "error: truncated IMM64+REL index\n"; return false; }
            if (d == 1 && op_type == 8 && cb_off_vec4) {
                err = "error: cannot apply non-zero constant buffer offset to IMM64+REL cbuffer operand\n";
                return false;
            }
            p += 2;
            if (!patch_sm4_operand(dw, p, end, inst_tok, has_ext_inst_tok, inst, err)) return false;
        } else {
            err = "error: unsupported operand index representation\n";
            return false;
        }
    }
    return true;
}

bool patch_shdr_bindings(std::vector<unsigned char> &shdr_buf, const SlotBindings &inst, std::string &err, bool *out_oom = nullptr)
{
    if (shdr_buf.size() < 8) { str_assign(err, "error: truncated SHDR/SHEX chunk\n"); return false; }
    uint32_t total_dw = rd32(shdr_buf.data() + 4);
    if (total_dw < 2 || total_dw > shdr_buf.size() / 4) { str_assign(err, "error: invalid SHDR/SHEX length\n"); return false; }
    size_t dw_bytes = 0;
    std::vector<uint32_t> dw;
    if (!tt::checked_mul((size_t)total_dw, sizeof(uint32_t), &dw_bytes) || !tt::try_vec_grow(dw, total_dw)) {
        if (out_oom) *out_oom = true;
        str_assign(err, "error: out of memory\n");
        return false;
    }
    dw.resize(total_dw);
    memcpy(dw.data(), shdr_buf.data(), dw_bytes);

    uint32_t pos = 2;
    while (pos < total_dw) {
        uint32_t tok = dw[pos];
        uint32_t opcode = tok & 0x7FFu;
        uint32_t len = (tok >> 24) & 0x7Fu;
        if (opcode == 53 /* CUSTOMDATA */) {
            if (pos + 2 > total_dw) { err = "error: truncated CUSTOMDATA instruction\n"; return false; }
            len = dw[pos + 1];
            if (len < 2 || len > total_dw - pos) { err = "error: invalid CUSTOMDATA length\n"; return false; }
            pos += len;
            continue;
        }
        if (len == 0 || len > total_dw - pos) { err = "error: malformed shader instruction length\n"; return false; }
        uint32_t p = pos + 1;
        bool has_ext_inst_tok = (tok & 0x80000000u) != 0;
        uint32_t prev = tok;
        while ((prev & 0x80000000u) && p < pos + len) prev = dw[p++];

        if (opcode == 88 /* DCL_RESOURCE */ || opcode == 89 /* DCL_CB */ || opcode == 90 /* DCL_SAMPLER */ ||
            opcode == 156 /* DCL_UAV_TYPED */ || opcode == 157 /* DCL_UAV_RAW */ || opcode == 158 /* DCL_UAV_STRUCTURED */ ||
            opcode == 161 /* DCL_RESOURCE_RAW */ || opcode == 162 /* DCL_RESOURCE_STRUCTURED */) {
            if (p < pos + len) {
                uint32_t op_pos = p;
                uint32_t op = dw[p++];
                uint32_t op_type = (op >> 12) & 0xFFu;
                uint32_t index_dim = (op >> 20) & 3u;
                uint32_t rep0 = (op >> 22) & 7u;
                uint32_t rep1 = (op >> 25) & 7u;
                bool ext = (op & 0x80000000u) != 0;
                while (ext && p < pos + len) ext = (dw[p++] & 0x80000000u) != 0;
                if (p < pos + len && index_dim >= 1 && rep0 == 0 /* IMM32 */) {
                    if (op_type == 8 /* CB */ && opcode == 89) {
                        if (index_dim == 2 && rep1 == 0 /* IMM32 */ && p + 1 < pos + len) {
                            auto it = inst.cb_map.find(dw[p]);
                            if (it != inst.cb_map.end()) {
                                dw[p] = it->second.dst_slot;
                                uint32_t add = it->second.dst_offset / 16u;
                                if (add) {
                                    if (add > 0xffffffffu - dw[p + 1]) {
                                        err = "error: constant buffer declaration size overflow\n";
                                        return false;
                                    }
                                    dw[p + 1] += add;
                                }
                            }
                        }
                    } else if (op_type == 7 /* SRV */) {
                        auto uit = inst.srv_as_uav_map.find(dw[p]);
                        if (uit != inst.srv_as_uav_map.end()) {
                            if (opcode == 88 /* DCL_RESOURCE */) {
                                uint32_t dim = (dw[pos] >> 11) & 0x1Fu;
                                if (dim != 1 && dim != 2 && dim != 3 && dim != 5 && dim != 7 && dim != 8) {
                                    err = "error: resource dimension cannot be bound as UAV\n";
                                    return false;
                                }
                                dw[pos] = (dw[pos] & ~0x00FF07FFu) | 156u /* DCL_UAV_TYPED */;
                            } else if (opcode == 161 /* DCL_RESOURCE_RAW */) {
                                dw[pos] = (dw[pos] & ~0x7FFu) | 157u /* DCL_UAV_RAW */;
                            } else if (opcode == 162 /* DCL_RESOURCE_STRUCTURED */) {
                                dw[pos] = (dw[pos] & ~0x7FFu) | 158u /* DCL_UAV_STRUCTURED */;
                            } else {
                                err = "error: unsupported resource declaration for UAV rebinding\n";
                                return false;
                            }
                            dw[op_pos] = (dw[op_pos] & ~(0xFFu << 12)) | (30u << 12);
                            dw[p] = uit->second.dst_slot;
                        } else {
                            auto it = inst.srv_map.find(dw[p]);
                            if (it != inst.srv_map.end()) dw[p] = it->second.dst_slot;
                        }
                    } else if (op_type == 6 /* SAMPLER */) {
                        auto it = inst.samp_map.find(dw[p]);
                        if (it != inst.samp_map.end()) dw[p] = it->second.dst_slot;
                    } else if (op_type == 30 /* UAV */) {
                        auto it = inst.uav_map.find(dw[p]);
                        if (it != inst.uav_map.end()) dw[p] = it->second.dst_slot;
                    }
                }
            }
        } else if (!is_sm4_non_exec_opcode(opcode)) {
            uint32_t end = pos + len;
            while (p < end) {
                if (!patch_sm4_operand(dw.data(), p, end, dw[pos], has_ext_inst_tok, inst, err)) return false;
            }
        }
        pos += len;
    }
    memcpy(shdr_buf.data(), dw.data(), (size_t)total_dw * 4);
    return true;
}

void patch_rdef_bindings(std::vector<unsigned char> &rdef_buf, const SlotBindings &inst)
{
    parsed_rdef r{};
    if (!parse_rdef_chunk(rdef_buf.data(), rdef_buf.size(), r)) return;
    for (const auto &b : r.bindings) {
        if (b.rdef_bindpoint_off + 4 > rdef_buf.size()) continue;
        if (ModuleInstance::binding_matches_kind(b.type, 0)) {
            auto it = inst.cb_map.find(b.bind_point);
            if (it != inst.cb_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        } else if (ModuleInstance::binding_matches_kind(b.type, 1)) {
            auto uit = inst.srv_as_uav_map.find(b.bind_point);
            if (uit != inst.srv_as_uav_map.end()) {
                wr32(rdef_buf.data() + b.rdef_bindpoint_off, uit->second.dst_slot);
                if (b.rdef_bindpoint_off >= 16) {
                    uint32_t uav_type = (b.type == 5 /* STRUCTURED */) ? 6u /* UAV_RWSTRUCTURED */
                                      : (b.type == 7 /* BYTEADDRESS */) ? 8u /* UAV_RWBYTEADDRESS */
                                      : 4u /* UAV_RWTYPED */;
                    wr32(rdef_buf.data() + (b.rdef_bindpoint_off - 16), uav_type);
                }
            } else {
                auto it = inst.srv_map.find(b.bind_point);
                if (it != inst.srv_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
            }
        } else if (ModuleInstance::binding_matches_kind(b.type, 2)) {
            auto it = inst.samp_map.find(b.bind_point);
            if (it != inst.samp_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        } else if (ModuleInstance::binding_matches_kind(b.type, 3)) {
            auto it = inst.uav_map.find(b.bind_point);
            if (it != inst.uav_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        }
    }
}

HRESULT patch_dxbc_bindings(const void *src_bytes, size_t src_len, const SlotBindings &mi, ID3DBlob_ **shader, ID3DBlob_ **host_messages)
{
    auto set_msg = [&](const char *s, size_t n) {
        if (!host_messages) return;
        if (*host_messages) { (*host_messages)->Release(); *host_messages = nullptr; }
        new_blob(s, n, host_messages);
    };
    std::vector<dxbc_chunk> cs;
    if (!parse_dxbc(src_bytes, src_len, cs)) {
        const char *e = "error: invalid DXBC container\n";
        set_msg(e, strlen(e) + 1);
        return E_FAIL;
    }
    std::vector<std::vector<unsigned char>> owned;
    std::vector<dxbc_chunk> patched;
    if (!tt::try_vec_grow(owned, cs.size()) || !tt::try_vec_grow(patched, cs.size()))
        return E_OUTOFMEMORY;
    for (const auto &c : cs) {
        if (c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) {
            std::vector<unsigned char> copy;
            if (!tt::try_vec_grow(copy, c.size)) return E_OUTOFMEMORY;
            copy.assign(c.data, c.data + c.size);
            owned.push_back(std::move(copy));
            std::string perr;
            bool oom = false;
            if (!patch_shdr_bindings(owned.back(), mi, perr, &oom)) {
                if (!perr.empty()) set_msg(perr.c_str(), perr.size() + 1);
                return oom ? E_OUTOFMEMORY : E_FAIL;
            }
            patched.push_back({ c.tag, owned.back().data(), (uint32_t)owned.back().size() });
        } else if (c.tag == TAG_RDEF_) {
            std::vector<unsigned char> copy;
            if (!tt::try_vec_grow(copy, c.size)) return E_OUTOFMEMORY;
            copy.assign(c.data, c.data + c.size);
            owned.push_back(std::move(copy));
            patch_rdef_bindings(owned.back(), mi);
            patched.push_back({ c.tag, owned.back().data(), (uint32_t)owned.back().size() });
        } else {
            patched.push_back(c);
        }
    }
    return build_dxbc(patched, shader);
}

/* ---- Precompiled DXBC AddClipPlaneFromCBuffer emission ---- */
struct LinkClipPlane { UINT slot, entry; };

static uint32_t sm4_dst_count(uint32_t opc)
{
    if (opc == 0x03 || opc == 0x04 || opc == 0x05 || opc == 0x08 || opc == 0x09 || opc == 0x0d ||
        opc == 0x13 || opc == 0x14 || opc == 0x1f || opc == 0x3e || opc == 0x3f || opc == 0x4c ||
        opc == 0x75 || opc == 0x76 || opc == 0x77)
        return 0u;
    return (opc == 0x26 || opc == 0x4d || opc == 0x4e || opc == 0x51 || opc == 0x71 || opc == 0x82 || opc == 0x83) ? 2u : 1u;
}

static bool sm4_skip_operand(const uint32_t *dw, uint32_t &p, uint32_t end)
{
    if (p >= end || tt_stack_ends(65536)) return false;
    uint32_t op = dw[p++];
    uint32_t num_comps = op & 3u;
    uint32_t op_type = (op >> 12) & 0xFFu;
    uint32_t index_dim = (op >> 20) & 3u;
    bool ext = (op & 0x80000000u) != 0;
    while (ext) {
        if (p >= end) return false;
        ext = (dw[p++] & 0x80000000u) != 0;
    }
    if (index_dim == 0) {
        if (op_type == 4 /* IMM32 */) {
            uint32_t skip = (num_comps == 1) ? 1u : (num_comps == 2) ? 4u : 0u;
            if (skip > end - p) return false;
            p += skip;
        } else if (op_type == 5 /* IMM64 */) {
            uint32_t skip = (num_comps == 1) ? 2u : (num_comps == 2) ? 4u : 0u;
            if (skip > end - p) return false;
            p += skip;
        }
        return true;
    }
    for (uint32_t d = 0; d < index_dim; d++) {
        uint32_t rep = (op >> (22 + d * 3)) & 7u;
        if (rep == 0) { if (p >= end) return false; p++; }
        else if (rep == 1) { if (end - p < 2) return false; p += 2; }
        else if (rep == 2) { if (!sm4_skip_operand(dw, p, end)) return false; }
        else if (rep == 3) { if (p >= end) return false; p++; if (!sm4_skip_operand(dw, p, end)) return false; }
        else if (rep == 4) { if (end - p < 2) return false; p += 2; if (!sm4_skip_operand(dw, p, end)) return false; }
        else return false;
    }
    return true;
}

static bool patch_dxbc_clip_planes(const std::vector<dxbc_chunk> &cs, const std::vector<LinkClipPlane> &cps,
                                   ID3DBlob_ **out_blob, ID3DBlob_ **host_messages)
{
    auto fail_msg = [&](const char *s) -> bool {
        if (host_messages) {
            if (*host_messages) { (*host_messages)->Release(); *host_messages = nullptr; }
            new_blob(s, strlen(s) + 1, host_messages);
        }
        return false;
    };
    int osgn_idx = -1, sh_idx = -1;
    bool is_osg1 = false;
    for (size_t i = 0; i < cs.size(); i++) {
        if (cs[i].tag == TAG_OSGN_ || cs[i].tag == TAG_OSG1_) {
            osgn_idx = (int)i;
            is_osg1 = (cs[i].tag == TAG_OSG1_);
        } else if (cs[i].tag == TAG_SHDR_ || cs[i].tag == TAG_SHEX_) {
            sh_idx = (int)i;
        }
    }
    if (osgn_idx < 0 || sh_idx < 0 || cs[(size_t)osgn_idx].size < 8 || cs[(size_t)sh_idx].size < 8)
        return fail_msg("error: missing OSGN or SHDR/SHEX chunk for AddClipPlaneFromCBuffer\n");

    const unsigned char *os = cs[(size_t)osgn_idx].data;
    size_t os_sz = cs[(size_t)osgn_idx].size;
    uint32_t os_cnt = rd32(os + 0), os_unk = rd32(os + 4);
    uint32_t stride = is_osg1 ? 32u : 24u;
    size_t tbl_bytes = 0;
    if (!tt::checked_mul((size_t)os_cnt, (size_t)stride, &tbl_bytes) || tbl_bytes > os_sz - 8u)
        return fail_msg("error: malformed OSGN chunk\n");

    uint32_t pos_reg = 0xFFFFFFFFu, max_reg = 0;
    bool has_any_reg = false;
    for (uint32_t i = 0; i < os_cnt; i++) {
        const unsigned char *e = os + 8u + (size_t)i * stride;
        uint32_t foff = is_osg1 ? 4u : 0u;
        uint32_t name_off = rd32(e + foff + 0);
        uint32_t sysv = rd32(e + foff + 8);
        uint32_t reg = rd32(e + foff + 16);
        if (reg != 0xFFFFFFFFu && (!has_any_reg || reg > max_reg)) { max_reg = reg; has_any_reg = true; }
        std::string sname;
        read_cstr(os, os_sz, name_off, sname);
        if (sysv == 1u /* D3D_NAME_POSITION */ || strcasecmp(sname.c_str(), "sv_position") == 0)
            pos_reg = reg;
    }
    if (pos_reg == 0xFFFFFFFFu)
        return fail_msg("error: AddClipPlaneFromCBuffer requires a vertex shader with an SV_Position output\n");

    size_t nc = cps.size();
    uint32_t add_outs = (nc > 4) ? 2u : 1u;
    if (has_any_reg && max_reg > 31u - add_outs)
        return fail_msg("error: output register limit exceeded for AddClipPlaneFromCBuffer\n");
    uint32_t clip_reg0 = has_any_reg ? (max_reg + 1u) : 0u;
    uint32_t clip_reg1 = clip_reg0 + 1u;
    uint8_t mask0 = (uint8_t)((1u << std::min<size_t>(nc, 4)) - 1u);
    uint8_t mask1 = (nc > 4) ? (uint8_t)((1u << (nc - 4)) - 1u) : 0u;

    /* Rebuild OSGN/OSG1 with appended SV_ClipDistance entry/entries */
    size_t old_str_off = 8u + tbl_bytes;
    size_t old_str_sz = os_sz - old_str_off;
    size_t new_tbl_bytes = 0, clip_name_off = 0, new_os_sz = 0;
    static const char clip_sem[] = "SV_ClipDistance";
    if (os_cnt > UINT32_MAX - add_outs ||
        !tt::checked_mul((size_t)(os_cnt + add_outs), (size_t)stride, &new_tbl_bytes) ||
        !tt::checked_add(8u, new_tbl_bytes, &clip_name_off) ||
        !tt::checked_add(clip_name_off, old_str_sz, &clip_name_off) ||
        clip_name_off > UINT32_MAX ||
        !tt::checked_add(clip_name_off, sizeof(clip_sem) + 3u, &new_os_sz))
        return fail_msg("error: OSGN size overflow\n");
    new_os_sz &= ~(size_t)3u;
    std::vector<unsigned char> new_os;
    if (new_os_sz > new_os.max_size() || !tt::try_alloc_probe(new_os_sz)) return fail_msg("error: out of memory\n");
    new_os.assign(new_os_sz, 0);
    wr32(new_os.data() + 0, os_cnt + add_outs);
    wr32(new_os.data() + 4, os_unk);
    uint32_t shift = add_outs * stride;
    for (uint32_t i = 0; i < os_cnt; i++) {
        unsigned char *dst = new_os.data() + 8u + (size_t)i * stride;
        memcpy(dst, os + 8u + (size_t)i * stride, stride);
        uint32_t foff = is_osg1 ? 4u : 0u;
        uint32_t no = rd32(dst + foff + 0);
        if (no >= old_str_off) {
            if (no > UINT32_MAX - shift) return fail_msg("error: OSGN string offset overflow\n");
            wr32(dst + foff + 0, no + shift);
        }
    }
    auto write_clip_entry = [&](uint32_t idx, uint32_t sem_idx, uint32_t reg, uint8_t mask) {
        unsigned char *dst = new_os.data() + 8u + (size_t)idx * stride;
        uint32_t foff = is_osg1 ? 4u : 0u;
        wr32(dst + foff + 0, (uint32_t)clip_name_off);
        wr32(dst + foff + 4, sem_idx);
        wr32(dst + foff + 8, 2u /* D3D_NAME_CLIP_DISTANCE */);
        wr32(dst + foff + 12, 3u /* D3D_REGISTER_COMPONENT_FLOAT32 */);
        wr32(dst + foff + 16, reg);
        dst[foff + 20] = mask;
        dst[foff + 21] = (uint8_t)((~mask) & 0xFu); /* OSGN unwritten mask */
    };
    write_clip_entry(os_cnt, 0u, clip_reg0, mask0);
    if (add_outs == 2u) write_clip_entry(os_cnt + 1u, 1u, clip_reg1, mask1);
    if (old_str_sz) memcpy(new_os.data() + 8u + new_tbl_bytes, os + old_str_off, old_str_sz);
    memcpy(new_os.data() + clip_name_off, clip_sem, sizeof(clip_sem));

    /* Rebuild SHDR/SHEX: redirect o[pos_reg] -> r[tmp_reg], declare cb/clip outputs, emit mov + dp4 before ret */
    const unsigned char *sh = cs[(size_t)sh_idx].data;
    size_t sh_sz = cs[(size_t)sh_idx].size;
    uint32_t total_dw = rd32(sh + 4);
    if (total_dw < 2 || total_dw > sh_sz / 4) return fail_msg("error: invalid SHDR/SHEX length\n");
    std::vector<uint32_t> dw;
    size_t dw_bytes = 0;
    if (total_dw > dw.max_size() || !tt::checked_mul((size_t)total_dw, sizeof(uint32_t), &dw_bytes) || !tt::try_alloc_probe(dw_bytes))
        return fail_msg("error: out of memory\n");
    dw.resize(total_dw);
    memcpy(dw.data(), sh, dw_bytes);

    std::unordered_map<UINT, UINT> need_cb;
    for (const auto &cp : cps) {
        auto it = need_cb.find(cp.slot);
        if (it == need_cb.end()) {
            if (!tt::try_hash_insert_probe(need_cb)) return fail_msg("error: out of memory\n");
            need_cb.emplace(cp.slot, cp.entry + 1u);
        } else if (cp.entry + 1u > it->second) {
            it->second = cp.entry + 1u;
        }
    }

    bool has_dcl_temps = false;
    uint32_t dcl_temps_pos = 0, orig_temps = 0;
    std::unordered_map<UINT, uint32_t> existing_cb_pos;
    uint32_t first_exec_pos = total_dw;
    size_t ret_count = 0;
    for (uint32_t pos = 2; pos < total_dw; ) {
        uint32_t tok = dw[pos];
        uint32_t opc = tok & 0x7FFu;
        uint32_t len = 0;
        if (opc == 53) {
            if (pos + 1 >= total_dw) return fail_msg("error: malformed shader instruction\n");
            len = dw[pos + 1];
            if (len < 2 || len > total_dw - pos) return fail_msg("error: malformed shader instruction\n");
        } else {
            len = (tok >> 24) & 0x7Fu;
            if (len == 0 || len > total_dw - pos) return fail_msg("error: malformed shader instruction\n");
        }
        if (opc == 104 /* DCL_TEMPS */ && len >= 2) {
            has_dcl_temps = true;
            dcl_temps_pos = pos;
            orig_temps = dw[pos + 1];
        } else if (opc == 89 /* DCL_CB */ && len >= 4 && !(tok & 0x80000000u)) {
            uint32_t op = dw[pos + 1];
            uint32_t op_type = (op >> 12) & 0xFFu;
            uint32_t idim = (op >> 20) & 3u;
            if (op_type == 8 && idim == 2 && !(op & 0x80000000u)) {
                uint32_t slot = dw[pos + 2];
                auto it = existing_cb_pos.find(slot);
                if (it != existing_cb_pos.end()) it->second = pos;
                else {
                    if (!tt::try_hash_insert_probe(existing_cb_pos)) return fail_msg("error: out of memory\n");
                    existing_cb_pos.emplace(slot, pos);
                }
            }
        } else if (opc == 0x3Eu /* RET */) {
            ret_count++;
        }
        if (first_exec_pos == total_dw && !is_sm4_non_exec_opcode(opc)) first_exec_pos = pos;
        pos += len;
    }
    uint32_t tmp_reg = orig_temps;
    if (orig_temps >= 4096u) return fail_msg("error: shader temp register limit exceeded\n");
    if (has_dcl_temps) dw[dcl_temps_pos + 1] = orig_temps + 1u;
    size_t new_cb_count = 0;
    for (const auto &kv : need_cb) {
        auto it = existing_cb_pos.find(kv.first);
        if (it != existing_cb_pos.end()) {
            if (dw[it->second + 3] < kv.second) dw[it->second + 3] = kv.second;
        } else {
            new_cb_count++;
        }
    }

    size_t epilogue_dw = 5u + nc * 8u;
    size_t extra_dw = (!has_dcl_temps ? 2u : 0u) + new_cb_count * 4u + (size_t)add_outs * 4u;
    size_t ret_extra = 0;
    if (ret_count) {
        if (!tt::checked_mul(ret_count, epilogue_dw, &ret_extra)) return fail_msg("error: out of memory\n");
    } else {
        ret_extra = epilogue_dw + 1u;
    }
    std::vector<uint32_t> out_dw;
    size_t out_est = 0, out_est_bytes = 0;
    if (!tt::checked_add(extra_dw, ret_extra, &extra_dw) ||
        !tt::checked_add((size_t)total_dw, extra_dw, &out_est) || out_est > out_dw.max_size() ||
        !tt::checked_mul(out_est, sizeof(uint32_t), &out_est_bytes) || !tt::try_alloc_probe(out_est_bytes))
        return fail_msg("error: out of memory\n");
    out_dw.reserve(out_est);
    out_dw.insert(out_dw.end(), dw.begin(), dw.begin() + first_exec_pos);
    if (!has_dcl_temps) {
        out_dw.push_back(0x02000068u); /* dcl_temps 1 */
        out_dw.push_back(1u);
    }
    for (const auto &kv : need_cb) {
        if (!existing_cb_pos.count(kv.first)) {
            out_dw.push_back(0x04000059u); /* dcl_constantbuffer cb[slot][size], immediateIndexed */
            out_dw.push_back(0x00208E46u);
            out_dw.push_back(kv.first);
            out_dw.push_back(kv.second);
        }
    }
    auto emit_dcl_clip = [&](uint32_t reg, uint8_t mask) {
        out_dw.push_back(0x04000067u); /* dcl_output_siv */
        out_dw.push_back(0x00102002u | ((uint32_t)mask << 4));
        out_dw.push_back(reg);
        out_dw.push_back(2u /* D3D10_SB_NAME_CLIP_DISTANCE */);
    };
    emit_dcl_clip(clip_reg0, mask0);
    if (add_outs == 2u) emit_dcl_clip(clip_reg1, mask1);

    auto emit_clip_epilogue = [&]() {
        /* mov o[pos_reg].xyzw, r[tmp_reg].xyzw */
        out_dw.push_back(0x05000036u);
        out_dw.push_back(0x001020F2u);
        out_dw.push_back(pos_reg);
        out_dw.push_back(0x00100E46u);
        out_dw.push_back(tmp_reg);
        /* dp4 o[clip_reg].<c>, r[tmp_reg].xyzw, cb[slot][entry].xyzw */
        for (size_t k = 0; k < nc; k++) {
            uint32_t creg = (k < 4) ? clip_reg0 : clip_reg1;
            uint32_t cbit = 1u << (k & 3u);
            out_dw.push_back(0x08000011u); /* dp4, len 8 */
            out_dw.push_back(0x00102002u | (cbit << 4));
            out_dw.push_back(creg);
            out_dw.push_back(0x00100E46u);
            out_dw.push_back(tmp_reg);
            out_dw.push_back(0x00208E46u);
            out_dw.push_back(cps[k].slot);
            out_dw.push_back(cps[k].entry);
        }
    };

    bool saw_ret = false;
    for (uint32_t pos = first_exec_pos; pos < total_dw; ) {
        uint32_t tok = dw[pos];
        uint32_t opc = tok & 0x7FFu;
        uint32_t len = 0;
        if (opc == 53) {
            if (pos + 1 >= total_dw) return fail_msg("error: malformed shader instruction\n");
            len = dw[pos + 1];
            if (len < 2 || len > total_dw - pos) return fail_msg("error: malformed shader instruction\n");
        } else {
            len = (tok >> 24) & 0x7Fu;
            if (len == 0 || len > total_dw - pos) return fail_msg("error: malformed shader instruction\n");
        }
        if (opc == 0x3Eu /* RET */) {
            emit_clip_epilogue();
            saw_ret = true;
            out_dw.insert(out_dw.end(), dw.begin() + pos, dw.begin() + pos + len);
            pos += len;
            continue;
        }
        size_t base = out_dw.size();
        out_dw.insert(out_dw.end(), dw.begin() + pos, dw.begin() + pos + len);
        if (!is_sm4_non_exec_opcode(opc)) {
            uint32_t ndst = sm4_dst_count(opc);
            uint32_t p = (uint32_t)(base + 1u), end = (uint32_t)(base + len);
            uint32_t prev = out_dw[base];
            while ((prev & 0x80000000u) && p < end) prev = out_dw[p++];
            for (uint32_t di = 0; di < ndst && p < end; di++) {
                uint32_t op_pos = p;
                uint32_t op = out_dw[p];
                uint32_t op_type = (op >> 12) & 0xFFu;
                uint32_t idim = (op >> 20) & 3u;
                uint32_t rep0 = (op >> 22) & 7u;
                uint32_t idx_pos = op_pos + 1u;
                bool ext = (op & 0x80000000u) != 0;
                while (ext && idx_pos < end) ext = (out_dw[idx_pos++] & 0x80000000u) != 0;
                if (op_type == 2 /* OUTPUT */ && idim == 1 && rep0 == 0 && idx_pos < end && out_dw[idx_pos] == pos_reg) {
                    out_dw[op_pos] = (op & ~(0xFFu << 12)) | (0u << 12); /* TEMP */
                    out_dw[idx_pos] = tmp_reg;
                }
                if (!sm4_skip_operand(out_dw.data(), p, end)) break;
            }
        }
        pos += len;
    }
    if (!saw_ret) {
        emit_clip_epilogue();
        out_dw.push_back(0x0100003Eu);
    }
    if (out_dw.size() > UINT32_MAX) return fail_msg("error: shader bytecode size overflow\n");
    out_dw[1] = (uint32_t)out_dw.size();

    size_t new_sh_bytes = 0;
    std::vector<unsigned char> new_sh;
    if (!tt::checked_mul(out_dw.size(), sizeof(uint32_t), &new_sh_bytes) || new_sh_bytes > new_sh.max_size() ||
        !tt::try_alloc_probe(new_sh_bytes))
        return fail_msg("error: out of memory\n");
    new_sh.resize(new_sh_bytes);
    memcpy(new_sh.data(), out_dw.data(), new_sh.size());

    std::vector<dxbc_chunk> rebuilt;
    if (!tt::try_vec_grow(rebuilt, cs.size()))
        return fail_msg("error: out of memory\n");
    for (size_t i = 0; i < cs.size(); i++) {
        if ((int)i == osgn_idx) rebuilt.push_back({ cs[i].tag, new_os.data(), (uint32_t)new_os.size() });
        else if ((int)i == sh_idx) rebuilt.push_back({ cs[i].tag, new_sh.data(), (uint32_t)new_sh.size() });
        else rebuilt.push_back(cs[i]);
    }
    return build_dxbc(rebuilt, out_blob) == S_OK;
}

/* ---- Translate a compiled LIBF SM4/SM5 SHDR/SHEX function into an inline HLSL function ---- */
static bool translate_shex_to_hlsl_func(const std::string &mangled_name, const FlgCallRef &call,
                                        const parsed_func *fn, const SlotBindings &lib_binds,
                                        std::unordered_map<UINT, UINT> &cb_sizes, std::string &out_hlsl,
                                        std::string &err, bool *out_oom = nullptr)
{
    auto set_err_fn = [&](const char *prefix, const char *suffix) -> bool {
        str_assign(err, prefix);
        str_append(err, call.func_name);
        str_append(err, suffix);
        return false;
    };
    auto fail_oom = [&]() -> bool {
        if (out_oom) *out_oom = true;
        str_assign(err, "error: out of memory\n");
        return false;
    };
    if (!fn || fn->dxbc_bytes.size() == 0)
        return set_err_fn("error: library function '", "' has no bytecode\n");
    std::vector<dxbc_chunk> sub;
    if (!parse_dxbc(fn->dxbc_bytes.data(), fn->dxbc_bytes.size(), sub))
        return set_err_fn("error: invalid DXBC in library function '", "'\n");
    const dxbc_chunk *shc = nullptr;
    for (const auto &c : sub) {
        if (c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) { shc = &c; break; }
    }
    if (!shc || shc->size < 8)
        return set_err_fn("error: library function '", "' has no SHDR/SHEX chunk\n");
    std::vector<unsigned char> sh_buf;
    if (!tt::try_vec_grow(sh_buf, shc->size)) return fail_oom();
    sh_buf.assign(shc->data, shc->data + shc->size);
    if (!lib_binds.empty() && !patch_shdr_bindings(sh_buf, lib_binds, err, out_oom)) return false;

    uint32_t total_dw = rd32(sh_buf.data() + 4);
    if (total_dw < 2 || total_dw > sh_buf.size() / 4)
        return set_err_fn("error: truncated SHDR/SHEX in library function '", "'\n");
    std::vector<uint32_t> dw;
    size_t dw_bytes = 0;
    if (!tt::checked_mul((size_t)total_dw, sizeof(uint32_t), &dw_bytes) || !tt::try_vec_grow(dw, total_dw))
        return fail_oom();
    dw.resize(total_dw);
    memcpy(dw.data(), sh_buf.data(), dw_bytes);

    if ((uint64_t)call.params.size() >= (uint64_t)UINT32_MAX || (uint64_t)fn->params.size() >= (uint64_t)UINT32_MAX) {
        str_assign(err, "error: library function parameter count out of range\n");
        return false;
    }
    uint32_t max_in = std::max<uint32_t>(1u, (uint32_t)call.params.size()), max_out = 1, max_tmp = 1;
    auto param_reg = [](UINT r, uint32_t def) -> uint32_t { return (r == 0xFFFFFFFFu) ? def : r; };
    for (size_t i = 0; i < fn->params.size(); i++) {
        uint32_t ir = param_reg(fn->params[i].desc.FirstInRegister, (uint32_t)i);
        if (ir == UINT32_MAX) { str_assign(err, "error: library input register out of range\n"); return false; }
        if (ir + 1u > max_in) max_in = ir + 1u;
        if (fn->params[i].desc.Flags & 2u /* OUT */) {
            uint32_t or_ = param_reg(fn->params[i].desc.FirstOutRegister, (uint32_t)i);
            if (or_ == UINT32_MAX) { str_assign(err, "error: library output register out of range\n"); return false; }
            if (or_ + 1u > max_out) max_out = or_ + 1u;
        }
    }
    uint32_t ret_reg = fn->has_return ? param_reg(fn->ret_param.desc.FirstOutRegister, 0u) : 0u;
    if (fn->has_return) {
        if (ret_reg == UINT32_MAX) { str_assign(err, "error: library return register out of range\n"); return false; }
        if (ret_reg + 1u > max_out) max_out = ret_reg + 1u;
    }

    auto cb_size_bump = [&](UINT slot, UINT need) -> bool {
        auto it = cb_sizes.find(slot);
        if (it == cb_sizes.end()) {
            if (!tt::try_hash_insert_probe(cb_sizes)) return false;
            cb_sizes.emplace(slot, need);
        } else if (it->second < need) {
            it->second = need;
        }
        return true;
    };

    /* Scan declarations & register bounds */
    for (uint32_t pos = 2; pos < total_dw; ) {
        uint32_t tok = dw[pos];
        uint32_t opc = tok & 0x7FFu;
        uint32_t len = 0;
        if (opc == 53) {
            if (pos + 1 >= total_dw) { str_assign(err, "error: malformed library bytecode\n"); return false; }
            len = dw[pos + 1];
            if (len < 2 || len > total_dw - pos) { str_assign(err, "error: malformed library bytecode\n"); return false; }
        } else {
            len = (tok >> 24) & 0x7Fu;
            if (len == 0 || len > total_dw - pos) { str_assign(err, "error: malformed library bytecode\n"); return false; }
        }
        if (opc == 104 /* DCL_TEMPS */ && len >= 2) {
            if (dw[pos + 1] > 4096u) { str_assign(err, "error: library temp register count out of range\n"); return false; }
            if (dw[pos + 1] > max_tmp) max_tmp = dw[pos + 1];
        } else if (opc == 89 /* DCL_CB */ && len >= 4 && !(tok & 0x80000000u)) {
            uint32_t slot = dw[pos + 2], sz = dw[pos + 3];
            if (slot >= 14u || sz > 4096u) { str_assign(err, "error: library cbuffer declaration out of range\n"); return false; }
            if (sz > 0 && !cb_size_bump(slot, sz)) return fail_oom();
        }
        pos += len;
    }

    static const char kComp[4] = { 'x', 'y', 'z', 'w' };
    auto comp_mask_buf = [](uint8_t mask, char out[8]) {
        size_t k = 0;
        for (int c = 0; c < 4; c++) if (mask & (1u << c)) out[k++] = kComp[c];
        if (!k) { memcpy(out, "xyzw", 5); return; }
        out[k] = '\0';
    };
    auto cols_of = [](UINT c) -> UINT { return (c >= 1 && c <= 4) ? c : 4u; };
    auto slice_buf = [&](UINT first_c, UINT ncols, char out[8]) {
        size_t k = 0;
        for (UINT i = 0; i < ncols && first_c + i < 4u; i++) out[k++] = kComp[first_c + i];
        if (!k) { memcpy(out, "xyzw", 5); return; }
        out[k] = '\0';
    };

    struct DecOp {
        uint32_t type = 0, reg = 0, cb_idx = 0;
        uint8_t num_comp = 0, sel_mode = 0, mask = 0xFu;
        uint32_t swiz = 0xE4u;
        bool neg = false, abs_v = false;
        uint32_t imm[4] = {};
    };
    bool decode_oom = false;
    auto decode_op = [&](uint32_t &p, uint32_t end, DecOp &o) -> bool {
        if (p >= end) return false;
        uint32_t tok = dw[p++];
        o.num_comp = tok & 3u;
        o.sel_mode = (tok >> 2) & 3u;
        if (o.num_comp == 2) {
            if (o.sel_mode == 0) o.mask = (tok >> 4) & 0xFu;
            else if (o.sel_mode == 1) o.swiz = (tok >> 4) & 0xFFu;
            else if (o.sel_mode == 2) { uint32_t c = (tok >> 4) & 3u; o.swiz = c | (c << 2) | (c << 4) | (c << 6); }
        }
        o.type = (tok >> 12) & 0xFFu;
        uint32_t idim = (tok >> 20) & 3u;
        bool ext = (tok & 0x80000000u) != 0;
        while (ext) {
            if (p >= end) return false;
            uint32_t et = dw[p++];
            if ((et & 0x3Fu) == 1u /* MODIFIER */) {
                uint32_t mod = (et >> 6) & 0xFFu;
                o.neg = (mod & 1u) != 0;
                o.abs_v = (mod & 2u) != 0;
            }
            ext = (et & 0x80000000u) != 0;
        }
        if (idim == 0) {
            if (o.type == 4 /* IMM32 */) {
                uint32_t n = (o.num_comp == 1) ? 1u : (o.num_comp == 2) ? 4u : 0u;
                if (n > end - p) return false;
                for (uint32_t k = 0; k < n; k++) o.imm[k] = dw[p++];
                if (n == 1) o.imm[1] = o.imm[2] = o.imm[3] = o.imm[0];
            }
            return true;
        }
        for (uint32_t d = 0; d < idim; d++) {
            uint32_t rep = (tok >> (22 + d * 3)) & 7u;
            if (rep != 0 || p >= end) return false;
            if (d == 0) o.reg = dw[p++];
            else if (d == 1) o.cb_idx = dw[p++];
            else p++;
        }
        if (o.type == 0) { if (o.reg >= 4096u) return false; if (o.reg + 1u > max_tmp) max_tmp = o.reg + 1u; }
        if (o.type == 1) { if (o.reg == UINT32_MAX) return false; if (o.reg + 1u > max_in) max_in = o.reg + 1u; }
        if (o.type == 2) { if (o.reg == UINT32_MAX) return false; if (o.reg + 1u > max_out) max_out = o.reg + 1u; }
        if (o.type == 8) {
            if (o.reg >= 14u || o.cb_idx >= 4096u) return false;
            if (!cb_size_bump(o.reg, o.cb_idx + 1u)) { decode_oom = true; return false; }
        }
        return true;
    };

    auto fmt_src = [&](const DecOp &o, uint8_t need_mask, char out[160]) {
        char base[128];
        if (o.type == 4 /* IMM32 */) {
            snprintf(base, sizeof base, "float4(asfloat(0x%08Xu), asfloat(0x%08Xu), asfloat(0x%08Xu), asfloat(0x%08Xu))",
                     o.imm[0], o.imm[1], o.imm[2], o.imm[3]);
        } else if (o.type == 0) {
            snprintf(base, sizeof base, "_r[%u]", o.reg);
        } else if (o.type == 1) {
            snprintf(base, sizeof base, "_v[%u]", o.reg);
        } else if (o.type == 2) {
            snprintf(base, sizeof base, "_o[%u]", o.reg);
        } else if (o.type == 8) {
            snprintf(base, sizeof base, "_tt_cb%u_v[%u]", o.reg, o.cb_idx);
        } else {
            snprintf(base, sizeof base, "float4(0,0,0,0)");
        }
        char sw[8];
        size_t swk = 0;
        for (int c = 0; c < 4; c++) {
            if (need_mask & (1u << c)) {
                uint32_t lane = (o.num_comp == 2 && o.type != 4) ? ((o.swiz >> (2 * c)) & 3u) : (uint32_t)c;
                sw[swk++] = kComp[lane];
            }
        }
        if (!swk) memcpy(sw, "xyzw", 5);
        else sw[swk] = '\0';
        if (o.neg && o.abs_v) snprintf(out, 160, "(-abs(%s.%s))", base, sw);
        else if (o.abs_v) snprintf(out, 160, "abs(%s.%s)", base, sw);
        else if (o.neg) snprintf(out, 160, "(-%s.%s)", base, sw);
        else snprintf(out, 160, "%s.%s", base, sw);
    };

    auto fmt_dst = [&](const DecOp &o, uint8_t &dmask, bool &is_null, bool &ok, char out[32]) {
        dmask = (o.num_comp == 2 && o.sel_mode == 0) ? o.mask : 0xFu;
        is_null = false;
        ok = true;
        out[0] = '\0';
        if (o.type == 13 /* NULL */) { is_null = true; return; }
        char cm[8];
        comp_mask_buf(dmask, cm);
        if (o.type == 0) {
            if (o.reg >= max_tmp) { ok = false; return; }
            snprintf(out, 32, "_r[%u].%s", o.reg, cm);
            return;
        }
        if (o.type == 2) {
            if (o.reg >= max_out) { ok = false; return; }
            snprintf(out, 32, "_o[%u].%s", o.reg, cm);
            return;
        }
        ok = false;
    };

    tt::TryBuf body;
    auto emit_ret = [&]() -> bool {
        char sl[8], tail[64];
        for (size_t i = 0; i < fn->params.size() && i < call.params.size(); i++) {
            if (fn->params[i].desc.Flags & 2u /* OUT */) {
                uint32_t or_ = param_reg(fn->params[i].desc.FirstOutRegister, (uint32_t)i);
                uint32_t oc = fn->params[i].desc.FirstOutComponent;
                UINT nc = cols_of(fn->params[i].desc.Columns);
                slice_buf(oc, nc, sl);
                int tn = snprintf(tail, sizeof tail, " = _o[%u].%s;\n", or_, sl);
                if (!buf_append_cstr(body, "    ") || !buf_append_str(body, call.params[i].second) ||
                    tn < 0 || !body.append(tail, (size_t)tn))
                    return false;
            }
        }
        if (call.has_return) {
            uint32_t rc = fn->has_return ? fn->ret_param.desc.FirstOutComponent : 0u;
            UINT nc = fn->has_return ? cols_of(fn->ret_param.desc.Columns) : 4u;
            slice_buf(rc, nc, sl);
            int tn = snprintf(tail, sizeof tail, "    return _o[%u].%s;\n", ret_reg, sl);
            if (tn < 0 || !body.append(tail, (size_t)tn)) return false;
        } else {
            if (!buf_append_cstr(body, "    return;\n")) return false;
        }
        return true;
    };

    bool saw_ret = false;
    for (uint32_t pos = 2; pos < total_dw; ) {
        uint32_t tok = dw[pos];
        uint32_t opc = tok & 0x7FFu;
        uint32_t len = (opc == 53 && pos + 1 < total_dw) ? dw[pos + 1] : ((tok >> 24) & 0x7Fu);
        if (is_sm4_non_exec_opcode(opc)) { pos += len; continue; }
        uint32_t p = pos + 1u, end = pos + len;
        uint32_t prev = tok;
        while ((prev & 0x80000000u) && p < end) prev = dw[p++];
        bool sat = ((tok >> 13) & 1u) != 0;
        if (opc == 0x3Eu /* RET */) {
            if (!emit_ret()) return fail_oom();
            saw_ret = true;
            pos += len;
            continue;
        }
        DecOp ops[5];
        uint32_t nops = 0;
        while (p < end && nops < 5) {
            if (!decode_op(p, end, ops[nops])) {
                if (decode_oom) return fail_oom();
                return set_err_fn("error: unsupported operand in library function '", "'\n");
            }
            nops++;
        }
        uint8_t dmask = 0xFu;
        bool dst_null = false, dst_ok = true;
        char dst[32] = "";
        if (nops) fmt_dst(ops[0], dmask, dst_null, dst_ok, dst);
        if (nops && !dst_ok)
            return set_err_fn("error: unsupported destination operand in library function '", "'\n");
        char s1[160], s2[160], s3[160], rhs[640];
        rhs[0] = '\0';
        switch (opc) {
        case 0x36 /* MOV */: if (nops >= 2) { fmt_src(ops[1], dmask, s1); snprintf(rhs, sizeof rhs, "%s", s1); } break;
        case 0x00 /* ADD */: if (nops >= 3) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); snprintf(rhs, sizeof rhs, "(%s + %s)", s1, s2); } break;
        case 0x38 /* MUL */: if (nops >= 3) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); snprintf(rhs, sizeof rhs, "(%s * %s)", s1, s2); } break;
        case 0x0E /* DIV */: if (nops >= 3) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); snprintf(rhs, sizeof rhs, "(%s / %s)", s1, s2); } break;
        case 0x32 /* MAD */: if (nops >= 4) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); fmt_src(ops[3], dmask, s3); snprintf(rhs, sizeof rhs, "(%s * %s + %s)", s1, s2, s3); } break;
        case 0x33 /* MIN */: if (nops >= 3) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); snprintf(rhs, sizeof rhs, "min(%s, %s)", s1, s2); } break;
        case 0x34 /* MAX */: if (nops >= 3) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); snprintf(rhs, sizeof rhs, "max(%s, %s)", s1, s2); } break;
        case 0x0F /* DP2 */: if (nops >= 3) { fmt_src(ops[1], 0x3, s1); fmt_src(ops[2], 0x3, s2); snprintf(rhs, sizeof rhs, "dot(%s, %s)", s1, s2); } break;
        case 0x10 /* DP3 */: if (nops >= 3) { fmt_src(ops[1], 0x7, s1); fmt_src(ops[2], 0x7, s2); snprintf(rhs, sizeof rhs, "dot(%s, %s)", s1, s2); } break;
        case 0x11 /* DP4 */: if (nops >= 3) { fmt_src(ops[1], 0xF, s1); fmt_src(ops[2], 0xF, s2); snprintf(rhs, sizeof rhs, "dot(%s, %s)", s1, s2); } break;
        case 0x44 /* RSQ */: if (nops >= 2) { fmt_src(ops[1], dmask, s1); snprintf(rhs, sizeof rhs, "rsqrt(%s)", s1); } break;
        case 0x4B /* SQRT */: if (nops >= 2) { fmt_src(ops[1], dmask, s1); snprintf(rhs, sizeof rhs, "sqrt(%s)", s1); } break;
        case 0x3C /* RCP */: if (nops >= 2) { fmt_src(ops[1], dmask, s1); snprintf(rhs, sizeof rhs, "(1.0 / %s)", s1); } break;
        case 0x1D /* FRC */: if (nops >= 2) { fmt_src(ops[1], dmask, s1); snprintf(rhs, sizeof rhs, "frac(%s)", s1); } break;
        case 0x37 /* MOVC */: if (nops >= 4) { fmt_src(ops[1], dmask, s1); fmt_src(ops[2], dmask, s2); fmt_src(ops[3], dmask, s3); snprintf(rhs, sizeof rhs, "((asuint(%s) != 0u) ? %s : %s)", s1, s2, s3); } break;
        default: {
            char pre[64];
            snprintf(pre, sizeof pre, "error: unsupported SM4/5 opcode 0x%u in library function '", opc);
            return set_err_fn(pre, "'\n");
        }
        }
        if (!dst_null && rhs[0]) {
            if (!buf_append_cstr(body, "    ") || !buf_append_cstr(body, dst) ||
                !buf_append_cstr(body, sat ? " = saturate(" : " = ") || !buf_append_cstr(body, rhs) ||
                !buf_append_cstr(body, sat ? ");\n" : ";\n"))
                return fail_oom();
        }
        pos += len;
    }
    if (!saw_ret && !emit_ret()) return fail_oom();

    tt::TryBuf fn_hlsl;
    if (!buf_append_str(fn_hlsl, call.ret_type) || !buf_append_ch(fn_hlsl, ' ') ||
        !buf_append_str(fn_hlsl, mangled_name) || !buf_append_ch(fn_hlsl, '('))
        return fail_oom();
    for (size_t i = 0; i < call.params.size(); i++) {
        if (i && !buf_append_cstr(fn_hlsl, ", ")) return fail_oom();
        if (i < fn->params.size()) {
            UINT fl = fn->params[i].desc.Flags;
            if ((fl & 3u) == 3u && !buf_append_cstr(fn_hlsl, "inout ")) return fail_oom();
            else if ((fl & 3u) == 2u && !buf_append_cstr(fn_hlsl, "out ")) return fail_oom();
        }
        if (!buf_append_str(fn_hlsl, call.params[i].first) || !buf_append_ch(fn_hlsl, ' ') ||
            !buf_append_str(fn_hlsl, call.params[i].second))
            return fail_oom();
    }
    char decls[256];
    int dn = snprintf(decls, sizeof decls,
                      ")\n{\n"
                      "    float4 _v[%u] = (float4[%u])0;\n"
                      "    float4 _o[%u] = (float4[%u])0;\n"
                      "    float4 _r[%u] = (float4[%u])0;\n",
                      max_in, max_in, max_out, max_out, max_tmp, max_tmp);
    if (dn < 0 || !fn_hlsl.append(decls, (size_t)dn)) return fail_oom();
    for (size_t i = 0; i < call.params.size(); i++) {
        if (i < fn->params.size() && !(fn->params[i].desc.Flags & 1u) && (fn->params[i].desc.Flags & 2u)) continue;
        uint32_t ir = (i < fn->params.size()) ? param_reg(fn->params[i].desc.FirstInRegister, (uint32_t)i) : (uint32_t)i;
        uint32_t ic = (i < fn->params.size()) ? fn->params[i].desc.FirstInComponent : 0u;
        UINT nc = (i < fn->params.size()) ? cols_of(fn->params[i].desc.Columns) : 4u;
        char sl[8], pfx[64];
        slice_buf(ic, nc, sl);
        int pn = snprintf(pfx, sizeof pfx, "    _v[%u].%s = ", ir, sl);
        if (pn < 0 || !fn_hlsl.append(pfx, (size_t)pn) || !buf_append_str(fn_hlsl, call.params[i].second) ||
            !buf_append_cstr(fn_hlsl, ";\n"))
            return fail_oom();
    }
    if (!fn_hlsl.append(body.data(), body.size()) || !buf_append_cstr(fn_hlsl, "}\n"))
        return fail_oom();
    if (!str_append(out_hlsl, fn_hlsl.data(), fn_hlsl.size()))
        return fail_oom();
    return true;
}

/* ============================================================================
 * 5. D3DCreateLinker / ID3D11Linker
 * ============================================================================ */
int target_shader_stage(const char *target)
{
    if (!target || strlen(target) < 6) return -1;
    /* Returns D3D11_SHVER_* (0=PS, 1=VS, 2=GS, 3=HS, 4=DS, 5=CS), or -1 if invalid */
    int stage = -1;
    if (target[0] == 'p' && target[1] == 's' && target[2] == '_') stage = 0;
    else if (target[0] == 'v' && target[1] == 's' && target[2] == '_') stage = 1;
    else if (target[0] == 'g' && target[1] == 's' && target[2] == '_') stage = 2;
    else if (target[0] == 'h' && target[1] == 's' && target[2] == '_') stage = 3;
    else if (target[0] == 'd' && target[1] == 's' && target[2] == '_') stage = 4;
    else if (target[0] == 'c' && target[1] == 's' && target[2] == '_') stage = 5;
    else return -1;
    const char *v = target + 3;
    if (!strcmp(v, "4_0") || !strcmp(v, "4_1") || !strcmp(v, "5_0") ||
        !strcmp(v, "4_0_level_9_1") || !strcmp(v, "4_0_level_9_3"))
        return stage;
    return -1;
}

struct Linker final : tt::Com<Linker, ID3D11Linker_> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::ComPtr<ModuleInstance>> libs;
    std::vector<LinkClipPlane> clip_planes;
    ~Linker() { pthread_mutex_destroy(&lock); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11Linker_ }); }

    HRESULT WINAPI UseLibrary(ID3D11ModuleInstance_ *instance) override
    {
        auto mi = ModuleInstance::acquire(instance);
        if (!mi) return E_INVALIDARG;
        tt::SysvScopedLock lk(lock);
        if (!tt::try_vec_grow(libs, libs.size() + 1u)) return E_OUTOFMEMORY;
        libs.push_back(std::move(mi));
        return S_OK;
    }
    HRESULT WINAPI AddClipPlaneFromCBuffer(UINT slot, UINT entry) override
    {
        if (slot >= 14 || entry >= 4096) return E_INVALIDARG;
        tt::SysvScopedLock lk(lock);
        if (clip_planes.size() >= 6) return E_INVALIDARG;
        if (!tt::try_vec_grow(clip_planes, clip_planes.size() + 1u)) return E_OUTOFMEMORY;
        clip_planes.push_back({ slot, entry });
        return S_OK;
    }
    HRESULT WINAPI Link(ID3D11ModuleInstance_ *entry_inst, const char *entry_name, const char *target_name,
                        UINT flags, ID3DBlob_ **shader, ID3DBlob_ **messages) override
    {
        if (shader && !tt_probe_out_ptr((void **)shader)) return E_INVALIDARG;
        if (messages && !tt_probe_out_ptr((void **)messages)) return E_INVALIDARG;
        GuestCStr entry_copy, target_copy;
        if (!entry_inst || !shader ||
            !entry_name || !read_guest_cstr_buf(entry_name, entry_copy) || entry_copy.empty() ||
            !target_name || !read_guest_cstr_buf(target_name, target_copy) || target_copy.empty())
            return E_INVALIDARG;
        entry_name = entry_copy.c_str();
        target_name = target_copy.c_str();

        ID3DBlob_ *loc_shader = nullptr;
        ID3DBlob_ *loc_msg = nullptr;
        auto set_msg = [&](const char *s, size_t n) {
            if (!messages) return;
            if (loc_msg) { loc_msg->Release(); loc_msg = nullptr; }
            new_blob(s, n, &loc_msg);
        };
        auto finish = [&](HRESULT hr) -> HRESULT {
            if (hr != S_OK && loc_shader) { loc_shader->Release(); loc_shader = nullptr; }
            if (loc_shader && !tt_probe_poke_copy(shader, &loc_shader, sizeof(loc_shader))) {
                loc_shader->Release();
                if (loc_msg) loc_msg->Release();
                return E_INVALIDARG;
            }
            if (messages && loc_msg && !tt_probe_poke_copy(messages, &loc_msg, sizeof(loc_msg))) {
                loc_msg->Release();
                if (loc_shader) {
                    ID3DBlob_ *z = nullptr;
                    tt_probe_poke_copy(shader, &z, sizeof(z));
                    loc_shader->Release();
                }
                return E_INVALIDARG;
            }
            return hr;
        };

        int want_stage = target_shader_stage(target_name);
        if (want_stage < 0) {
            tt::TryBuf err;
            if (buf_append_cstr(err, "error: unsupported target profile '") &&
                buf_append_cstr(err, target_name) && buf_append_cstr(err, "'\n") && err.append("", 1))
                set_msg(err.data(), err.size());
            return finish(E_INVALIDARG);
        }

        auto mi = ModuleInstance::acquire(entry_inst);
        if (!mi) {
            const char *e = "error: unrecognized ID3D11ModuleInstance\n";
            set_msg(e, strlen(e) + 1);
            return finish(E_INVALIDARG);
        }

        std::vector<LinkClipPlane> cps;
        std::vector<tt::ComPtr<ModuleInstance>> cur_libs;
        {
            tt::SysvScopedLock lk(lock);
            if (!tt::try_vec_grow(cps, clip_planes.size()) || !tt::try_vec_grow(cur_libs, libs.size()))
                return finish(E_OUTOFMEMORY);
            cps.assign(clip_planes.begin(), clip_planes.end());
            cur_libs.assign(libs.begin(), libs.end());
        }

        SlotBindings binds;
        if (!mi->try_snapshot_bindings(binds)) return finish(E_OUTOFMEMORY);
        bool has_rebinds = !binds.empty();

        if (mi->is_flg) {
            std::string ext_funcs_hlsl;
            std::unordered_map<UINT, UINT> slot_max_entry;
            if (mi->flg_has_calls) {
                std::unordered_set<std::string> emitted;
                for (const auto &call : mi->flg_calls) {
                    std::string mangled;
                    if (!call.ns.empty()) {
                        if (!str_append(mangled, call.ns) || !str_append_ch(mangled, '_') ||
                            !str_append(mangled, call.func_name))
                            return finish(E_OUTOFMEMORY);
                    } else if (!str_assign(mangled, call.func_name)) {
                        return finish(E_OUTOFMEMORY);
                    }
                    if (emitted.count(mangled)) continue;
                    if (!tt::try_hash_insert_probe(emitted, mangled.size() + 1u))
                        return finish(E_OUTOFMEMORY);
                    emitted.insert(mangled);
                    const parsed_func *matched_fn = nullptr;
                    ModuleInstance *matched_lib = nullptr;
                    for (const auto &lib : cur_libs) {
                        if (!lib || lib->ns != call.ns) continue;
                        if (lib->mod && lib->mod->is_library) {
                            for (const auto &fn : lib->mod->lib_funcs) {
                                if (fn.name == call.func_name) { matched_fn = &fn; matched_lib = lib.get(); break; }
                            }
                            if (matched_fn) break;
                        }
                    }
                    if (!matched_fn || !matched_lib) {
                        tt::TryBuf err;
                        if (buf_append_cstr(err, "error: unresolved external function '") &&
                            buf_append_str(err, mangled) &&
                            buf_append_cstr(err, "' (not registered via UseLibrary)\n") && err.append("", 1))
                            set_msg(err.data(), err.size());
                        return finish(E_FAIL);
                    }
                    std::string terr;
                    SlotBindings lbinds;
                    if (!matched_lib->try_snapshot_bindings(lbinds)) return finish(E_OUTOFMEMORY);
                    bool t_oom = false;
                    if (!translate_shex_to_hlsl_func(mangled, call, matched_fn, lbinds, slot_max_entry, ext_funcs_hlsl, terr, &t_oom)) {
                        if (!terr.empty()) set_msg(terr.c_str(), terr.size() + 1);
                        return finish(t_oom ? E_OUTOFMEMORY : E_FAIL);
                    }
                }
            }
            std::string clip_cbs, clip_fields, clip_stmts;
            if (!cps.empty()) {
                if (want_stage != 1 /* VS */ || !mi->flg_has_out || mi->flg_pos_field.empty()) {
                    const char *e = "error: AddClipPlaneFromCBuffer requires a vertex shader with an SV_Position output\n";
                    set_msg(e, strlen(e) + 1);
                    return finish(E_FAIL);
                }
                for (const auto &cp : cps) {
                    auto it = slot_max_entry.find(cp.slot);
                    if (it == slot_max_entry.end()) {
                        if (!tt::try_hash_insert_probe(slot_max_entry)) return finish(E_OUTOFMEMORY);
                        slot_max_entry.emplace(cp.slot, cp.entry + 1u);
                    } else if (cp.entry + 1u > it->second) {
                        it->second = cp.entry + 1u;
                    }
                }
                size_t nc = cps.size();
                if (nc == 1) {
                    if (!str_append(clip_fields, "    float _tt_clip0 : SV_ClipDistance0;\n")) return finish(E_OUTOFMEMORY);
                } else if (nc <= 4) {
                    char fl[64];
                    snprintf(fl, sizeof fl, "    float%zu _tt_clip0 : SV_ClipDistance0;\n", nc);
                    if (!str_append(clip_fields, fl)) return finish(E_OUTOFMEMORY);
                } else {
                    if (!str_append(clip_fields, "    float4 _tt_clip0 : SV_ClipDistance0;\n") ||
                        !str_append(clip_fields, nc == 5 ? "    float _tt_clip1 : SV_ClipDistance1;\n"
                                                         : "    float2 _tt_clip1 : SV_ClipDistance1;\n"))
                        return finish(E_OUTOFMEMORY);
                }
                static const char comps[4] = { 'x', 'y', 'z', 'w' };
                for (size_t k = 0; k < nc; k++) {
                    char lhs[32], rhs[128];
                    if (k < 4) {
                        if (nc == 1) snprintf(lhs, sizeof lhs, "_out._tt_clip0");
                        else snprintf(lhs, sizeof lhs, "_out._tt_clip0.%c", comps[k]);
                    } else {
                        if (nc == 5) snprintf(lhs, sizeof lhs, "_out._tt_clip1");
                        else snprintf(lhs, sizeof lhs, "_out._tt_clip1.%c", comps[k - 4]);
                    }
                    snprintf(rhs, sizeof rhs, "_tt_cb%u_v[%u]", cps[k].slot, cps[k].entry);
                    if (!str_append(clip_stmts, "    ") || !str_append(clip_stmts, lhs) ||
                        !str_append(clip_stmts, " = dot(_out.") || !str_append(clip_stmts, mi->flg_pos_field) ||
                        !str_append(clip_stmts, ", ") || !str_append(clip_stmts, rhs) ||
                        !str_append(clip_stmts, ");\n"))
                        return finish(E_OUTOFMEMORY);
                }
            }
            for (const auto &kv : slot_max_entry) {
                char cb_line[160];
                snprintf(cb_line, sizeof cb_line,
                         "cbuffer _tt_cb%u : register(b%u) { float4 _tt_cb%u_v[%u]; };\n",
                         kv.first, kv.first, kv.first, kv.second);
                if (!str_append(clip_cbs, cb_line)) return finish(E_OUTOFMEMORY);
            }

            /* Substitute placeholders in single O(N) passes and compile via vkd3d HLSL compiler */
            std::string hlsl;
            if (!tt::try_str_reserve(hlsl, mi->flg_hlsl_body.size())) return finish(E_OUTOFMEMORY);
            hlsl.assign(mi->flg_hlsl_body);
            auto replace_all = [&](const std::string &ph, const std::string &val) -> bool {
                if (ph.empty()) return true;
                size_t p = hlsl.find(ph);
                if (p == std::string::npos) return true;
                std::string out;
                if (!tt::try_str_reserve(out, hlsl.size())) return false;
                size_t cur = 0;
                while (p != std::string::npos) {
                    size_t seg = p - cur, need = 0;
                    if (!tt::checked_add(out.size(), seg, &need) ||
                        !tt::checked_add(need, val.size(), &need) ||
                        !tt::try_str_reserve(out, need))
                        return false;
                    out.append(hlsl, cur, seg);
                    out.append(val);
                    cur = p + ph.size();
                    p = hlsl.find(ph, cur);
                }
                size_t tail = hlsl.size() - cur, need = 0;
                if (!tt::checked_add(out.size(), tail, &need) || !tt::try_str_reserve(out, need))
                    return false;
                out.append(hlsl, cur, tail);
                hlsl.swap(out);
                return true;
            };
            if (!replace_all("%ENTRY%", entry_name) ||
                !replace_all("/*%CLIP_CBUFFERS%*/\n", clip_cbs) ||
                !replace_all("/*%EXT_FUNCS%*/\n", ext_funcs_hlsl) ||
                !replace_all("/*%CLIP_OUT_FIELDS%*/\n", clip_fields) ||
                !replace_all("/*%CLIP_STMTS%*/\n", clip_stmts))
                return finish(E_OUTOFMEMORY);

            ID3DBlob_ *compiled = nullptr;
            HRESULT hr = compile_hlsl47(hlsl.data(), hlsl.size(), "flg.hlsl", nullptr, nullptr, entry_name, target_name,
                                        flags, has_rebinds ? &compiled : &loc_shader, messages ? &loc_msg : nullptr);
            if (hr == (HRESULT)0x8007007E && messages && !loc_msg) {
                const char *e = "error: vkd3d shader compiler unavailable for linking FLG module\n";
                set_msg(e, strlen(e) + 1);
            }
            if (hr != S_OK || !has_rebinds) {
                if (compiled) compiled->Release();
                return finish(hr);
            }
            hr = patch_dxbc_bindings(compiled->GetBufferPointer(), compiled->GetBufferSize(), binds, &loc_shader,
                                     messages ? &loc_msg : nullptr);
            compiled->Release();
            return finish(hr);
        }

        if (!cps.empty() && want_stage != 1 /* VS */) {
            const char *e = "error: AddClipPlaneFromCBuffer is only supported for vertex shaders\n";
            set_msg(e, strlen(e) + 1);
            return finish(E_NOTIMPL);
        }

        if (!mi->mod || mi->mod->dxbc.size() == 0) {
            const char *e = "error: empty module\n";
            set_msg(e, strlen(e) + 1);
            return finish(E_FAIL);
        }
        if (!mi->mod->is_library) {
            const char *e = "error: entry module must be a shader library\n";
            set_msg(e, strlen(e) + 1);
            return finish(E_FAIL);
        }

        /* Select the matching LIBF function from the library module */
        const parsed_func *found = nullptr;
        for (const auto &fn : mi->mod->lib_funcs) {
            if (fn.name == entry_name) { found = &fn; break; }
        }
        if (!found || found->dxbc_bytes.size() == 0) {
            tt::TryBuf err;
            if (buf_append_cstr(err, "error: entry point '") && buf_append_cstr(err, entry_name) &&
                buf_append_cstr(err, "' not found in library module\n") && err.append("", 1))
                set_msg(err.data(), err.size());
            return finish(E_FAIL);
        }
        const unsigned char *src_bytes = (const unsigned char *)found->dxbc_bytes.data();
        size_t src_len = found->dxbc_bytes.size();

        std::vector<dxbc_chunk> cs;
        if (!parse_dxbc(src_bytes, src_len, cs)) {
            const char *e = "error: invalid DXBC in module\n";
            set_msg(e, strlen(e) + 1);
            return finish(E_FAIL);
        }

        /* Verify shader stage compatibility when SHDR/SHEX is present */
        for (const auto &c : cs) {
            if ((c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) && c.size >= 4) {
                int sh_stage = (int)((rd32(c.data) >> 16) & 0xFFFFu);
                if (sh_stage <= 5 && sh_stage != want_stage) {
                    tt::TryBuf err;
                    if (buf_append_cstr(err, "error: module shader stage does not match target '") &&
                        buf_append_cstr(err, target_name) && buf_append_cstr(err, "'\n") && err.append("", 1))
                        set_msg(err.data(), err.size());
                    return finish(E_FAIL);
                }
            }
        }

        if (!cps.empty()) {
            if (has_rebinds) {
                ID3DBlob_ *rebound = nullptr;
                HRESULT hr = patch_dxbc_bindings(src_bytes, src_len, binds, &rebound, messages ? &loc_msg : nullptr);
                if (hr != S_OK || !rebound) {
                    if (rebound) rebound->Release();
                    return finish(hr);
                }
                std::vector<dxbc_chunk> cs2;
                bool ok = parse_dxbc((const unsigned char *)rebound->GetBufferPointer(), rebound->GetBufferSize(), cs2) &&
                          patch_dxbc_clip_planes(cs2, cps, &loc_shader, messages ? &loc_msg : nullptr);
                rebound->Release();
                return finish(ok ? S_OK : E_FAIL);
            }
            return finish(patch_dxbc_clip_planes(cs, cps, &loc_shader, messages ? &loc_msg : nullptr) ? S_OK : E_FAIL);
        }

        if (!has_rebinds) return finish(new_blob(src_bytes, src_len, &loc_shader));

        /* Rebuild DXBC with patched RDEF and SHDR/SHEX chunks and freshly computed MD5 checksum */
        return finish(patch_dxbc_bindings(src_bytes, src_len, binds, &loc_shader, messages ? &loc_msg : nullptr));
    }
};

/* ============================================================================
 * 6. D3DCreateFunctionLinkingGraph / ID3D11FunctionLinkingGraph / ID3D11LinkingNode
 * ============================================================================ */
struct FlgParam {
    std::string name, semantic;
    UINT type = 0, var_class = 0, rows = 0, cols = 0, interp = 0, flags = 0;
};

enum class FlgNodeKind { Input, Output, Call };
struct FlgNodeData {
    uint32_t graph_id = 0;
    UINT node_id = 0;
    FlgNodeKind kind = FlgNodeKind::Input;
    FallibleArr<FlgParam> params; /* Input/Output parameters or Call prototype parameters */
    bool has_sig = false;         /* true if Call signature came from a library module */
    bool has_return = true;
    FlgParam ret_param{};
    std::string ns, func_name;
    tt::ComBox<ID3D11Module_> module;
};

struct LinkingNode final : tt::LiveCom<LinkingNode, ID3D11LinkingNode_> {
    std::shared_ptr<FlgNodeData> data;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID3D11LinkingNode_ });
    }
};

struct FlgEdge {
    std::shared_ptr<FlgNodeData> src, dst;
    INT src_idx = 0, dst_idx = 0;
    std::string src_swizzle, dst_swizzle;
};

bool valid_swizzle(const char *sw, bool is_dst)
{
    if (!sw) return true;
    size_t len = strlen(sw);
    if (len == 0 || len > 4) return false;
    bool xyzw = false, rgba = false;
    unsigned seen = 0;
    for (size_t i = 0; i < len; i++) {
        char c = sw[i];
        unsigned bit = 0;
        if (c == 'x' || c == 'y' || c == 'z' || c == 'w') {
            xyzw = true;
            bit = (c == 'x') ? 1 : (c == 'y') ? 2 : (c == 'z') ? 4 : 8;
        } else if (c == 'r' || c == 'g' || c == 'b' || c == 'a') {
            rgba = true;
            bit = (c == 'r') ? 1 : (c == 'g') ? 2 : (c == 'b') ? 4 : 8;
        } else return false;
        if (is_dst && (seen & bit)) return false;
        seen |= bit;
    }
    return !(xyzw && rgba);
}

std::string hlsl_type_name(const FlgParam &p)
{
    const char *base = "float";
    switch (p.type) {
    case 1: base = "bool"; break;
    case 2: base = "int"; break;
    case 3: base = "float"; break;
    case 19: base = "uint"; break;
    case 39: base = "double"; break;
    case 52: base = "min8float"; break;
    case 53: base = "min10float"; break;
    case 54: base = "min16float"; break;
    case 55: base = "min12int"; break;
    case 56: base = "min16int"; break;
    case 57: base = "min16uint"; break;
    default: base = "float"; break;
    }
    UINT r = p.rows ? p.rows : 1, c = p.cols ? p.cols : 1;
    char buf[64];
    if (p.var_class == 0 /* SCALAR */ || (r == 1 && c == 1)) return base;
    if (p.var_class == 1 /* VECTOR */ || r == 1) {
        snprintf(buf, sizeof buf, "%s%u", base, std::min(c, 4u));
        return buf;
    }
    snprintf(buf, sizeof buf, "%s%ux%u", base, std::min(r, 4u), std::min(c, 4u));
    return buf;
}

const char *hlsl_interp_prefix(UINT mode)
{
    switch (mode) {
    case 1: return "nointerpolation ";
    case 2: return "linear ";
    case 3: return "linear centroid ";
    case 4: return "noperspective ";
    case 5: return "noperspective centroid ";
    case 6: return "linear sample ";
    case 7: return "noperspective sample ";
    default: return "";
    }
}

uint32_t next_graph_id()
{
    static uint32_t seq = 0;
    return __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
}

struct FunctionLinkingGraph final : tt::Com<FunctionLinkingGraph, ID3D11FunctionLinkingGraph_> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t id = next_graph_id();
    UINT next_node_id = 1;
    std::shared_ptr<FlgNodeData> input_node, output_node;
    std::vector<std::shared_ptr<FlgNodeData>> call_nodes;
    std::vector<FlgEdge> edges;
    std::string last_error;
    ~FunctionLinkingGraph() { pthread_mutex_destroy(&lock); }

    HRESULT fail_locked(HRESULT hr, const char *msg) { str_assign(last_error, msg ? msg : ""); return hr; }
    HRESULT fail(HRESULT hr, const char *msg) { tt::SysvScopedLock lk(lock); return fail_locked(hr, msg); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11FunctionLinkingGraph_ }); }

    HRESULT set_sig(const D3D11_PARAMETER_DESC_ *descs, UINT count, FlgNodeKind kind, ID3D11LinkingNode_ **out_node)
    {
        if (!tt_probe_out_ptr((void **)out_node)) return fail(E_INVALIDARG, "error: output node pointer is NULL\n");
        if (count > 0 && !descs) return fail(E_INVALIDARG, "error: parameter descriptor array is NULL\n");
        size_t dbytes = 0;
        if (count > 0 && !tt::checked_mul((size_t)count, sizeof(D3D11_PARAMETER_DESC_), &dbytes))
            return fail(E_OUTOFMEMORY, "error: out of memory\n");
        if (count > 0 && !tt_mem_readable(descs, dbytes))
            return fail(E_INVALIDARG, "error: unreadable parameter descriptor array\n");

        tt::guest_array<D3D11_PARAMETER_DESC_, 16> local_descs(count);
        if (count > 0 && !local_descs.p)
            return fail(E_OUTOFMEMORY, "error: out of memory\n");
        if (count > 0 && !local_descs.read(descs, count))
            return fail(E_INVALIDARG, "error: unreadable parameter descriptor array\n");

        FallibleArr<FlgParam> params;
        if (!params.alloc(count))
            return fail(E_OUTOFMEMORY, "error: out of memory\n");
        for (UINT i = 0; i < count; i++) {
            const D3D11_PARAMETER_DESC_ &d = local_descs.p[i];
            FlgParam &fp = params[i];
            std::string name_s, sem_s;
            if (d.Name && !read_guest_str_unbounded(d.Name, name_s))
                return fail(E_INVALIDARG, "error: unreadable parameter name\n");
            if (d.SemanticName && !read_guest_str_unbounded(d.SemanticName, sem_s))
                return fail(E_INVALIDARG, "error: unreadable parameter semantic name\n");
            if (!name_s.empty()) fp.name = std::move(name_s);
            else { char nb[32]; snprintf(nb, sizeof nb, "%s%u", kind == FlgNodeKind::Input ? "in_" : "out_", i); fp.name = nb; }
            if (!sem_s.empty()) fp.semantic = std::move(sem_s);
            fp.type = d.Type;
            fp.var_class = d.Class;
            fp.rows = d.Rows;
            fp.cols = d.Columns;
            fp.interp = d.InterpolationMode;
            fp.flags = d.Flags;
        }

        auto nd = tt::try_make_shared<FlgNodeData>();
        if (!nd) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        nd->graph_id = id;
        nd->kind = kind;
        nd->params = std::move(params);

        auto *node = new (std::nothrow) LinkingNode();
        if (!node) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        node->data = nd;
        if (!node->publish()) {
            node->Release();
            return fail(E_OUTOFMEMORY, "error: out of memory\n");
        }
        bool dup = false;
        {
            tt::SysvScopedLock lk(lock);
            if ((kind == FlgNodeKind::Input && input_node) || (kind == FlgNodeKind::Output && output_node)) {
                dup = true;
            } else {
                nd->node_id = next_node_id++;
                if (kind == FlgNodeKind::Input) input_node = nd;
                else output_node = nd;
                last_error.clear();
            }
        }
        if (dup) {
            node->Release();
            return fail(E_FAIL, "error: signature already set on function linking graph\n");
        }
        ID3D11LinkingNode_ *out_iface = static_cast<ID3D11LinkingNode_ *>(node);
        if (!tt_probe_poke_copy(out_node, &out_iface, sizeof out_iface)) {
            {
                tt::SysvScopedLock lk(lock);
                if (kind == FlgNodeKind::Input && input_node == nd) input_node.reset();
                else if (kind == FlgNodeKind::Output && output_node == nd) output_node.reset();
            }
            nd.reset();
            node->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI SetInputSignature(const D3D11_PARAMETER_DESC_ *descs, UINT count, ID3D11LinkingNode_ **node) override
    { return set_sig(descs, count, FlgNodeKind::Input, node); }

    HRESULT WINAPI SetOutputSignature(const D3D11_PARAMETER_DESC_ *descs, UINT count, ID3D11LinkingNode_ **node) override
    { return set_sig(descs, count, FlgNodeKind::Output, node); }

    HRESULT WINAPI CallFunction(const char *ns, ID3D11Module_ *mod, const char *fn_name, ID3D11LinkingNode_ **out_node) override
    {
        if (!out_node || !tt_mem_writable(out_node, sizeof(*out_node)) || !tt_poke_zero(out_node, sizeof(*out_node)))
            return fail(E_INVALIDARG, "error: output call node pointer is NULL\n");
        size_t fn_len = 0, ns_len = 0;
        if (!mod || !fn_name || !tt_peek_len(fn_name, &fn_len) || !fn_len)
            return fail(E_INVALIDARG, "error: invalid module or function name\n");
        if (ns && !tt_peek_len(ns, &ns_len))
            return fail(E_INVALIDARG, "error: invalid namespace\n");
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        auto mod_box = tt::ComBox<ID3D11Module_>::retain(mod);
        if (!mod_box) return fail(E_INVALIDARG, "error: invalid module interface\n");

        std::string ns_copy, fn_copy;
        if (!read_guest_str_unbounded(fn_name, fn_copy) || fn_copy.empty())
            return fail(E_INVALIDARG, "error: invalid module or function name\n");
        if (ns && !read_guest_str_unbounded(ns, ns_copy))
            return fail(E_INVALIDARG, "error: invalid namespace\n");

        auto nd = tt::try_make_shared<FlgNodeData>();
        if (!nd) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        nd->graph_id = id;
        nd->kind = FlgNodeKind::Call;
        nd->ns = std::move(ns_copy);
        nd->func_name = std::move(fn_copy);
        nd->module = std::move(mod_box);

        /* If the module is one of ours with library reflection data, inspect the function signature */
        if (auto m = Module::acquire(mod)) {
            bool is_lib = (m->data && m->data->is_library);
            bool found_fn = false;
            if (is_lib) {
                for (const auto &f : m->data->lib_funcs) {
                    if (f.name == nd->func_name) {
                        found_fn = true;
                        nd->has_sig = true;
                        nd->has_return = f.has_return;
                        if (f.has_return) {
                            nd->ret_param.name = f.ret_param.name;
                            nd->ret_param.semantic = f.ret_param.semantic;
                            nd->ret_param.type = f.ret_param.desc.Type;
                            nd->ret_param.var_class = f.ret_param.desc.Class;
                            nd->ret_param.rows = f.ret_param.desc.Rows;
                            nd->ret_param.cols = f.ret_param.desc.Columns;
                            nd->ret_param.interp = f.ret_param.desc.InterpolationMode;
                            nd->ret_param.flags = f.ret_param.desc.Flags;
                        }
                        if (!nd->params.alloc(f.params.size()))
                            return fail(E_OUTOFMEMORY, "error: out of memory\n");
                        for (size_t pi = 0; pi < f.params.size(); pi++) {
                            const auto &p = f.params[pi];
                            FlgParam &fp = nd->params[pi];
                            fp.name = p.name; fp.semantic = p.semantic;
                            fp.type = p.desc.Type; fp.var_class = p.desc.Class;
                            fp.rows = p.desc.Rows; fp.cols = p.desc.Columns;
                            fp.interp = p.desc.InterpolationMode; fp.flags = p.desc.Flags;
                        }
                        break;
                    }
                }
            }
            if (is_lib && !found_fn)
                return fail(E_FAIL, "error: function not found in library module\n");
        }

        auto *node = new (std::nothrow) LinkingNode();
        if (!node) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        node->data = nd;
        bool pushed = false;
        {
            tt::SysvScopedLock lk(lock);
            if (tt::try_vec_grow(call_nodes, call_nodes.size() + 1u)) {
                nd->node_id = next_node_id++;
                call_nodes.push_back(nd);
                last_error.clear();
                pushed = true;
            }
        }
        if (!pushed) {
            delete node;
            return fail(E_OUTOFMEMORY, "error: out of memory\n");
        }
        node->publish();
        ID3D11LinkingNode_ *out_iface = static_cast<ID3D11LinkingNode_ *>(node);
        if (!tt_poke(out_node, out_iface)) {
            {
                tt::SysvScopedLock lk(lock);
                auto it = std::find(call_nodes.begin(), call_nodes.end(), nd);
                if (it != call_nodes.end()) call_nodes.erase(it);
            }
            nd.reset();
            node->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI PassValue(ID3D11LinkingNode_ *src, INT src_idx, ID3D11LinkingNode_ *dst, INT dst_idx) override
    { return PassValueWithSwizzle(src, src_idx, nullptr, dst, dst_idx, nullptr); }

    HRESULT WINAPI PassValueWithSwizzle(ID3D11LinkingNode_ *src, INT src_idx, const char *src_sw,
                                        ID3D11LinkingNode_ *dst, INT dst_idx, const char *dst_sw) override
    {
        if (!src || !dst) return fail(E_INVALIDARG, "error: NULL linking node\n");
        GuestCStr src_sw_s, dst_sw_s;
        if (src_sw && !read_guest_cstr_buf(src_sw, src_sw_s))
            return fail(E_INVALIDARG, "error: unreadable source swizzle\n");
        if (dst_sw && !read_guest_cstr_buf(dst_sw, dst_sw_s))
            return fail(E_INVALIDARG, "error: unreadable destination swizzle\n");
        auto sn = LinkingNode::acquire(src);
        auto dn = LinkingNode::acquire(dst);
        if (!sn || !dn) return fail(E_INVALIDARG, "error: foreign linking node\n");
        auto sdata = sn->data, ddata = dn->data;

        if (!sdata || !ddata || sdata->graph_id != id || ddata->graph_id != id)
            return fail(E_INVALIDARG, "error: linking node does not belong to this graph\n");
        if (sdata == ddata) return fail(E_FAIL, "error: cannot pass value from a node to itself\n");
        if (sdata->kind == FlgNodeKind::Output) return fail(E_FAIL, "error: cannot pass value from output node\n");
        if (ddata->kind == FlgNodeKind::Input) return fail(E_FAIL, "error: cannot pass value to input node\n");
        if (sdata->kind == FlgNodeKind::Call && ddata->kind == FlgNodeKind::Call && sdata->node_id >= ddata->node_id)
            return fail(E_FAIL, "error: backward or cyclic call node edge\n");
        if (sdata->kind == FlgNodeKind::Input && (src_idx < 0 || (size_t)src_idx >= sdata->params.size()))
            return fail(E_INVALIDARG, "error: input parameter index out of range\n");
        if (ddata->kind == FlgNodeKind::Output && (dst_idx < 0 || (size_t)dst_idx >= ddata->params.size()))
            return fail(E_INVALIDARG, "error: output parameter index out of range\n");
        if (sdata->kind == FlgNodeKind::Call) {
            if (src_idx == -1) {
                if (!sdata->has_return) return fail(E_INVALIDARG, "error: called function has no return value\n");
            } else if (src_idx < -1) {
                return fail(E_INVALIDARG, "error: invalid source call parameter index\n");
            } else if (sdata->has_sig ? ((size_t)src_idx >= sdata->params.size()) : (src_idx >= 128)) {
                return fail(E_INVALIDARG, "error: source call parameter index out of range\n");
            }
        }
        if (ddata->kind == FlgNodeKind::Call) {
            if (dst_idx < 0 || (ddata->has_sig ? ((size_t)dst_idx >= ddata->params.size()) : (dst_idx >= 128)))
                return fail(E_INVALIDARG, "error: destination call parameter index out of range\n");
        }
        if ((src_sw && !valid_swizzle(src_sw_s.c_str(), false)) || (dst_sw && !valid_swizzle(dst_sw_s.c_str(), true)))
            return fail(E_INVALIDARG, "error: invalid swizzle specification\n");

        std::string src_sw_str, dst_sw_str;
        if (src_sw) {
            size_t sl = strlen(src_sw_s.c_str());
            if (!tt::try_str_reserve(src_sw_str, sl)) return fail(E_OUTOFMEMORY, "error: out of memory\n");
            src_sw_str.assign(src_sw_s.c_str(), sl);
        }
        if (dst_sw) {
            size_t dl = strlen(dst_sw_s.c_str());
            if (!tt::try_str_reserve(dst_sw_str, dl)) return fail(E_OUTOFMEMORY, "error: out of memory\n");
            dst_sw_str.assign(dst_sw_s.c_str(), dl);
        }
        bool pushed = false;
        {
            tt::SysvScopedLock lk(lock);
            if (tt::try_vec_grow(edges, edges.size() + 1u)) {
                edges.push_back({ std::move(sdata), std::move(ddata), src_idx, dst_idx,
                                  std::move(src_sw_str), std::move(dst_sw_str) });
                last_error.clear();
                pushed = true;
            }
        }
        if (!pushed) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        return S_OK;
    }

    HRESULT WINAPI GetLastError(ID3DBlob_ **error) override
    {
        if (!error || !tt_mem_writable(error, sizeof(*error)) || !tt_poke_zero(error, sizeof(*error))) return E_INVALIDARG;
        std::string err_copy;
        {
            tt::SysvScopedLock lk(lock);
            if (!tt::try_str_reserve(err_copy, last_error.size())) return E_OUTOFMEMORY;
            err_copy = last_error;
        }
        if (err_copy.empty()) return S_OK;
        return new_blob(err_copy.c_str(), err_copy.size() + 1, error);
    }

    bool build_hlsl(const char *entry_placeholder, bool for_linker, std::string &hlsl, bool *out_oom = nullptr)
    {
        if (out_oom) *out_oom = false;
        if (!input_node || !output_node) {
            str_assign(last_error, "error: both input and output signatures must be set before generating HLSL\n");
            return false;
        }
        auto fail_oom = [&]() -> bool {
            if (out_oom) *out_oom = true;
            str_assign(last_error, "error: out of memory\n");
            return false;
        };
        tt::TryBuf b;
        if (!buf_append_cstr(b, "// Generated by ID3D11FunctionLinkingGraph\n")) return fail_oom();

        auto call_ret_type = [](const FlgNodeData &cn) -> std::string {
            if (!cn.has_return) return "void";
            if (cn.has_sig) return hlsl_type_name(cn.ret_param);
            return "float4";
        };

        if (for_linker) {
            if (!buf_append_cstr(b, "/*%CLIP_CBUFFERS%*/\n/*%EXT_FUNCS%*/\n")) return fail_oom();
        } else {
            /* External function prototypes for GenerateHlsl inspection */
            for (const auto &cn : call_nodes) {
                std::string rt = call_ret_type(*cn);
                if (!buf_append_str(b, rt) || !buf_append_ch(b, ' ')) return fail_oom();
                if (!cn->ns.empty() && (!buf_append_str(b, cn->ns) || !buf_append_ch(b, '_'))) return fail_oom();
                if (!buf_append_str(b, cn->func_name) || !buf_append_ch(b, '(')) return fail_oom();
                size_t nparams = cn->params.size();
                if (!cn->has_sig) {
                    for (const auto &e : edges)
                        if (e.dst == cn && e.dst_idx >= 0 && (size_t)e.dst_idx + 1u > nparams) nparams = (size_t)e.dst_idx + 1u;
                }
                for (size_t i = 0; i < nparams; i++) {
                    if (i && !buf_append_cstr(b, ", ")) return fail_oom();
                    char pbuf[48];
                    if (i < cn->params.size()) {
                        std::string tn = hlsl_type_name(cn->params[i]);
                        if (!buf_append_str(b, tn) || !buf_append_ch(b, ' ')) return fail_oom();
                        if (cn->params[i].name.empty()) {
                            int n = snprintf(pbuf, sizeof pbuf, "p%zu", i);
                            if (n < 0 || !b.append(pbuf, (size_t)n)) return fail_oom();
                        } else if (!buf_append_str(b, cn->params[i].name)) {
                            return fail_oom();
                        }
                    } else {
                        int n = snprintf(pbuf, sizeof pbuf, "float4 p%zu", i);
                        if (n < 0 || !b.append(pbuf, (size_t)n)) return fail_oom();
                    }
                }
                if (!buf_append_cstr(b, ");\n")) return fail_oom();
            }
        }

        bool has_in = !input_node->params.empty();
        bool has_out = !output_node->params.empty();

        if (has_in) {
            if (!buf_append_cstr(b, "struct FLG_Input {\n")) return fail_oom();
            for (const auto &p : input_node->params) {
                std::string tn = hlsl_type_name(p);
                if (!buf_append_cstr(b, "    ") || !buf_append_cstr(b, hlsl_interp_prefix(p.interp)) ||
                    !buf_append_str(b, tn) || !buf_append_ch(b, ' ') || !buf_append_str(b, p.name))
                    return fail_oom();
                if (!p.semantic.empty() && (!buf_append_cstr(b, " : ") || !buf_append_str(b, p.semantic))) return fail_oom();
                if (!buf_append_cstr(b, ";\n")) return fail_oom();
            }
            if (!buf_append_cstr(b, "};\n")) return fail_oom();
        }

        if (has_out) {
            if (!buf_append_cstr(b, "struct FLG_Output {\n")) return fail_oom();
            for (const auto &p : output_node->params) {
                std::string tn = hlsl_type_name(p);
                if (!buf_append_cstr(b, "    ") || !buf_append_cstr(b, hlsl_interp_prefix(p.interp)) ||
                    !buf_append_str(b, tn) || !buf_append_ch(b, ' ') || !buf_append_str(b, p.name))
                    return fail_oom();
                if (!p.semantic.empty() && (!buf_append_cstr(b, " : ") || !buf_append_str(b, p.semantic))) return fail_oom();
                if (!buf_append_cstr(b, ";\n")) return fail_oom();
            }
            if (for_linker && !buf_append_cstr(b, "/*%CLIP_OUT_FIELDS%*/\n")) return fail_oom();
            if (!buf_append_cstr(b, "};\n\n")) return fail_oom();
        }

        if (!buf_append_cstr(b, has_out ? "FLG_Output " : "void ") ||
            !buf_append_cstr(b, entry_placeholder) ||
            !buf_append_cstr(b, has_in ? "(FLG_Input _in)\n{\n" : "()\n{\n"))
            return fail_oom();
        if (has_out && !buf_append_cstr(b, "    FLG_Output _out = (FLG_Output)0;\n")) return fail_oom();

        auto append_src_expr = [&](const FlgEdge &e) -> bool {
            if (e.src->kind == FlgNodeKind::Input) {
                if (!buf_append_cstr(b, "_in.") || !buf_append_str(b, e.src->params[(size_t)e.src_idx].name))
                    return false;
            } else {
                char vbuf[64];
                int n = (e.src_idx == -1)
                    ? snprintf(vbuf, sizeof vbuf, "_call%u_ret", (unsigned)e.src->node_id)
                    : snprintf(vbuf, sizeof vbuf, "_call%u_p%d", (unsigned)e.src->node_id, (int)e.src_idx);
                if (n < 0 || !b.append(vbuf, (size_t)n)) return false;
            }
            if (!e.src_swizzle.empty() && (!buf_append_ch(b, '.') || !buf_append_str(b, e.src_swizzle)))
                return false;
            return true;
        };

        /* Emit call nodes in declaration order, wiring inputs from earlier nodes */
        for (const auto &cn : call_nodes) {
            size_t nparams = cn->params.size();
            if (!cn->has_sig) {
                for (const auto &e : edges)
                    if (e.dst == cn && e.dst_idx >= 0 && (size_t)e.dst_idx + 1u > nparams) nparams = (size_t)e.dst_idx + 1u;
            }
            for (size_t i = 0; i < nparams; i++) {
                std::string tname = (i < cn->params.size()) ? hlsl_type_name(cn->params[i]) : std::string("float4");
                char vname[64];
                int vn = snprintf(vname, sizeof vname, "_call%u_p%zu", (unsigned)cn->node_id, i);
                if (vn < 0 || !buf_append_cstr(b, "    ") || !buf_append_str(b, tname) || !buf_append_ch(b, ' ') ||
                    !b.append(vname, (size_t)vn) || !buf_append_cstr(b, " = (") || !buf_append_str(b, tname) ||
                    !buf_append_cstr(b, ")0;\n"))
                    return fail_oom();
                for (const auto &e : edges) {
                    if (e.dst == cn && e.dst_idx == (INT)i) {
                        if (!buf_append_cstr(b, "    ") || !b.append(vname, (size_t)vn)) return fail_oom();
                        if (!e.dst_swizzle.empty() && (!buf_append_ch(b, '.') || !buf_append_str(b, e.dst_swizzle)))
                            return fail_oom();
                        if (!buf_append_cstr(b, " = ") || !append_src_expr(e) || !buf_append_cstr(b, ";\n"))
                            return fail_oom();
                    }
                }
            }
            if (cn->has_return) {
                char ret_var[64];
                int rn = snprintf(ret_var, sizeof ret_var, "_call%u_ret", (unsigned)cn->node_id);
                std::string rt = call_ret_type(*cn);
                if (rn < 0 || !buf_append_cstr(b, "    ") || !buf_append_str(b, rt) || !buf_append_ch(b, ' ') ||
                    !b.append(ret_var, (size_t)rn) || !buf_append_cstr(b, " = "))
                    return fail_oom();
            } else if (!buf_append_cstr(b, "    ")) {
                return fail_oom();
            }
            if (!cn->ns.empty() && (!buf_append_str(b, cn->ns) || !buf_append_ch(b, '_'))) return fail_oom();
            if (!buf_append_str(b, cn->func_name) || !buf_append_ch(b, '(')) return fail_oom();
            for (size_t i = 0; i < nparams; i++) {
                if (i && !buf_append_cstr(b, ", ")) return fail_oom();
                char vname[64];
                int vn = snprintf(vname, sizeof vname, "_call%u_p%zu", (unsigned)cn->node_id, i);
                if (vn < 0 || !b.append(vname, (size_t)vn)) return fail_oom();
            }
            if (!buf_append_cstr(b, ");\n")) return fail_oom();
        }

        /* Wire output assignments */
        if (has_out) {
            for (const auto &e : edges) {
                if (e.dst == output_node) {
                    if (!buf_append_cstr(b, "    _out.") || !buf_append_str(b, output_node->params[(size_t)e.dst_idx].name))
                        return fail_oom();
                    if (!e.dst_swizzle.empty() && (!buf_append_ch(b, '.') || !buf_append_str(b, e.dst_swizzle)))
                        return fail_oom();
                    if (!buf_append_cstr(b, " = ") || !append_src_expr(e) || !buf_append_cstr(b, ";\n"))
                        return fail_oom();
                }
            }
            if (for_linker && !buf_append_cstr(b, "/*%CLIP_STMTS%*/\n")) return fail_oom();
            if (!buf_append_cstr(b, "    return _out;\n")) return fail_oom();
        }
        if (!buf_append_cstr(b, "}\n")) return fail_oom();
        if (!str_assign(hlsl, b.data() ? b.data() : "", b.size())) return fail_oom();
        return true;
    }

    HRESULT WINAPI GenerateHlsl(UINT flags, ID3DBlob_ **buffer) override
    {
        if (!buffer || !tt_mem_writable(buffer, sizeof(*buffer)) || !tt_poke_zero(buffer, sizeof(*buffer)))
            return fail(E_INVALIDARG, "error: output buffer pointer is NULL\n");
        if (flags != 0) return fail(E_INVALIDARG, "error: unsupported GenerateHlsl flags\n");
        std::string hlsl;
        bool oom = false;
        {
            tt::SysvScopedLock lk(lock);
            if (!build_hlsl("main", false, hlsl, &oom)) return oom ? E_OUTOFMEMORY : E_FAIL;
            last_error.clear();
        }
        return new_blob(hlsl.c_str(), hlsl.size() + 1, buffer);
    }

    HRESULT WINAPI CreateModuleInstance(ID3D11ModuleInstance_ **instance, ID3DBlob_ **messages) override
    {
        if (messages) {
            if (!tt_mem_writable(messages, sizeof(*messages)) || !tt_poke_zero(messages, sizeof(*messages)))
                return fail(E_INVALIDARG, "error: output messages pointer is invalid\n");
        }
        if (!instance || !tt_mem_writable(instance, sizeof(*instance)) || !tt_poke_zero(instance, sizeof(*instance)))
            return fail(E_INVALIDARG, "error: output module instance pointer is NULL\n");
        std::string hlsl, err_copy, pos_field;
        std::vector<FlgCallRef> calls_snap;
        bool built = false, has_calls = false, has_out = false, oom = false;
        {
            tt::SysvScopedLock lk(lock);
            built = build_hlsl("%ENTRY%", true, hlsl, &oom);
            if (!built) {
                if (tt::try_str_reserve(err_copy, last_error.size())) err_copy = last_error;
            } else {
                has_calls = !call_nodes.empty();
                has_out = !output_node->params.empty();
                for (const auto &p : output_node->params) {
                    if (strcasecmp(p.semantic.c_str(), "sv_position") == 0) {
                        if (!tt::try_str_reserve(pos_field, p.name.size())) { oom = true; break; }
                        pos_field = p.name;
                        break;
                    }
                }
                if (!oom && !tt::try_vec_grow(calls_snap, call_nodes.size())) oom = true;
                for (const auto &cn : call_nodes) {
                    if (oom) break;
                    FlgCallRef cr;
                    std::string ret_s = !cn->has_return ? std::string("void") : (cn->has_sig ? hlsl_type_name(cn->ret_param) : std::string("float4"));
                    if (!tt::try_str_reserve(cr.ns, cn->ns.size()) ||
                        !tt::try_str_reserve(cr.func_name, cn->func_name.size())) { oom = true; break; }
                    cr.ns = cn->ns;
                    cr.func_name = cn->func_name;
                    cr.has_return = cn->has_return;
                    cr.ret_type = std::move(ret_s);
                    size_t nparams = cn->params.size();
                    if (!cn->has_sig) {
                        for (const auto &e : edges)
                            if (e.dst == cn && e.dst_idx >= 0 && (size_t)e.dst_idx + 1u > nparams) nparams = (size_t)e.dst_idx + 1u;
                    }
                    if (!tt::try_vec_grow(cr.params, nparams)) { oom = true; break; }
                    for (size_t i = 0; i < nparams; i++) {
                        char pbuf[32];
                        std::string tname, pn;
                        if (i < cn->params.size()) {
                            tname = hlsl_type_name(cn->params[i]);
                            if (cn->params[i].name.empty()) {
                                int plen = snprintf(pbuf, sizeof pbuf, "p%zu", i);
                                if (plen < 0 || !tt::try_str_reserve(pn, (size_t)plen)) { oom = true; break; }
                                pn.assign(pbuf, (size_t)plen);
                            } else {
                                if (!tt::try_str_reserve(pn, cn->params[i].name.size())) { oom = true; break; }
                                pn.assign(cn->params[i].name);
                            }
                        } else {
                            tname = "float4";
                            int plen = snprintf(pbuf, sizeof pbuf, "p%zu", i);
                            if (plen < 0 || !tt::try_str_reserve(pn, (size_t)plen)) { oom = true; break; }
                            pn.assign(pbuf, (size_t)plen);
                        }
                        cr.params.push_back({ std::move(tname), std::move(pn) });
                    }
                    if (oom) break;
                    calls_snap.push_back(std::move(cr));
                }
                if (!oom) last_error.clear();
            }
        }
        if (oom) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        if (!built) {
            if (messages && !err_copy.empty()) new_blob(err_copy.c_str(), err_copy.size() + 1, messages);
            return E_FAIL;
        }
        auto *mi = new (std::nothrow) ModuleInstance();
        if (!mi) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        mi->is_flg = true;
        mi->flg_has_calls = has_calls;
        mi->flg_has_out = has_out;
        mi->flg_pos_field = std::move(pos_field);
        mi->flg_hlsl_body = std::move(hlsl);
        mi->flg_calls = std::move(calls_snap);
        mi->publish();
        ID3D11ModuleInstance_ *res = static_cast<ID3D11ModuleInstance_ *>(mi);
        if (!tt_probe_poke_copy(instance, &res, sizeof res)) { mi->Release(); return E_POINTER; }
        return S_OK;
    }
};

} // namespace

/* ============================================================================
 * Exported entry points
 * ============================================================================ */
static WINAPI HRESULT tt_D3DAssemble(const void *data, SIZE_T data_size, const char *filename,
                                     const SHADER_MACRO *defines, ID3DInclude_ *include, UINT flags,
                                     ID3DBlob_ **shader, ID3DBlob_ **error_messages)
{
    (void)flags;
    if (shader) {
        if (!tt_mem_writable(shader, sizeof(*shader)) || !tt_poke(shader, (ID3DBlob_ *)nullptr))
            return D3DXERR_INVALIDDATA_;
    }
    if (error_messages) {
        if (!tt_mem_writable(error_messages, sizeof(*error_messages)) || !tt_poke(error_messages, (ID3DBlob_ *)nullptr))
            return D3DXERR_INVALIDDATA_;
    }
    if (!data || !data_size || !tt_mem_readable(data, data_size))
        return D3DXERR_INVALIDDATA_;

    struct AsmCtx {
        GuestCStr fname;
        tt::TryBuf pp;
        std::string pp_err;
    };
    tt::Box<AsmCtx> ctx;
    if (!ctx) return E_OUTOFMEMORY;
    if (filename && !read_guest_cstr_buf(filename, ctx->fname))
        return D3DXERR_INVALIDDATA_;
    const char *fn_ptr = filename ? ctx->fname.c_str() : nullptr;

    StdIncludeHolder std_inc;
    include = std_inc.resolve(include, fn_ptr);
    bool is_guest_inc = include && !std_inc.impl;

    ID3DBlob_ *loc_err = nullptr;
    if (!preprocess_asm((const char *)data, data_size, fn_ptr, defines, include, is_guest_inc, ctx->pp, ctx->pp_err)) {
        if (error_messages && !ctx->pp_err.empty() && new_blob(ctx->pp_err.c_str(), ctx->pp_err.size() + 1, &loc_err) == S_OK) {
            if (!tt_poke(error_messages, loc_err)) loc_err->Release();
        }
        return D3DXERR_INVALIDDATA_;
    }
    ID3DBlob_ *loc_sh = nullptr;
    HRESULT hr = assemble_sm13(ctx->pp.data() ? ctx->pp.data() : "", ctx->pp.size(), fn_ptr, shader ? &loc_sh : nullptr, error_messages ? &loc_err : nullptr);
    if (loc_err && !tt_poke(error_messages, loc_err)) loc_err->Release();
    if (loc_sh && !tt_poke(shader, loc_sh)) {
        loc_sh->Release();
        return D3DXERR_INVALIDDATA_;
    }
    return hr;
}

static WINAPI HRESULT tt_D3DLoadModule(const void *data, SIZE_T size, ID3D11Module_ **module)
{
    if (!data || !size) return E_INVALIDARG;
    ID3D11Module_ *null_p = nullptr;
    if (!module || !tt_mem_writable(module, sizeof(*module)) || !tt_probe_poke_copy(module, &null_p, sizeof null_p)) return E_INVALIDARG;
    if (size < 32) return E_FAIL;

    auto md = tt::try_make_shared<ModuleData>();
    if (!md) return E_OUTOFMEMORY;

    std::vector<dxbc_chunk> cs;
    HRESULT shr = snapshot_dxbc(data, size, md->dxbc, &cs, E_FAIL);
    if (shr < 0) return shr;
    if (rd32(md->dxbc.data() + 20) != 1u || !verify_dxbc_checksum(md->dxbc.data(), md->dxbc.size()))
        return E_FAIL;

    bool has_code = false;
    for (const auto &c : cs) {
        if (c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) has_code = true;
        else if (c.tag == TAG_LIBH_ || c.tag == TAG_LIBF_) { has_code = true; md->is_library = true; }
        else if (c.tag == TAG_RDEF_) {
            if (!parse_rdef_chunk(c.data, c.size, md->rdef)) return E_FAIL;
            md->has_rdef = true;
        }
    }
    if (!has_code) return E_FAIL;

    if (md->is_library) {
        std::string creator;
        UINT flags = 0;
        if (!parse_library_dxbc(md->dxbc.data(), md->dxbc.size(), creator, flags, md->lib_funcs, true)) return E_FAIL;
    }

    auto *m = new (std::nothrow) Module();
    if (!m) return E_OUTOFMEMORY;
    m->data = std::move(md);
    m->publish();
    ID3D11Module_ *res = static_cast<ID3D11Module_ *>(m);
    if (!tt_probe_poke_copy(module, &res, sizeof res)) { m->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_D3DCreateLinker(ID3D11Linker_ **linker)
{
    ID3D11Linker_ *null_p = nullptr;
    if (!linker || !tt_mem_writable(linker, sizeof(*linker)) || !tt_probe_poke_copy(linker, &null_p, sizeof null_p)) return E_INVALIDARG;
    auto *l = new (std::nothrow) Linker();
    if (!l) return E_OUTOFMEMORY;
    ID3D11Linker_ *res = static_cast<ID3D11Linker_ *>(l);
    if (!tt_probe_poke_copy(linker, &res, sizeof res)) { l->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_D3DCreateFunctionLinkingGraph(UINT flags, ID3D11FunctionLinkingGraph_ **graph)
{
    if (flags != 0 || !tt_probe_out_ptr((void **)graph)) return E_INVALIDARG;
    auto *g = new (std::nothrow) FunctionLinkingGraph();
    if (!g) return E_OUTOFMEMORY;
    ID3D11FunctionLinkingGraph_ *iface = static_cast<ID3D11FunctionLinkingGraph_ *>(g);
    if (!tt_probe_poke_copy(graph, &iface, sizeof iface)) { g->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_D3DReflectLibrary(const void *data, SIZE_T size, const GUID *iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_INVALIDARG;
    if (!data || size < 32 || !iid) return E_INVALIDARG;
    GUID giid{};
    if (!tt_peek_copy(&giid, iid, sizeof(giid))) return E_INVALIDARG;
    if (!(giid == IID_ID3D11LibraryReflection_)) return E_NOINTERFACE;

    DxbcBuf snap;
    HRESULT shr = snapshot_dxbc(data, size, snap, nullptr, E_FAIL);
    if (shr < 0) return shr;

    std::string creator;
    UINT flags = 0;
    std::vector<parsed_func> funcs;
    if (!parse_library_dxbc(snap.data(), snap.size(), creator, flags, funcs, false)) return E_FAIL;

    auto *lr = new (std::nothrow) LibraryReflection();
    if (!lr) return E_OUTOFMEMORY;
    lr->creator = std::move(creator);
    lr->flags = flags;
    if (!tt::try_vec_grow(lr->funcs, funcs.size())) {
        lr->Release();
        return E_OUTOFMEMORY;
    }
    for (auto &f : funcs) {
        auto fo = tt::try_make_unique<LibFuncRefl>();
        if (!fo) {
            lr->Release();
            return E_OUTOFMEMORY;
        }
        if (!fo->init(std::move(f))) {
            lr->Release();
            return E_OUTOFMEMORY;
        }
        lr->funcs.push_back(std::move(fo));
    }
    ID3D11LibraryReflection_ *out_lr = static_cast<ID3D11LibraryReflection_ *>(lr);
    if (!tt_probe_poke_copy(out, &out_lr, sizeof out_lr)) {
        lr->Release();
        return E_POINTER;
    }
    return S_OK;
}

TT_EXPORTS("d3dcompiler", d3dc_asm, TT_X(D3DAssemble))
TT_EXPORTS("d3dcompiler_47", d3dc_47_link,
    TT_X(D3DLoadModule), TT_X(D3DCreateLinker), TT_X(D3DCreateFunctionLinkingGraph), TT_X(D3DReflectLibrary))

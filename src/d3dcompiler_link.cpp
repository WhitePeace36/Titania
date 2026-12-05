/*
 * d3dcompiler_47 / _46:
 *   - D3DAssemble (SM1.x / SM2.x / SM3.0 Direct3D shader assembler);
 *   - D3DLoadModule (ID3D11Module, ID3D11ModuleInstance with resource slot rebinding);
 *   - D3DCreateLinker (ID3D11Linker: Link, UseLibrary, AddClipPlaneFromCBuffer);
 *   - D3DCreateFunctionLinkingGraph (ID3D11FunctionLinkingGraph, ID3D11LinkingNode);
 *   - D3DReflectLibrary (ID3D11LibraryReflection, ID3D11FunctionReflection, ID3D11FunctionParameterReflection).
 */
#include "titania.h"
#include "com.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace tt_d3dc {
struct SHADER_MACRO { const char *Name, *Definition; };
struct ID3DInclude_ {
    virtual HRESULT WINAPI Open(int type, const char *name, const void *parent, const void **data, UINT *bytes) = 0;
    virtual HRESULT WINAPI Close(const void *data) = 0;
};
struct ID3DBlob_ {
    virtual HRESULT WINAPI QueryInterface(const GUID &, void **) = 0;
    virtual ULONG WINAPI AddRef() = 0;
    virtual ULONG WINAPI Release() = 0;
    virtual void *WINAPI GetBufferPointer() = 0;
    virtual SIZE_T WINAPI GetBufferSize() = 0;
};
struct dxbc_chunk { uint32_t tag; const unsigned char *data; uint32_t size; };
HRESULT new_blob(const void *src, size_t n, ID3DBlob_ **out);
bool parse_dxbc(const void *src, SIZE_T n, std::vector<dxbc_chunk> &out);
HRESULT build_dxbc(const std::vector<dxbc_chunk> &chunks, ID3DBlob_ **out);
HRESULT compile_hlsl47(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                       const char *entry, const char *target, UINT flags, ID3DBlob_ **shader, ID3DBlob_ **errors);
HRESULT preprocess_hlsl47(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                          ID3DBlob_ **out, ID3DBlob_ **errors);
HRESULT disassemble_dxbc(const void *data, SIZE_T size, UINT flags, const char *comments, ID3DBlob_ **out);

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

TT_GUID(IID_ID3D11LibraryReflection_, 0x54384f1b, 0x5b3e, 0x4bb7, 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6);
TT_GUID(IID_ID3D11ModuleInstance_, 0x469e07f7, 0x045a, 0x48d5, 0xaa, 0x12, 0x68, 0xa4, 0x78, 0xcd, 0xf7, 0x5d);
TT_GUID(IID_ID3D11Module_, 0xcac701ee, 0x80fc, 0x4122, 0x82, 0x42, 0x10, 0xb3, 0x9c, 0x8c, 0xec, 0x34);
TT_GUID(IID_ID3D11Linker_, 0x59a6cd0e, 0xe10d, 0x4c1f, 0x88, 0xc0, 0x63, 0xab, 0xa1, 0xda, 0xf3, 0x0e);
TT_GUID(IID_ID3D11LinkingNode_, 0xd80dd70c, 0x8d2f, 0x4751, 0x94, 0xa1, 0x03, 0xc7, 0x9b, 0x35, 0x56, 0xdb);
TT_GUID(IID_ID3D11FunctionLinkingGraph_, 0x54133220, 0x1ce8, 0x43d3, 0x82, 0x36, 0x98, 0x55, 0xc5, 0xce, 0xec, 0xff);
/* Private internal IIDs for safely downcasting our own Module / ModuleInstance / LinkingNode objects */
TT_GUID(IID_TT_ModuleImpl_, 0x7f391b2a, 0x441c, 0x4e79, 0x91, 0x55, 0x3a, 0x0d, 0xc4, 0x92, 0x11, 0x01);
TT_GUID(IID_TT_ModuleInstanceImpl_, 0x7f391b2a, 0x441c, 0x4e79, 0x91, 0x55, 0x3a, 0x0d, 0xc4, 0x92, 0x11, 0x02);
TT_GUID(IID_TT_LinkingNodeImpl_, 0x7f391b2a, 0x441c, 0x4e79, 0x91, 0x55, 0x3a, 0x0d, 0xc4, 0x92, 0x11, 0x03);

inline uint32_t rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
inline void wr32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
inline bool read_cstr(const unsigned char *base, size_t size, uint32_t off, std::string &out)
{
    if (off >= size) return false;
    const unsigned char *end = (const unsigned char *)memchr(base + off, 0, size - off);
    if (!end) return false;
    out.assign((const char *)(base + off), (size_t)(end - (base + off)));
    return true;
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
    std::vector<uint32_t> code;

    void err(const std::string &msg)
    {
        char buf[64];
        snprintf(buf, sizeof buf, "(%d): error: ", line);
        errors += file.empty() ? "memory" : file;
        errors += buf;
        errors += msg;
        errors += '\n';
    }
};

std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) c = (char)tolower((unsigned char)c);
    return r;
}

/* Lightweight preprocessor for SM1-3 assembly (handles line/block/semicolon comments, continuations, #define, #line, #include) */
bool preprocess_asm(const char *src, size_t len, const char *filename, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                    std::string &out, std::string &errors, int depth = 0)
{
    if (depth > 32) { errors += "error: #include nesting too deep\n"; return false; }
    std::unordered_map<std::string, std::string> macros;
    if (defs) {
        for (size_t i = 0; defs[i].Name; i++)
            macros[defs[i].Name] = defs[i].Definition ? defs[i].Definition : "";
    }

    /* Strip block comments and splice backslash-newline continuations */
    std::string clean;
    clean.reserve(len + 1);
    for (size_t i = 0; i < len; ) {
        if (i + 1 < len && src[i] == '/' && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) {
                if (src[i] == '\n') clean += '\n';
                i++;
            }
            if (i + 1 < len) i += 2;
        } else if (src[i] == '\\' && i + 1 < len && (src[i + 1] == '\n' || (src[i + 1] == '\r' && i + 2 < len && src[i + 2] == '\n'))) {
            i += (src[i + 1] == '\r') ? 3 : 2;
        } else if (src[i] == '\r') {
            i++;
        } else {
            clean += src[i++];
        }
    }

    auto expand_macros = [&](const std::string &line) {
        if (macros.empty()) return line;
        std::string cur = line;
        for (int pass = 0; pass < 8; pass++) {
            std::string next;
            bool changed = false;
            for (size_t i = 0; i < cur.size(); ) {
                if (isalpha((unsigned char)cur[i]) || cur[i] == '_') {
                    size_t j = i + 1;
                    while (j < cur.size() && (isalnum((unsigned char)cur[j]) || cur[j] == '_')) j++;
                    std::string id = cur.substr(i, j - i);
                    auto it = macros.find(id);
                    if (it != macros.end()) { next += it->second; changed = true; }
                    else next += id;
                    i = j;
                } else {
                    next += cur[i++];
                }
            }
            cur = std::move(next);
            if (!changed) break;
        }
        return cur;
    };

    size_t pos = 0;
    int line_no = 1;
    while (pos < clean.size()) {
        size_t nl = clean.find('\n', pos);
        if (nl == std::string::npos) nl = clean.size();
        std::string line = clean.substr(pos, nl - pos);
        pos = nl < clean.size() ? nl + 1 : nl;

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
            std::string dir = line.substr(s, e - s);
            size_t a = e;
            while (a < line.size() && (line[a] == ' ' || line[a] == '\t')) a++;
            if (dir == "define") {
                size_t ne = a;
                while (ne < line.size() && (isalnum((unsigned char)line[ne]) || line[ne] == '_')) ne++;
                std::string name = line.substr(a, ne - a);
                while (ne < line.size() && (line[ne] == ' ' || line[ne] == '\t')) ne++;
                std::string val = line.substr(ne);
                while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
                if (!name.empty()) macros[name] = val;
                out += '\n';
            } else if (dir == "undef") {
                size_t ne = a;
                while (ne < line.size() && (isalnum((unsigned char)line[ne]) || line[ne] == '_')) ne++;
                macros.erase(line.substr(a, ne - a));
                out += '\n';
            } else if (dir == "line") {
                out += line;
                out += '\n';
            } else if (dir == "include") {
                if (!inc || a >= line.size() || (line[a] != '"' && line[a] != '<')) {
                    errors += "error: invalid or unsupported #include directive\n";
                    return false;
                }
                char close = line[a] == '"' ? '"' : '>';
                size_t endq = line.find(close, a + 1);
                if (endq == std::string::npos) { errors += "error: unterminated #include\n"; return false; }
                std::string inc_name = line.substr(a + 1, endq - a - 1);
                const void *idata = nullptr;
                UINT ibytes = 0;
                if (inc->Open(close == '"' ? 0 : 1, inc_name.c_str(), src, &idata, &ibytes) < 0 || !idata) {
                    errors += "error: failed to open include '" + inc_name + "'\n";
                    return false;
                }
                std::string sub;
                bool ok = preprocess_asm((const char *)idata, ibytes, inc_name.c_str(), defs, inc, sub, errors, depth + 1);
                inc->Close(idata);
                if (!ok) return false;
                out += sub;
                out += '\n';
            } else {
                out += '\n';
            }
        } else {
            out += expand_macros(line);
            out += '\n';
        }
        line_no++;
    }
    (void)filename;
    (void)line_no;
    return true;
}

bool parse_int_expr(const char *&p, int &out)
{
    auto skip = [&]() { while (*p == ' ' || *p == '\t') p++; };
    skip();
    int acc = 0;
    bool any = false;
    int sign = 1;
    while (true) {
        skip();
        if (*p == '+') { p++; skip(); }
        else if (*p == '-') { sign = -sign; p++; skip(); }
        char *end = nullptr;
        long v = strtol(p, &end, 0);
        if (end == p) return false;
        acc += sign * (int)v;
        p = end;
        any = true;
        sign = 1;
        skip();
        if (*p == '+') { p++; continue; }
        if (*p == '-') { sign = -1; p++; continue; }
        break;
    }
    if (!any) return false;
    out = acc;
    return true;
}

bool parse_reg_base(const std::string &tok, bool is_ps, int major, uint32_t &reg_type, uint32_t &reg_num)
{
    std::string s = to_lower_ascii(tok);
    if (s == "opos") { reg_type = 4; reg_num = 0; return true; }
    if (s == "ofog") { reg_type = 4; reg_num = 1; return true; }
    if (s == "opts") { reg_type = 4; reg_num = 2; return true; }
    if (s == "odepth") { reg_type = 9; reg_num = 0; return true; }
    if (s == "al") { reg_type = 15; reg_num = 0; return true; }
    if (s == "vpos") { reg_type = 17; reg_num = 0; return true; }
    if (s == "vface") { reg_type = 17; reg_num = 1; return true; }

    auto parse_num = [&](size_t off, uint32_t &num) {
        if (off >= s.size()) return false;
        for (size_t i = off; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false;
        unsigned long v = strtoul(s.c_str() + off, nullptr, 10);
        if (v > 8191) return false;
        num = (uint32_t)v;
        return true;
    };

    if (s.size() >= 3 && s[0] == 'o' && s[1] == 'c' && parse_num(2, reg_num)) { reg_type = 8; return true; }
    if (s.size() >= 3 && s[0] == 'o' && s[1] == 'd' && parse_num(2, reg_num)) { reg_type = 5; return true; }
    if (s.size() >= 3 && s[0] == 'o' && s[1] == 't' && parse_num(2, reg_num)) { reg_type = 6; return true; }
    if (s.size() < 2 || !parse_num(1, reg_num)) return false;

    switch (s[0]) {
    case 'r': reg_type = 0; return true;
    case 'v': reg_type = 1; return true;
    case 'c':
        if (reg_num < 2048) reg_type = 2;
        else if (reg_num < 4096) { reg_type = 11; reg_num -= 2048; }
        else if (reg_num < 6144) { reg_type = 12; reg_num -= 4096; }
        else { reg_type = 13; reg_num -= 6144; }
        return true;
    case 'a': if (!is_ps && reg_num == 0) { reg_type = 3; return true; } return false;
    case 't': if (is_ps) { reg_type = 3; return true; } return false;
    case 'o': if (!is_ps && major >= 3) { reg_type = 6; return true; } return false;
    case 'i': reg_type = 7; return true;
    case 's': reg_type = 10; return true;
    case 'b': reg_type = 14; return true;
    case 'l': reg_type = 18; return true;
    case 'p': if (reg_num == 0) { reg_type = 19; return true; } return false;
    default: return false;
    }
}

uint32_t encode_reg_base(uint32_t type, uint32_t num)
{
    return 0x80000000u | ((type & 7u) << 28) | (((type >> 3) & 3u) << 11) | (num & 0x7FFu);
}

bool parse_swizzle(const std::string &sw, uint32_t &out)
{
    if (sw.empty() || sw.size() > 4) return false;
    uint32_t comps[4] = {};
    for (size_t i = 0; i < sw.size(); i++) {
        char c = (char)tolower((unsigned char)sw[i]);
        if (c == 'x' || c == 'r') comps[i] = 0;
        else if (c == 'y' || c == 'g') comps[i] = 1;
        else if (c == 'z' || c == 'b') comps[i] = 2;
        else if (c == 'w' || c == 'a') comps[i] = 3;
        else return false;
    }
    for (size_t i = sw.size(); i < 4; i++) comps[i] = comps[sw.size() - 1];
    out = comps[0] | (comps[1] << 2) | (comps[2] << 4) | (comps[3] << 6);
    return true;
}

bool parse_writemask(const std::string &wm, uint32_t &out)
{
    if (wm.empty() || wm.size() > 4) return false;
    uint32_t mask = 0;
    for (char ch : wm) {
        char c = (char)tolower((unsigned char)ch);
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

bool parse_operand(const std::string &raw, bool is_dst, bool is_ps, int major, uint32_t dst_mods, uint32_t dst_shift, asm_operand &out)
{
    std::string s = raw;
    auto trim = [](std::string &x) {
        size_t a = 0;
        while (a < x.size() && (x[a] == ' ' || x[a] == '\t')) a++;
        size_t b = x.size();
        while (b > a && (x[b - 1] == ' ' || x[b - 1] == '\t')) b--;
        x = x.substr(a, b - a);
    };
    trim(s);
    if (s.empty()) return false;

    bool neg = false, comp = false, log_not = false, is_abs = false;
    uint32_t src_mod = 0;
    if (!is_dst) {
        if (s.size() >= 2 && s[0] == '1' && s[1] == '-') { comp = true; s = s.substr(2); trim(s); }
        else if (s[0] == '-') { neg = true; s = s.substr(1); trim(s); }
        else if (s[0] == '!') { log_not = true; s = s.substr(1); trim(s); }
        /* Handle |reg| abs syntax */
        if (s.size() >= 2 && s.front() == '|' && s.back() == '|') {
            is_abs = true;
            s = s.substr(1, s.size() - 2);
            trim(s);
        }
    }

    /* Separate [relative/index] expression before checking dot swizzle/writemask */
    std::string rel_expr;
    size_t lb = s.find('[');
    std::string base_part, tail_part;
    if (lb != std::string::npos) {
        size_t rb = s.find(']', lb + 1);
        if (rb == std::string::npos) return false;
        base_part = s.substr(0, lb);
        rel_expr = s.substr(lb + 1, rb - lb - 1);
        tail_part = s.substr(rb + 1);
    } else {
        size_t dot = s.find('.');
        if (dot != std::string::npos) { base_part = s.substr(0, dot); tail_part = s.substr(dot); }
        else base_part = s;
    }
    trim(base_part);
    trim(tail_part);

    /* Extract trailing _bias, _bx2, _x2, _dz, _dw, _abs modifiers from base_part (if no dot) or tail_part */
    if (!is_dst) {
        auto strip_mod = [&](std::string &target) {
            std::string lo = to_lower_ascii(target);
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
        if (!strip_mod(base_part)) strip_mod(tail_part);
    }

    uint32_t reg_type = 0, reg_num = 0;
    if (!parse_reg_base(base_part, is_ps, major, reg_type, reg_num)) return false;

    /* Handle [...] relative addressing or constant expression */
    out.has_rel = false;
    out.rel_tok = 0;
    if (!rel_expr.empty()) {
        trim(rel_expr);
        const char *rp = rel_expr.c_str();
        int const_off = 0;
        if (parse_int_expr(rp, const_off) && *rp == '\0') {
            int nn = (int)reg_num + const_off;
            if (nn < 0 || nn > 8191) return false;
            reg_num = (uint32_t)nn;
            if (reg_type == 2 && reg_num >= 2048) {
                if (reg_num < 4096) { reg_type = 11; reg_num -= 2048; }
                else if (reg_num < 6144) { reg_type = 12; reg_num -= 4096; }
                else { reg_type = 13; reg_num -= 6144; }
            }
        } else {
            /* Register-based relative addressing, e.g., a0.x, a0.w+5, aL */
            size_t op_pos = rel_expr.find_first_of("+-");
            std::string rreg = op_pos == std::string::npos ? rel_expr : rel_expr.substr(0, op_pos);
            trim(rreg);
            if (op_pos != std::string::npos) {
                const char *ep = rel_expr.c_str() + op_pos;
                int add_off = 0;
                if (!parse_int_expr(ep, add_off) || *ep != '\0') return false;
                int nn = (int)reg_num + add_off;
                if (nn < 0 || nn > 8191) return false;
                reg_num = (uint32_t)nn;
            }
            std::string rbase = rreg, rsw;
            size_t rdot = rreg.find('.');
            if (rdot != std::string::npos) { rbase = rreg.substr(0, rdot); rsw = rreg.substr(rdot + 1); }
            uint32_t rtype = 0, rnum = 0;
            if (!parse_reg_base(rbase, is_ps, major, rtype, rnum)) return false;
            uint32_t sw = 0xE4;
            if (!rsw.empty() && !parse_swizzle(rsw, sw)) return false;
            out.has_rel = true;
            out.rel_tok = encode_reg_base(rtype, rnum) | (sw << 16);
        }
    }

    uint32_t tok = encode_reg_base(reg_type, reg_num);
    if (out.has_rel) tok |= (1u << 13);

    if (is_dst) {
        uint32_t wm = 0xFu;
        if (!tail_part.empty()) {
            if (tail_part[0] != '.' || !parse_writemask(tail_part.substr(1), wm)) return false;
        }
        tok |= (wm << 16) | (dst_mods << 20) | ((dst_shift & 0xFu) << 24);
    } else {
        uint32_t sw = 0xE4u;
        if (!tail_part.empty()) {
            if (tail_part[0] != '.' || !parse_swizzle(tail_part.substr(1), sw)) return false;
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
    std::string s = to_lower_ascii(sfx);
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
        { "texcoord", 64, 1, -1, 0 }, { "texkill", 65, 1, 0, 0 }, { "tex", 66, 1, -1, 0 },
        { "texld", 66, 1, 2, 0 }, { "texldp", 66, 1, 2, 1 }, { "texldb", 66, 1, 2, 2 },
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

bool assemble_sm13(const std::string &src, const char *filename, ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    asm_state st;
    st.file = filename ? filename : "";
    size_t pos = 0;

    while (pos < src.size()) {
        size_t nl = src.find('\n', pos);
        if (nl == std::string::npos) nl = src.size();
        std::string line = src.substr(pos, nl - pos);
        pos = nl < src.size() ? nl + 1 : nl;

        size_t s = 0;
        while (s < line.size() && (line[s] == ' ' || line[s] == '\t')) s++;
        size_t e = line.size();
        while (e > s && (line[e - 1] == ' ' || line[e - 1] == '\t')) e--;
        if (s == e) { st.line++; continue; }
        line = line.substr(s, e - s);

        if (line[0] == '#') {
            /* #line N ["file"] */
            if (line.compare(0, 5, "#line") == 0) {
                const char *p = line.c_str() + 5;
                char *end = nullptr;
                long ln = strtol(p, &end, 10);
                if (end != p) st.line = (int)ln;
                const char *q1 = strchr(end, '"');
                const char *q2 = q1 ? strchr(q1 + 1, '"') : nullptr;
                if (q1 && q2) st.file.assign(q1 + 1, (size_t)(q2 - q1 - 1));
                continue;
            }
            st.line++;
            continue;
        }

        bool coissue = false;
        if (line[0] == '+') {
            coissue = true;
            line = line.substr(1);
            size_t k = 0; while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) k++;
            line = line.substr(k);
        }

        bool predicated = false;
        asm_operand pred_op{};
        if (!line.empty() && line[0] == '(') {
            size_t rp = line.find(')');
            if (rp == std::string::npos) { st.err("unterminated predicate"); goto fail; }
            std::string pstr = line.substr(1, rp - 1);
            if (!st.has_version || !parse_operand(pstr, false, st.is_ps, st.major, 0, 0, pred_op)) {
                st.err("invalid predicate operand"); goto fail;
            }
            predicated = true;
            line = line.substr(rp + 1);
            size_t k = 0; while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) k++;
            line = line.substr(k);
        }

        size_t sp = 0;
        while (sp < line.size() && line[sp] != ' ' && line[sp] != '\t') sp++;
        std::string head = to_lower_ascii(line.substr(0, sp));
        std::string rest = sp < line.size() ? line.substr(sp) : "";

        /* Parse version header if not yet seen */
        if (!st.has_version) {
            if (head.size() >= 6 && (head.compare(0, 3, "vs_") == 0 || head.compare(0, 3, "vs.") == 0 ||
                                     head.compare(0, 3, "ps_") == 0 || head.compare(0, 3, "ps.") == 0)) {
                st.is_ps = (head[0] == 'p');
                char sep = head[2];
                if (head[3] >= '1' && head[3] <= '3' && head[4] == sep) {
                    st.major = head[3] - '0';
                    std::string min_s = head.substr(5);
                    if (min_s == "0") st.minor = 0;
                    else if (min_s == "1") st.minor = 1;
                    else if (min_s == "2") st.minor = 2;
                    else if (min_s == "3") st.minor = 3;
                    else if (min_s == "4") st.minor = 4;
                    else if (min_s == "x") st.minor = 1;
                    else if (min_s == "sw") st.minor = 0xFF;
                    else { st.err("invalid shader version '" + head + "'"); goto fail; }
                    uint32_t ver = (st.is_ps ? 0xFFFF0000u : 0xFFFE0000u) | ((uint32_t)st.major << 8) | (uint32_t)st.minor;
                    st.code.push_back(ver);
                    st.has_version = true;
                    st.line++;
                    continue;
                }
            }
            st.err("expected shader version header (e.g. vs_2_0 / ps_2_0 / vs_3_0 / ps_3_0), got '" + head + "'");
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
                    args.push_back(rest.substr(a0, a1 - a0));
                    if (comma == std::string::npos || comma >= r1) break;
                    i = comma + 1;
                }
            }
        }

        /* Special directives: def (0x51), defi (0x30), defb (0x2f), dcl* */
        if (head == "def" || head == "defi" || head == "defb") {
            size_t need = (head == "defb") ? 2 : 5;
            if (args.size() != need) { st.err(head + " requires " + std::to_string(need) + " arguments"); goto fail; }
            asm_operand dst{};
            if (!parse_operand(args[0], true, st.is_ps, st.major, 0, 0, dst)) { st.err("invalid destination in " + head); goto fail; }
            uint32_t op = (head == "def") ? 0x51u : (head == "defi") ? 0x30u : 0x2Fu;
            uint32_t plen = (uint32_t)need;
            st.code.push_back(op | (st.major >= 2 ? (plen << 24) : 0));
            st.code.push_back(dst.tok);
            if (head == "def") {
                for (int k = 1; k <= 4; k++) {
                    char *ep = nullptr;
                    float f = strtof(args[k].c_str(), &ep);
                    if (ep == args[k].c_str()) { st.err("invalid float constant"); goto fail; }
                    uint32_t bits; memcpy(&bits, &f, 4);
                    st.code.push_back(bits);
                }
            } else if (head == "defi") {
                for (int k = 1; k <= 4; k++) {
                    char *ep = nullptr;
                    long iv = strtol(args[k].c_str(), &ep, 0);
                    if (ep == args[k].c_str()) { st.err("invalid int constant"); goto fail; }
                    st.code.push_back((uint32_t)(int32_t)iv);
                }
            } else {
                std::string bv = to_lower_ascii(args[1]);
                uint32_t v = (bv == "true" || bv == "1") ? 1u : (bv == "false" || bv == "0") ? 0u : 2u;
                if (v == 2u) { st.err("invalid bool constant"); goto fail; }
                st.code.push_back(v);
            }
            st.line++;
            continue;
        }

        if (head == "dcl" || head.compare(0, 4, "dcl_") == 0) {
            if (args.size() != 1) { st.err("dcl requires 1 register argument"); goto fail; }
            std::string sfx = head.size() > 4 ? head.substr(4) : "";
            uint32_t dst_mods = 0;
            /* strip trailing _pp / _centroid from dcl_* */
            auto strip_dcl_mod = [&](const char *m, uint32_t bit) {
                size_t ml = strlen(m);
                if (sfx.size() >= ml && sfx.compare(sfx.size() - ml, ml, m) == 0) {
                    sfx.resize(sfx.size() - ml);
                    if (!sfx.empty() && sfx.back() == '_') sfx.pop_back();
                    dst_mods |= bit;
                    return true;
                }
                return false;
            };
            while (strip_dcl_mod("pp", 2) || strip_dcl_mod("centroid", 4)) {}
            bool is_sampler = false;
            uint32_t usage_tok = 0;
            if (!parse_dcl_usage(sfx, is_sampler, usage_tok)) { st.err("unknown dcl semantic '" + head + "'"); goto fail; }
            asm_operand dst{};
            if (!parse_operand(args[0], true, st.is_ps, st.major, dst_mods, 0, dst)) { st.err("invalid dcl register '" + args[0] + "'"); goto fail; }
            (void)is_sampler;
            st.code.push_back(31u | (st.major >= 2 ? (2u << 24) : 0));
            st.code.push_back(usage_tok);
            st.code.push_back(dst.tok);
            st.line++;
            continue;
        }

        /* Extract instruction modifiers: _sat, _pp, _centroid, _x2/_x4/_x8/_d2/_d4/_d8, and comparison ops _gt/_eq/... */
        uint32_t dst_mods = 0, dst_shift = 0, cmp_ctrl = 0;
        std::string base_op = head;
        while (true) {
            size_t us = base_op.rfind('_');
            if (us == std::string::npos) break;
            std::string suf = base_op.substr(us + 1);
            if (suf == "sat") { dst_mods |= 1; base_op.resize(us); }
            else if (suf == "pp") { dst_mods |= 2; base_op.resize(us); }
            else if (suf == "centroid") { dst_mods |= 4; base_op.resize(us); }
            else if (suf == "x2") { dst_shift = 1; base_op.resize(us); }
            else if (suf == "x4") { dst_shift = 2; base_op.resize(us); }
            else if (suf == "x8") { dst_shift = 3; base_op.resize(us); }
            else if (suf == "d2") { dst_shift = 15; base_op.resize(us); }
            else if (suf == "d4") { dst_shift = 14; base_op.resize(us); }
            else if (suf == "d8") { dst_shift = 13; base_op.resize(us); }
            else if (suf == "gt") { cmp_ctrl = 1; base_op.resize(us); }
            else if (suf == "eq") { cmp_ctrl = 2; base_op.resize(us); }
            else if (suf == "ge") { cmp_ctrl = 3; base_op.resize(us); }
            else if (suf == "lt") { cmp_ctrl = 4; base_op.resize(us); }
            else if (suf == "ne") { cmp_ctrl = 5; base_op.resize(us); }
            else if (suf == "le") { cmp_ctrl = 6; base_op.resize(us); }
            else break;
        }

        const asm_op_info *info = find_asm_op(base_op);
        if (!info) { st.err("unknown instruction '" + head + "'"); goto fail; }

        int expected_total = info->dsts + info->srcs;
        if (info->srcs == -1) {
            /* Variable arg count: sincos (2 in SM3, 4 in SM2), tex/texcoord (1 in SM1.1..1.3, 2 in SM1.4+) */
            if (base_op == "sincos") {
                if (args.size() != 2 && args.size() != 4) { st.err("sincos expects 2 or 4 operands"); goto fail; }
            } else {
                if (args.size() < 1 || args.size() > 2) { st.err(base_op + " expects 1 or 2 operands"); goto fail; }
            }
        } else if ((int)args.size() != expected_total) {
            st.err("wrong operand count for '" + head + "'");
            goto fail;
        }

        std::vector<uint32_t> params;
        for (size_t a = 0; a < args.size(); a++) {
            bool is_dst = ((int)a < info->dsts);
            asm_operand op{};
            if (!parse_operand(args[a], is_dst, st.is_ps, st.major, is_dst ? dst_mods : 0, is_dst ? dst_shift : 0, op)) {
                st.err("invalid operand '" + args[a] + "'");
                goto fail;
            }
            params.push_back(op.tok);
            if (op.has_rel && st.major >= 2) params.push_back(op.rel_tok);
            if (is_dst && predicated) { params.push_back(pred_op.tok); predicated = false; }
        }
        if (predicated) params.push_back(pred_op.tok);

        uint32_t ctrl = info->ctrl | cmp_ctrl;
        uint32_t op_tok = info->op | ((ctrl & 0xFFu) << 16);
        if (st.major >= 2 && info->op != 0xFFFD) op_tok |= ((uint32_t)params.size() & 0xFu) << 24;
        if (coissue) op_tok |= (1u << 30);
        if (pred_op.tok) op_tok |= (1u << 28);
        st.code.push_back(op_tok);
        for (uint32_t w : params) st.code.push_back(w);
        st.line++;
    }

    if (!st.has_version) {
        st.err("empty shader or missing shader version header");
        goto fail;
    }
    st.code.push_back(0x0000FFFFu); /* D3DSIO_END */
    if (shader) {
        HRESULT hr = new_blob(st.code.data(), st.code.size() * 4, shader);
        if (hr != S_OK) return false;
    }
    return true;

fail:
    if (errors && !st.errors.empty()) new_blob(st.errors.c_str(), st.errors.size() + 1, errors);
    return false;
}

/* ============================================================================
 * 2. Bounds-checked DXBC RDEF / STAT / LIBH / LIBF / LFS0 reflection parser
 * ============================================================================ */
struct parsed_type {
    D3D11_SHADER_TYPE_DESC_ desc{};
    std::string name;
    struct member { std::string name; uint32_t offset; std::shared_ptr<parsed_type> type; };
    std::vector<member> members;
};

struct parsed_var {
    std::string name;
    UINT start_offset = 0, size = 0, flags = 0;
    UINT start_tex = 0xffffffffu, tex_size = 0, start_samp = 0xffffffffu, samp_size = 0;
    std::vector<unsigned char> default_val;
    std::shared_ptr<parsed_type> type;
};

struct parsed_cb {
    std::string name;
    UINT type = 0, size = 0, flags = 0;
    std::vector<parsed_var> vars;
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
    std::vector<parsed_cb> cbs;
    std::vector<parsed_binding> bindings;
};

struct parsed_param {
    std::string name, semantic;
    D3D11_PARAMETER_DESC_ desc{};
};

struct parsed_func {
    std::string name;
    D3D11_FUNCTION_DESC_ desc{};
    parsed_rdef rdef;
    std::vector<parsed_param> params; /* [0..N-1] = parameters */
    bool has_return = false;
    parsed_param ret_param;
    std::vector<unsigned char> dxbc_bytes; /* nested DXBC if LIBF */
};

std::shared_ptr<parsed_type> parse_rdef_type(const unsigned char *d, size_t n, uint32_t off, uint32_t target_ver,
                                             std::unordered_map<uint32_t, std::shared_ptr<parsed_type>> &cache, int depth)
{
    if (depth > 32 || off > n || n - off < 16) return nullptr;
    auto it = cache.find(off);
    if (it != cache.end()) return it->second;

    auto t = std::make_shared<parsed_type>();
    cache[off] = t;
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
        if (t->desc.Members > 4096 || mem_off > n || (size_t)t->desc.Members * 12 > n - mem_off) return nullptr;
        t->members.reserve(t->desc.Members);
        for (uint32_t i = 0; i < t->desc.Members; i++) {
            size_t mo = mem_off + (size_t)i * 12;
            parsed_type::member m{};
            read_cstr(d, n, rd32(d + mo), m.name);
            m.type = parse_rdef_type(d, n, rd32(d + mo + 4), target_ver, cache, depth + 1);
            if (!m.type) return nullptr;
            m.offset = rd32(d + mo + 8);
            t->members.push_back(std::move(m));
        }
    }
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
    if (res_count > 4096 || cb_count > 4096) return false;

    out.bindings.clear();
    if (res_count) {
        if (res_off > n || (size_t)res_count * res_stride > n - res_off) return false;
        out.bindings.reserve(res_count);
        for (uint32_t i = 0; i < res_count; i++) {
            size_t o = res_off + (size_t)i * res_stride;
            parsed_binding b{};
            read_cstr(d, n, rd32(d + o + 0), b.name);
            b.type = rd32(d + o + 4);
            b.return_type = rd32(d + o + 8);
            b.dimension = rd32(d + o + 12);
            b.num_samples = rd32(d + o + 16);
            b.bind_point = rd32(d + o + 20);
            b.bind_count = rd32(d + o + 24);
            b.flags = rd32(d + o + 28);
            b.rdef_bindpoint_off = (uint32_t)(o + 20);
            out.bindings.push_back(std::move(b));
        }
    }

    out.cbs.clear();
    std::unordered_map<uint32_t, std::shared_ptr<parsed_type>> type_cache;
    uint32_t var_stride = (target_ver >= 0x500) ? 40u : 24u;
    if (cb_count) {
        if (cb_off > n || (size_t)cb_count * 24 > n - cb_off) return false;
        out.cbs.reserve(cb_count);
        for (uint32_t i = 0; i < cb_count; i++) {
            size_t o = cb_off + (size_t)i * 24;
            parsed_cb cb{};
            read_cstr(d, n, rd32(d + o + 0), cb.name);
            uint32_t vcount = rd32(d + o + 4), voff = rd32(d + o + 8);
            cb.size = rd32(d + o + 12);
            cb.flags = rd32(d + o + 16);
            cb.type = rd32(d + o + 20);
            if (vcount > 4096) return false;
            if (vcount) {
                if (voff > n || (size_t)vcount * var_stride > n - voff) return false;
                cb.vars.reserve(vcount);
                for (uint32_t j = 0; j < vcount; j++) {
                    size_t vo = voff + (size_t)j * var_stride;
                    parsed_var v{};
                    read_cstr(d, n, rd32(d + vo + 0), v.name);
                    v.start_offset = rd32(d + vo + 4);
                    v.size = rd32(d + vo + 8);
                    v.flags = rd32(d + vo + 12);
                    v.type = parse_rdef_type(d, n, rd32(d + vo + 16), target_ver, type_cache, 0);
                    uint32_t def_off = rd32(d + vo + 20);
                    if (def_off && v.size && def_off <= n && v.size <= n - def_off) {
                        v.default_val.assign(d + def_off, d + def_off + v.size);
                    }
                    if (target_ver >= 0x500) {
                        v.start_tex = rd32(d + vo + 24);
                        v.tex_size = rd32(d + vo + 28);
                        v.start_samp = rd32(d + vo + 32);
                        v.samp_size = rd32(d + vo + 36);
                    }
                    cb.vars.push_back(std::move(v));
                }
            }
            out.cbs.push_back(std::move(cb));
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
void parse_lfs0_into_func(const unsigned char *d, size_t n, parsed_func &fn)
{
    if (!d || n < 16) return;
    uint32_t name_off = rd32(d + 0);
    uint32_t flags = rd32(d + 4);
    uint32_t pcount = rd32(d + 8);
    uint32_t poff = rd32(d + 12);
    read_cstr(d, n, name_off, fn.name);
    if (pcount > 256 || poff > n || (size_t)pcount * 48 > n - poff) return;
    fn.has_return = (flags & 1u) != 0;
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
        else fn.params.push_back(std::move(p));
    }
}

bool parse_library_dxbc(const void *src, SIZE_T size, std::string &lib_creator, UINT &lib_flags, std::vector<parsed_func> &funcs)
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
                fn.dxbc_bytes.assign(c.data, c.data + c.size);
                std::vector<dxbc_chunk> sub;
                if (parse_dxbc(c.data, c.size, sub)) {
                    for (auto &sc : sub) {
                        if (sc.tag == TAG_RDEF_) parse_rdef_chunk(sc.data, sc.size, fn.rdef);
                        else if (sc.tag == TAG_STAT_) parse_stat_into_func(sc.data, sc.size, fn.desc);
                        else if (sc.tag == TAG_LFS0_) parse_lfs0_into_func(sc.data, sc.size, fn);
                        else if (sc.tag == TAG_SFI0_ && sc.size >= 8) {
                            uint64_t req = 0; memcpy(&req, sc.data, 8);
                            fn.desc.RequiredFeatureFlags = req;
                        }
                    }
                }
            }
            if (lib_creator.empty() && !fn.rdef.creator.empty()) lib_creator = fn.rdef.creator;
            fn.desc.Version = fn.rdef.target;
            fn.desc.Flags = fn.rdef.flags;
            fn.desc.ConstantBuffers = (UINT)fn.rdef.cbs.size();
            fn.desc.BoundResources = (UINT)fn.rdef.bindings.size();
            fn.desc.MinFeatureLevel = 0xb000; /* D3D_FEATURE_LEVEL_11_0 */
            fn.desc.FunctionParameterCount = (INT)fn.params.size();
            fn.desc.HasReturn = fn.has_return ? TRUE : FALSE;
            funcs.push_back(std::move(fn));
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

struct LibReflType final : ID3D11ShaderReflectionType_ {
    std::shared_ptr<parsed_type> data;
    std::vector<std::unique_ptr<LibReflType>> member_objs;
    explicit LibReflType(std::shared_ptr<parsed_type> d) : data(std::move(d))
    {
        if (data) {
            member_objs.reserve(data->members.size());
            for (auto &m : data->members) {
                auto obj = std::make_unique<LibReflType>(m.type);
                obj->offset_override = m.offset;
                member_objs.push_back(std::move(obj));
            }
        }
    }
    UINT offset_override = 0;
    HRESULT WINAPI GetDesc(D3D11_SHADER_TYPE_DESC_ *desc) override
    {
        if (!desc || !data) return E_INVALIDARG;
        *desc = data->desc;
        desc->Offset = offset_override;
        desc->Name = data->name.empty() ? nullptr : data->name.c_str();
        return S_OK;
    }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByIndex(UINT i) override
    { return i < member_objs.size() ? member_objs[i].get() : (ID3D11ShaderReflectionType_ *)&g_invalid_type; }
    ID3D11ShaderReflectionType_ *WINAPI GetMemberTypeByName(const char *n) override
    {
        if (!n || !data) return &g_invalid_type;
        for (size_t i = 0; i < data->members.size(); i++)
            if (data->members[i].name == n) return member_objs[i].get();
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

struct LibReflCB;
struct LibReflVar final : ID3D11ShaderReflectionVariable_ {
    const parsed_var *v = nullptr;
    ID3D11ShaderReflectionConstantBuffer_ *cb = nullptr;
    std::unique_ptr<LibReflType> type_obj;
    HRESULT WINAPI GetDesc(D3D11_SHADER_VARIABLE_DESC_ *desc) override
    {
        if (!desc || !v) return E_INVALIDARG;
        desc->Name = v->name.c_str();
        desc->StartOffset = v->start_offset;
        desc->Size = v->size;
        desc->uFlags = v->flags;
        desc->DefaultValue = v->default_val.empty() ? nullptr : (void *)v->default_val.data();
        desc->StartTexture = v->start_tex;
        desc->TextureSize = v->tex_size;
        desc->StartSampler = v->start_samp;
        desc->SamplerSize = v->samp_size;
        return S_OK;
    }
    ID3D11ShaderReflectionType_ *WINAPI GetType() override { return type_obj ? (ID3D11ShaderReflectionType_ *)type_obj.get() : &g_invalid_type; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetBuffer() override { return cb ? cb : &g_invalid_cb; }
    UINT WINAPI GetInterfaceSlot(UINT) override { return 0xffffffffu; }
};

struct LibReflCB final : ID3D11ShaderReflectionConstantBuffer_ {
    const parsed_cb *cb = nullptr;
    std::vector<std::unique_ptr<LibReflVar>> vars;
    void init(const parsed_cb *c)
    {
        cb = c;
        vars.reserve(c->vars.size());
        for (const auto &pv : c->vars) {
            auto vo = std::make_unique<LibReflVar>();
            vo->v = &pv;
            vo->cb = this;
            if (pv.type) vo->type_obj = std::make_unique<LibReflType>(pv.type);
            vars.push_back(std::move(vo));
        }
    }
    HRESULT WINAPI GetDesc(D3D11_SHADER_BUFFER_DESC_ *desc) override
    {
        if (!desc || !cb) return E_INVALIDARG;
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
        if (!n) return &g_invalid_var;
        for (auto &vo : vars) if (vo->v->name == n) return vo.get();
        return &g_invalid_var;
    }
};

struct LibParamRefl final : ID3D11FunctionParameterReflection_ {
    const parsed_param *p = nullptr;
    HRESULT WINAPI GetDesc(D3D11_PARAMETER_DESC_ *desc) override
    {
        if (!desc || !p) return E_INVALIDARG;
        *desc = p->desc;
        desc->Name = p->name.empty() ? nullptr : p->name.c_str();
        desc->SemanticName = p->semantic.empty() ? nullptr : p->semantic.c_str();
        return S_OK;
    }
};

struct LibFuncRefl final : ID3D11FunctionReflection_ {
    parsed_func fn;
    std::vector<std::unique_ptr<LibReflCB>> cbs;
    std::vector<std::unique_ptr<LibParamRefl>> params;
    std::unique_ptr<LibParamRefl> ret_param;

    void init(parsed_func &&f)
    {
        fn = std::move(f);
        fn.desc.Creator = fn.rdef.creator.empty() ? nullptr : fn.rdef.creator.c_str();
        fn.desc.Name = fn.name.empty() ? nullptr : fn.name.c_str();
        cbs.reserve(fn.rdef.cbs.size());
        for (const auto &c : fn.rdef.cbs) {
            auto obj = std::make_unique<LibReflCB>();
            obj->init(&c);
            cbs.push_back(std::move(obj));
        }
        params.reserve(fn.params.size());
        for (const auto &p : fn.params) {
            auto obj = std::make_unique<LibParamRefl>();
            obj->p = &p;
            params.push_back(std::move(obj));
        }
        if (fn.has_return) {
            ret_param = std::make_unique<LibParamRefl>();
            ret_param->p = &fn.ret_param;
        }
    }
    HRESULT WINAPI GetDesc(D3D11_FUNCTION_DESC_ *desc) override
    {
        if (!desc) return E_INVALIDARG;
        *desc = fn.desc;
        return S_OK;
    }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT i) override
    { return i < cbs.size() ? (ID3D11ShaderReflectionConstantBuffer_ *)cbs[i].get() : &g_invalid_cb; }
    ID3D11ShaderReflectionConstantBuffer_ *WINAPI GetConstantBufferByName(const char *n) override
    {
        if (!n) return &g_invalid_cb;
        for (auto &c : cbs) if (c->cb->name == n) return c.get();
        return &g_invalid_cb;
    }
    HRESULT WINAPI GetResourceBindingDesc(UINT i, D3D11_SHADER_INPUT_BIND_DESC_ *desc) override
    {
        if (!desc || i >= fn.rdef.bindings.size()) return E_INVALIDARG;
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
        if (!n) return &g_invalid_var;
        for (auto &c : cbs)
            for (auto &v : c->vars) if (v->v->name == n) return v.get();
        return &g_invalid_var;
    }
    HRESULT WINAPI GetResourceBindingDescByName(const char *n, D3D11_SHADER_INPUT_BIND_DESC_ *desc) override
    {
        if (!n || !desc) return E_INVALIDARG;
        for (UINT i = 0; i < (UINT)fn.rdef.bindings.size(); i++)
            if (fn.rdef.bindings[i].name == n) return GetResourceBindingDesc(i, desc);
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
        if (!desc) return E_INVALIDARG;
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
    std::vector<unsigned char> dxbc;
    bool has_rdef = false;
    parsed_rdef rdef;
    bool is_library = false;
    std::vector<parsed_func> lib_funcs;
};

struct ModuleInstance final : tt::Com<ModuleInstance, ID3D11ModuleInstance_> {
    std::shared_ptr<ModuleData> mod; /* null if created by FunctionLinkingGraph */
    std::string ns;
    /* FLG-originated module instance */
    bool is_flg = false;
    std::string flg_hlsl_body;       /* HLSL code with "%ENTRY%" placeholder for entry point name */
    /* Slot rebindings */
    std::unordered_map<UINT, cb_rebind> cb_map;
    std::unordered_map<UINT, slot_rebind> srv_map;
    std::unordered_map<UINT, slot_rebind> samp_map;
    std::unordered_map<UINT, slot_rebind> uav_map;
    std::unordered_map<UINT, slot_rebind> srv_as_uav_map;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_TT_ModuleInstanceImpl_) {
            if (!out) return E_POINTER;
            AddRef();
            *out = this;
            return S_OK;
        }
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
                if (binding_matches_kind(b.type, kind) && src_slot >= b.bind_point && src_slot < b.bind_point + std::max(1u, b.bind_count))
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
        if (dst_slot >= 14 || (dst_offset & 15u) != 0) return E_FAIL;
        cb_map[src_slot] = { dst_slot, dst_offset };
        return has_slot(src_slot, 0) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI BindConstantBufferByName(const char *name, UINT dst_slot, UINT dst_offset) override
    {
        if (!name) return E_INVALIDARG;
        if (dst_slot >= 14 || (dst_offset & 15u) != 0) return E_FAIL;
        UINT src = 0;
        if (!find_slot_by_name(name, 0, src)) return S_FALSE;
        cb_map[src] = { dst_slot, dst_offset };
        return S_OK;
    }
    HRESULT bind_range(std::unordered_map<UINT, slot_rebind> &map, int kind, UINT max_slots, UINT src_slot, UINT dst_slot, UINT count)
    {
        if (count == 0 || dst_slot >= max_slots || count > max_slots - dst_slot || src_slot >= max_slots || count > max_slots - src_slot)
            return E_FAIL;
        bool any = false;
        for (UINT i = 0; i < count; i++) {
            map[src_slot + i] = { dst_slot + i };
            if (has_slot(src_slot + i, kind)) any = true;
        }
        return any ? S_OK : S_FALSE;
    }
    HRESULT bind_range_by_name(std::unordered_map<UINT, slot_rebind> &map, int kind, UINT max_slots, const char *name, UINT dst_slot, UINT count)
    {
        if (!name) return E_INVALIDARG;
        if (count == 0 || dst_slot >= max_slots || count > max_slots - dst_slot) return E_FAIL;
        UINT src = 0;
        if (!find_slot_by_name(name, kind, src)) return S_FALSE;
        for (UINT i = 0; i < count; i++) map[src + i] = { dst_slot + i };
        return S_OK;
    }
    HRESULT WINAPI BindResource(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(srv_map, 1, 128, src_slot, dst_slot, count); }
    HRESULT WINAPI BindResourceByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(srv_map, 1, 128, name, dst_slot, count); }
    HRESULT WINAPI BindSampler(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(samp_map, 2, 16, src_slot, dst_slot, count); }
    HRESULT WINAPI BindSamplerByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(samp_map, 2, 16, name, dst_slot, count); }
    HRESULT WINAPI BindUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(uav_map, 3, 64, src_slot, dst_slot, count); }
    HRESULT WINAPI BindUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(uav_map, 3, 64, name, dst_slot, count); }
    HRESULT WINAPI BindResourceAsUnorderedAccessView(UINT src_slot, UINT dst_slot, UINT count) override
    { return bind_range(srv_as_uav_map, 1, 64, src_slot, dst_slot, count); }
    HRESULT WINAPI BindResourceAsUnorderedAccessViewByName(const char *name, UINT dst_slot, UINT count) override
    { return bind_range_by_name(srv_as_uav_map, 1, 64, name, dst_slot, count); }
};

struct Module final : tt::Com<Module, ID3D11Module_> {
    std::shared_ptr<ModuleData> data;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_TT_ModuleImpl_) {
            if (!out) return E_POINTER;
            AddRef();
            *out = this;
            return S_OK;
        }
        return qi(iid, out, { &IID_ID3D11Module_ });
    }
    HRESULT WINAPI CreateInstance(const char *ns, ID3D11ModuleInstance_ **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = nullptr;
        auto *inst = new (std::nothrow) ModuleInstance();
        if (!inst) return E_OUTOFMEMORY;
        inst->mod = data;
        if (ns) inst->ns = ns;
        *out = static_cast<ID3D11ModuleInstance_ *>(inst);
        return S_OK;
    }
};

/* ---- Patch SHDR/SHEX resource operands and RDEF BindPoints according to ModuleInstance bindings ---- */
bool patch_sm4_operand(uint32_t *dw, uint32_t &p, uint32_t end, const ModuleInstance &inst, int depth)
{
    if (depth > 4 || p >= end) return false;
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
    UINT cb_off_vec4 = 0;
    for (uint32_t d = 0; d < index_dim; d++) {
        uint32_t rep = (op >> (22 + d * 3)) & 7u;
        if (rep == 0 /* IMM32 */) {
            if (p >= end) return false;
            if (d == 0) {
                if (op_type == 8 /* CB */) {
                    auto it = inst.cb_map.find(dw[p]);
                    if (it != inst.cb_map.end()) { dw[p] = it->second.dst_slot; cb_off_vec4 = it->second.dst_offset / 16u; }
                } else if (op_type == 7 /* SRV */) {
                    auto it = inst.srv_map.find(dw[p]);
                    if (it != inst.srv_map.end()) dw[p] = it->second.dst_slot;
                } else if (op_type == 6 /* SAMPLER */) {
                    auto it = inst.samp_map.find(dw[p]);
                    if (it != inst.samp_map.end()) dw[p] = it->second.dst_slot;
                } else if (op_type == 30 /* UAV */) {
                    auto it = inst.uav_map.find(dw[p]);
                    if (it != inst.uav_map.end()) dw[p] = it->second.dst_slot;
                }
            } else if (d == 1 && op_type == 8 && cb_off_vec4) {
                dw[p] += cb_off_vec4;
            }
            p++;
        } else if (rep == 1 /* IMM64 */) {
            if (end - p < 2) return false;
            p += 2;
        } else if (rep == 2 /* REL */) {
            if (!patch_sm4_operand(dw, p, end, inst, depth + 1)) return false;
        } else if (rep == 3 /* IMM32+REL */) {
            if (p >= end) return false;
            if (d == 1 && op_type == 8 && cb_off_vec4) dw[p] += cb_off_vec4;
            p++;
            if (!patch_sm4_operand(dw, p, end, inst, depth + 1)) return false;
        } else if (rep == 4 /* IMM64+REL */) {
            if (end - p < 2) return false;
            p += 2;
            if (!patch_sm4_operand(dw, p, end, inst, depth + 1)) return false;
        } else {
            return false;
        }
    }
    return true;
}

void patch_shdr_bindings(std::vector<unsigned char> &shdr_buf, const ModuleInstance &inst)
{
    if (shdr_buf.size() < 8) return;
    uint32_t total_dw = rd32(shdr_buf.data() + 4);
    if (total_dw < 2 || total_dw > shdr_buf.size() / 4) return;
    std::vector<uint32_t> dw(total_dw);
    memcpy(dw.data(), shdr_buf.data(), (size_t)total_dw * 4);

    uint32_t pos = 2;
    while (pos < total_dw) {
        uint32_t tok = dw[pos];
        uint32_t opcode = tok & 0x7FFu;
        uint32_t len = (tok >> 24) & 0x7Fu;
        if (opcode == 11 /* CUSTOMDATA */ || len == 0) {
            if (pos + 2 > total_dw) break;
            len = dw[pos + 1];
            if (len < 2 || len > total_dw - pos) break;
            pos += len;
            continue;
        }
        if (len > total_dw - pos) break;
        uint32_t p = pos + 1;
        uint32_t prev = tok;
        while ((prev & 0x80000000u) && p < pos + len) prev = dw[p++];

        if (opcode == 89 /* DCL_CB */ || opcode == 88 /* DCL_RESOURCE */ || opcode == 90 /* DCL_SAMPLER */ ||
            opcode == 165 /* DCL_RESOURCE_RAW */ || opcode == 166 /* DCL_RESOURCE_STRUCTURED */ ||
            (opcode >= 160 && opcode <= 162 /* DCL_UAV_* */)) {
            if (p < pos + len) {
                uint32_t op = dw[p++];
                uint32_t op_type = (op >> 12) & 0xFFu;
                bool ext = (op & 0x80000000u) != 0;
                while (ext && p < pos + len) ext = (dw[p++] & 0x80000000u) != 0;
                if (p < pos + len) {
                    if (op_type == 8) {
                        auto it = inst.cb_map.find(dw[p]);
                        if (it != inst.cb_map.end()) {
                            dw[p] = it->second.dst_slot;
                            if (it->second.dst_offset && p + 1 < pos + len) dw[p + 1] += it->second.dst_offset / 16u;
                        }
                    } else if (op_type == 7) {
                        auto it = inst.srv_map.find(dw[p]);
                        if (it != inst.srv_map.end()) dw[p] = it->second.dst_slot;
                    } else if (op_type == 6) {
                        auto it = inst.samp_map.find(dw[p]);
                        if (it != inst.samp_map.end()) dw[p] = it->second.dst_slot;
                    } else if (op_type == 30) {
                        auto it = inst.uav_map.find(dw[p]);
                        if (it != inst.uav_map.end()) dw[p] = it->second.dst_slot;
                    }
                }
            }
        } else if (!(opcode >= 88 && opcode <= 107) && !(opcode >= 113 && opcode <= 116) &&
                   !(opcode >= 147 && opcode <= 167) && opcode != 173) {
            uint32_t end = pos + len;
            while (p < end) {
                if (!patch_sm4_operand(dw.data(), p, end, inst, 0)) break;
            }
        }
        pos += len;
    }
    memcpy(shdr_buf.data(), dw.data(), (size_t)total_dw * 4);
}

void patch_rdef_bindings(std::vector<unsigned char> &rdef_buf, const ModuleInstance &inst)
{
    parsed_rdef r{};
    if (!parse_rdef_chunk(rdef_buf.data(), rdef_buf.size(), r)) return;
    for (const auto &b : r.bindings) {
        if (b.rdef_bindpoint_off + 4 > rdef_buf.size()) continue;
        if (ModuleInstance::binding_matches_kind(b.type, 0)) {
            auto it = inst.cb_map.find(b.bind_point);
            if (it != inst.cb_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        } else if (ModuleInstance::binding_matches_kind(b.type, 1)) {
            auto it = inst.srv_map.find(b.bind_point);
            if (it != inst.srv_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        } else if (ModuleInstance::binding_matches_kind(b.type, 2)) {
            auto it = inst.samp_map.find(b.bind_point);
            if (it != inst.samp_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        } else if (ModuleInstance::binding_matches_kind(b.type, 3)) {
            auto it = inst.uav_map.find(b.bind_point);
            if (it != inst.uav_map.end()) wr32(rdef_buf.data() + b.rdef_bindpoint_off, it->second.dst_slot);
        }
    }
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
    std::vector<ID3D11ModuleInstance_ *> libs;
    struct clip_plane { UINT slot, entry; };
    std::vector<clip_plane> clip_planes;
    ~Linker() { for (auto *l : libs) l->Release(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11Linker_ }); }

    HRESULT WINAPI UseLibrary(ID3D11ModuleInstance_ *instance) override
    {
        if (!instance) return E_INVALIDARG;
        instance->AddRef();
        libs.push_back(instance);
        return S_OK;
    }
    HRESULT WINAPI AddClipPlaneFromCBuffer(UINT slot, UINT entry) override
    {
        if (slot >= 14 || clip_planes.size() >= 6) return E_INVALIDARG;
        clip_planes.push_back({ slot, entry });
        return S_OK;
    }
    HRESULT WINAPI Link(ID3D11ModuleInstance_ *entry_inst, const char *entry_name, const char *target_name,
                        UINT flags, ID3DBlob_ **shader, ID3DBlob_ **messages) override
    {
        if (shader) *shader = nullptr;
        if (messages) *messages = nullptr;
        if (!entry_inst || !entry_name || !entry_name[0] || !target_name || !target_name[0] || !shader)
            return E_INVALIDARG;

        int want_stage = target_shader_stage(target_name);
        if (want_stage < 0) {
            std::string err = std::string("error: unsupported target profile '") + target_name + "'\n";
            if (messages) new_blob(err.c_str(), err.size() + 1, messages);
            return E_INVALIDARG;
        }

        ModuleInstance *mi = nullptr;
        if (entry_inst->QueryInterface(IID_TT_ModuleInstanceImpl_, (void **)&mi) != S_OK || !mi) {
            if (messages) { const char *e = "error: unrecognized ID3D11ModuleInstance\n"; new_blob(e, strlen(e) + 1, messages); }
            return E_INVALIDARG;
        }
        struct release_guard { ModuleInstance *p; ~release_guard() { if (p) p->Release(); } } guard{ mi };

        if (mi->is_flg) {
            /* Substitute %ENTRY% with the requested entry point name and compile via vkd3d HLSL compiler */
            std::string hlsl = mi->flg_hlsl_body;
            const std::string ph = "%ENTRY%";
            size_t pos = hlsl.find(ph);
            while (pos != std::string::npos) {
                hlsl.replace(pos, ph.size(), entry_name);
                pos = hlsl.find(ph, pos + strlen(entry_name));
            }
            HRESULT hr = compile_hlsl47(hlsl.data(), hlsl.size(), "flg.hlsl", nullptr, nullptr, entry_name, target_name, flags, shader, messages);
            if (hr == (HRESULT)0x8007007E && messages && !*messages) {
                const char *e = "error: vkd3d shader compiler unavailable for linking FLG module\n";
                new_blob(e, strlen(e) + 1, messages);
            }
            return hr;
        }

        if (!mi->mod || mi->mod->dxbc.empty()) {
            if (messages) { const char *e = "error: empty module\n"; new_blob(e, strlen(e) + 1, messages); }
            return E_FAIL;
        }

        /* Select the DXBC container to link: either the module's shader or the matching LIBF function */
        const unsigned char *src_bytes = mi->mod->dxbc.data();
        size_t src_len = mi->mod->dxbc.size();
        if (mi->mod->is_library) {
            const parsed_func *found = nullptr;
            for (const auto &fn : mi->mod->lib_funcs) {
                if (fn.name == entry_name) { found = &fn; break; }
            }
            if (!found || found->dxbc_bytes.empty()) {
                std::string err = std::string("error: entry point '") + entry_name + "' not found in library module\n";
                if (messages) new_blob(err.c_str(), err.size() + 1, messages);
                return E_FAIL;
            }
            src_bytes = found->dxbc_bytes.data();
            src_len = found->dxbc_bytes.size();
        }

        std::vector<dxbc_chunk> cs;
        if (!parse_dxbc(src_bytes, src_len, cs)) {
            if (messages) { const char *e = "error: invalid DXBC in module\n"; new_blob(e, strlen(e) + 1, messages); }
            return E_FAIL;
        }

        /* Verify shader stage compatibility when SHDR/SHEX is present */
        for (const auto &c : cs) {
            if ((c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) && c.size >= 4) {
                int sh_stage = (int)((rd32(c.data) >> 16) & 0xFFFFu);
                if (sh_stage <= 5 && sh_stage != want_stage) {
                    std::string err = std::string("error: module shader stage does not match target '") + target_name + "'\n";
                    if (messages) new_blob(err.c_str(), err.size() + 1, messages);
                    return E_FAIL;
                }
            }
        }

        bool has_rebinds = !mi->cb_map.empty() || !mi->srv_map.empty() || !mi->samp_map.empty() || !mi->uav_map.empty();
        if (!has_rebinds) return new_blob(src_bytes, src_len, shader);

        /* Rebuild DXBC with patched RDEF and SHDR/SHEX chunks and freshly computed MD5 checksum */
        std::vector<std::vector<unsigned char>> owned;
        std::vector<dxbc_chunk> patched;
        owned.reserve(cs.size());
        patched.reserve(cs.size());
        for (const auto &c : cs) {
            if (c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) {
                owned.emplace_back(c.data, c.data + c.size);
                patch_shdr_bindings(owned.back(), *mi);
                patched.push_back({ c.tag, owned.back().data(), (uint32_t)owned.back().size() });
            } else if (c.tag == TAG_RDEF_) {
                owned.emplace_back(c.data, c.data + c.size);
                patch_rdef_bindings(owned.back(), *mi);
                patched.push_back({ c.tag, owned.back().data(), (uint32_t)owned.back().size() });
            } else {
                patched.push_back(c);
            }
        }
        return build_dxbc(patched, shader);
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
    std::vector<FlgParam> params; /* Input/Output parameters or Call prototype parameters */
    std::string ns, func_name;
    ID3D11Module_ *module = nullptr;
    ~FlgNodeData() { if (module) module->Release(); }
};

struct LinkingNode final : tt::Com<LinkingNode, ID3D11LinkingNode_> {
    std::shared_ptr<FlgNodeData> data;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_TT_LinkingNodeImpl_) {
            if (!out) return E_POINTER;
            AddRef();
            *out = this;
            return S_OK;
        }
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
    case 41: base = "min16float"; break;
    case 44: base = "min16int"; break;
    case 45: base = "min16uint"; break;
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
    uint32_t id = next_graph_id();
    UINT next_node_id = 1;
    std::shared_ptr<FlgNodeData> input_node, output_node;
    std::vector<std::shared_ptr<FlgNodeData>> call_nodes;
    std::vector<FlgEdge> edges;
    std::string last_error;

    HRESULT fail(HRESULT hr, const char *msg) { last_error = msg ? msg : ""; return hr; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11FunctionLinkingGraph_ }); }

    HRESULT set_sig(const D3D11_PARAMETER_DESC_ *descs, UINT count, FlgNodeKind kind, ID3D11LinkingNode_ **out_node)
    {
        if (!out_node) return fail(E_INVALIDARG, "error: output node pointer is NULL\n");
        *out_node = nullptr;
        if (count > 0 && !descs) return fail(E_INVALIDARG, "error: parameter descriptor array is NULL\n");
        if (count > 128) return fail(E_INVALIDARG, "error: too many signature parameters\n");
        if ((kind == FlgNodeKind::Input && input_node) || (kind == FlgNodeKind::Output && output_node))
            return fail(E_FAIL, "error: signature already set on function linking graph\n");

        auto nd = std::make_shared<FlgNodeData>();
        nd->graph_id = id;
        nd->node_id = next_node_id++;
        nd->kind = kind;
        nd->params.reserve(count);
        for (UINT i = 0; i < count; i++) {
            D3D11_PARAMETER_DESC_ d{};
            memcpy(&d, (const unsigned char *)descs + (size_t)i * sizeof(D3D11_PARAMETER_DESC_), sizeof(D3D11_PARAMETER_DESC_));
            FlgParam fp{};
            if (d.Name && d.Name[0]) fp.name = d.Name;
            else { char nb[32]; snprintf(nb, sizeof nb, "%s%u", kind == FlgNodeKind::Input ? "in_" : "out_", i); fp.name = nb; }
            if (d.SemanticName && d.SemanticName[0]) fp.semantic = d.SemanticName;
            fp.type = d.Type;
            fp.var_class = d.Class;
            fp.rows = d.Rows;
            fp.cols = d.Columns;
            fp.interp = d.InterpolationMode;
            fp.flags = d.Flags;
            nd->params.push_back(std::move(fp));
        }

        auto *node = new (std::nothrow) LinkingNode();
        if (!node) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        node->data = nd;
        if (kind == FlgNodeKind::Input) input_node = nd;
        else output_node = nd;
        *out_node = static_cast<ID3D11LinkingNode_ *>(node);
        last_error.clear();
        return S_OK;
    }

    HRESULT WINAPI SetInputSignature(const D3D11_PARAMETER_DESC_ *descs, UINT count, ID3D11LinkingNode_ **node) override
    { return set_sig(descs, count, FlgNodeKind::Input, node); }

    HRESULT WINAPI SetOutputSignature(const D3D11_PARAMETER_DESC_ *descs, UINT count, ID3D11LinkingNode_ **node) override
    { return set_sig(descs, count, FlgNodeKind::Output, node); }

    HRESULT WINAPI CallFunction(const char *ns, ID3D11Module_ *mod, const char *fn_name, ID3D11LinkingNode_ **out_node) override
    {
        if (!out_node) return fail(E_INVALIDARG, "error: output call node pointer is NULL\n");
        *out_node = nullptr;
        if (!mod || !fn_name || !fn_name[0]) return fail(E_INVALIDARG, "error: invalid module or function name\n");

        auto nd = std::make_shared<FlgNodeData>();
        nd->graph_id = id;
        nd->node_id = next_node_id++;
        nd->kind = FlgNodeKind::Call;
        if (ns) nd->ns = ns;
        nd->func_name = fn_name;
        mod->AddRef();
        nd->module = mod;

        /* If the module is one of ours with library reflection data, inspect the function signature */
        Module *m = nullptr;
        if (mod->QueryInterface(IID_TT_ModuleImpl_, (void **)&m) == S_OK && m) {
            if (m->data && m->data->is_library) {
                for (const auto &f : m->data->lib_funcs) {
                    if (f.name == fn_name) {
                        for (const auto &p : f.params) {
                            FlgParam fp{};
                            fp.name = p.name; fp.semantic = p.semantic;
                            fp.type = p.desc.Type; fp.var_class = p.desc.Class;
                            fp.rows = p.desc.Rows; fp.cols = p.desc.Columns;
                            fp.interp = p.desc.InterpolationMode; fp.flags = p.desc.Flags;
                            nd->params.push_back(std::move(fp));
                        }
                        break;
                    }
                }
            }
            m->Release();
        }

        auto *node = new (std::nothrow) LinkingNode();
        if (!node) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        node->data = nd;
        call_nodes.push_back(nd);
        *out_node = static_cast<ID3D11LinkingNode_ *>(node);
        last_error.clear();
        return S_OK;
    }

    HRESULT WINAPI PassValue(ID3D11LinkingNode_ *src, INT src_idx, ID3D11LinkingNode_ *dst, INT dst_idx) override
    { return PassValueWithSwizzle(src, src_idx, nullptr, dst, dst_idx, nullptr); }

    HRESULT WINAPI PassValueWithSwizzle(ID3D11LinkingNode_ *src, INT src_idx, const char *src_sw,
                                        ID3D11LinkingNode_ *dst, INT dst_idx, const char *dst_sw) override
    {
        if (!src || !dst) return fail(E_INVALIDARG, "error: NULL linking node\n");
        LinkingNode *sn = nullptr, *dn = nullptr;
        if (src->QueryInterface(IID_TT_LinkingNodeImpl_, (void **)&sn) != S_OK || !sn ||
            dst->QueryInterface(IID_TT_LinkingNodeImpl_, (void **)&dn) != S_OK || !dn) {
            if (sn) sn->Release();
            if (dn) dn->Release();
            return fail(E_INVALIDARG, "error: foreign linking node\n");
        }
        auto sdata = sn->data, ddata = dn->data;
        sn->Release();
        dn->Release();

        if (!sdata || !ddata || sdata->graph_id != id || ddata->graph_id != id)
            return fail(E_INVALIDARG, "error: linking node does not belong to this graph\n");
        if (sdata->kind == FlgNodeKind::Output) return fail(E_FAIL, "error: cannot pass value from output node\n");
        if (ddata->kind == FlgNodeKind::Input) return fail(E_FAIL, "error: cannot pass value to input node\n");
        if (sdata->kind == FlgNodeKind::Input && (src_idx < 0 || (size_t)src_idx >= sdata->params.size()))
            return fail(E_INVALIDARG, "error: input parameter index out of range\n");
        if (ddata->kind == FlgNodeKind::Output && (dst_idx < 0 || (size_t)dst_idx >= ddata->params.size()))
            return fail(E_INVALIDARG, "error: output parameter index out of range\n");
        if (sdata->kind == FlgNodeKind::Call && src_idx < -1)
            return fail(E_INVALIDARG, "error: invalid source call parameter index\n");
        if (ddata->kind == FlgNodeKind::Call && dst_idx < 0)
            return fail(E_INVALIDARG, "error: invalid destination call parameter index\n");
        if (!valid_swizzle(src_sw, false) || !valid_swizzle(dst_sw, true))
            return fail(E_INVALIDARG, "error: invalid swizzle specification\n");

        edges.push_back({ sdata, ddata, src_idx, dst_idx, src_sw ? src_sw : "", dst_sw ? dst_sw : "" });
        last_error.clear();
        return S_OK;
    }

    HRESULT WINAPI GetLastError(ID3DBlob_ **error) override
    {
        if (!error) return E_INVALIDARG;
        *error = nullptr;
        if (last_error.empty()) return S_OK;
        return new_blob(last_error.c_str(), last_error.size() + 1, error);
    }

    bool build_hlsl(const char *entry_placeholder, std::string &hlsl)
    {
        if (!input_node || !output_node) {
            last_error = "error: both input and output signatures must be set before generating HLSL\n";
            return false;
        }
        hlsl.clear();
        hlsl += "// Generated by ID3D11FunctionLinkingGraph\n";

        /* External function prototypes for any CallFunction nodes */
        for (const auto &cn : call_nodes) {
            hlsl += "float4 ";
            if (!cn->ns.empty()) { hlsl += cn->ns; hlsl += '_'; }
            hlsl += cn->func_name;
            hlsl += '(';
            size_t nparams = cn->params.size();
            if (nparams == 0) {
                for (const auto &e : edges)
                    if (e.dst == cn && e.dst_idx >= 0 && (size_t)(e.dst_idx + 1) > nparams) nparams = (size_t)(e.dst_idx + 1);
            }
            for (size_t i = 0; i < nparams; i++) {
                if (i) hlsl += ", ";
                if (i < cn->params.size()) {
                    hlsl += hlsl_type_name(cn->params[i]);
                    hlsl += ' ';
                    hlsl += cn->params[i].name.empty() ? ("p" + std::to_string(i)) : cn->params[i].name;
                } else {
                    hlsl += "float4 p" + std::to_string(i);
                }
            }
            hlsl += ");\n";
        }

        hlsl += "struct FLG_Input {\n";
        for (const auto &p : input_node->params) {
            hlsl += "    ";
            hlsl += hlsl_interp_prefix(p.interp);
            hlsl += hlsl_type_name(p);
            hlsl += ' ';
            hlsl += p.name;
            if (!p.semantic.empty()) { hlsl += " : "; hlsl += p.semantic; }
            hlsl += ";\n";
        }
        hlsl += "};\n";

        hlsl += "struct FLG_Output {\n";
        for (const auto &p : output_node->params) {
            hlsl += "    ";
            hlsl += hlsl_interp_prefix(p.interp);
            hlsl += hlsl_type_name(p);
            hlsl += ' ';
            hlsl += p.name;
            if (!p.semantic.empty()) { hlsl += " : "; hlsl += p.semantic; }
            hlsl += ";\n";
        }
        hlsl += "};\n\n";

        hlsl += "FLG_Output ";
        hlsl += entry_placeholder;
        hlsl += "(FLG_Input _in)\n{\n";
        hlsl += "    FLG_Output _out = (FLG_Output)0;\n";

        auto src_expr = [&](const FlgEdge &e) {
            std::string s;
            if (e.src->kind == FlgNodeKind::Input) {
                s = "_in." + e.src->params[(size_t)e.src_idx].name;
            } else {
                if (e.src_idx == -1) s = "_call" + std::to_string(e.src->node_id) + "_ret";
                else s = "_call" + std::to_string(e.src->node_id) + "_p" + std::to_string(e.src_idx);
            }
            if (!e.src_swizzle.empty()) { s += '.'; s += e.src_swizzle; }
            return s;
        };

        /* Emit call nodes in declaration order, wiring inputs from earlier nodes */
        for (const auto &cn : call_nodes) {
            size_t nparams = cn->params.size();
            for (const auto &e : edges)
                if (e.dst == cn && e.dst_idx >= 0 && (size_t)(e.dst_idx + 1) > nparams) nparams = (size_t)(e.dst_idx + 1);
            for (size_t i = 0; i < nparams; i++) {
                std::string tname = (i < cn->params.size()) ? hlsl_type_name(cn->params[i]) : "float4";
                std::string vname = "_call" + std::to_string(cn->node_id) + "_p" + std::to_string(i);
                hlsl += "    " + tname + " " + vname + " = (" + tname + ")0;\n";
                for (const auto &e : edges) {
                    if (e.dst == cn && e.dst_idx == (INT)i) {
                        hlsl += "    " + vname;
                        if (!e.dst_swizzle.empty()) { hlsl += '.'; hlsl += e.dst_swizzle; }
                        hlsl += " = " + src_expr(e) + ";\n";
                    }
                }
            }
            std::string ret_var = "_call" + std::to_string(cn->node_id) + "_ret";
            hlsl += "    float4 " + ret_var + " = ";
            if (!cn->ns.empty()) { hlsl += cn->ns; hlsl += '_'; }
            hlsl += cn->func_name + "(";
            for (size_t i = 0; i < nparams; i++) {
                if (i) hlsl += ", ";
                hlsl += "_call" + std::to_string(cn->node_id) + "_p" + std::to_string(i);
            }
            hlsl += ");\n";
        }

        /* Wire output assignments */
        for (const auto &e : edges) {
            if (e.dst == output_node) {
                hlsl += "    _out." + output_node->params[(size_t)e.dst_idx].name;
                if (!e.dst_swizzle.empty()) { hlsl += '.'; hlsl += e.dst_swizzle; }
                hlsl += " = " + src_expr(e) + ";\n";
            }
        }
        hlsl += "    return _out;\n}\n";
        return true;
    }

    HRESULT WINAPI GenerateHlsl(UINT flags, ID3DBlob_ **buffer) override
    {
        if (!buffer) return fail(E_INVALIDARG, "error: output buffer pointer is NULL\n");
        *buffer = nullptr;
        if (flags != 0) return fail(E_INVALIDARG, "error: unsupported GenerateHlsl flags\n");
        std::string hlsl;
        if (!build_hlsl("main", hlsl)) return E_FAIL;
        last_error.clear();
        return new_blob(hlsl.c_str(), hlsl.size() + 1, buffer);
    }

    HRESULT WINAPI CreateModuleInstance(ID3D11ModuleInstance_ **instance, ID3DBlob_ **messages) override
    {
        if (messages) *messages = nullptr;
        if (!instance) return fail(E_INVALIDARG, "error: output module instance pointer is NULL\n");
        *instance = nullptr;
        std::string hlsl;
        if (!build_hlsl("%ENTRY%", hlsl)) {
            if (messages && !last_error.empty()) new_blob(last_error.c_str(), last_error.size() + 1, messages);
            return E_FAIL;
        }
        auto *mi = new (std::nothrow) ModuleInstance();
        if (!mi) return fail(E_OUTOFMEMORY, "error: out of memory\n");
        mi->is_flg = true;
        mi->flg_hlsl_body = std::move(hlsl);
        *instance = static_cast<ID3D11ModuleInstance_ *>(mi);
        last_error.clear();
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
    if (shader) *shader = nullptr;
    if (error_messages) *error_messages = nullptr;
    if (!data || !data_size) return D3DXERR_INVALIDDATA_;

    std::string pp, pp_err;
    if (!preprocess_asm((const char *)data, data_size, filename, defines, include, pp, pp_err)) {
        if (error_messages && !pp_err.empty()) new_blob(pp_err.c_str(), pp_err.size() + 1, error_messages);
        return D3DXERR_INVALIDDATA_;
    }
    if (!assemble_sm13(pp, filename, shader, error_messages)) return D3DXERR_INVALIDDATA_;
    return S_OK;
}

static WINAPI HRESULT tt_D3DLoadModule(const void *data, SIZE_T size, ID3D11Module_ **module)
{
    if (!module) return E_INVALIDARG;
    *module = nullptr;
    if (!data || size < 32) return E_INVALIDARG;

    std::vector<dxbc_chunk> cs;
    if (!parse_dxbc(data, size, cs)) return E_FAIL;

    auto md = std::make_shared<ModuleData>();
    md->dxbc.assign((const unsigned char *)data, (const unsigned char *)data + size);

    bool has_code = false;
    for (const auto &c : cs) {
        if (c.tag == TAG_SHDR_ || c.tag == TAG_SHEX_) has_code = true;
        else if (c.tag == TAG_LIBH_ || c.tag == TAG_LIBF_) { has_code = true; md->is_library = true; }
        else if (c.tag == TAG_RDEF_) md->has_rdef = parse_rdef_chunk(c.data, c.size, md->rdef);
    }
    if (!has_code) return E_FAIL;

    if (md->is_library) {
        std::string creator;
        UINT flags = 0;
        parse_library_dxbc(data, size, creator, flags, md->lib_funcs);
    }

    auto *m = new (std::nothrow) Module();
    if (!m) return E_OUTOFMEMORY;
    m->data = std::move(md);
    *module = static_cast<ID3D11Module_ *>(m);
    return S_OK;
}

static WINAPI HRESULT tt_D3DCreateLinker(ID3D11Linker_ **linker)
{
    if (!linker) return E_INVALIDARG;
    *linker = nullptr;
    auto *l = new (std::nothrow) Linker();
    if (!l) return E_OUTOFMEMORY;
    *linker = static_cast<ID3D11Linker_ *>(l);
    return S_OK;
}

static WINAPI HRESULT tt_D3DCreateFunctionLinkingGraph(UINT flags, ID3D11FunctionLinkingGraph_ **graph)
{
    if (!graph) return E_INVALIDARG;
    *graph = nullptr;
    if (flags != 0) return E_INVALIDARG;
    auto *g = new (std::nothrow) FunctionLinkingGraph();
    if (!g) return E_OUTOFMEMORY;
    *graph = static_cast<ID3D11FunctionLinkingGraph_ *>(g);
    return S_OK;
}

static WINAPI HRESULT tt_D3DReflectLibrary(const void *data, SIZE_T size, const GUID &iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!data || size < 32) return E_INVALIDARG;
    if (!(iid == IID_ID3D11LibraryReflection_)) return E_NOINTERFACE;

    std::string creator;
    UINT flags = 0;
    std::vector<parsed_func> funcs;
    if (!parse_library_dxbc(data, size, creator, flags, funcs)) return E_FAIL;

    auto *lr = new (std::nothrow) LibraryReflection();
    if (!lr) return E_OUTOFMEMORY;
    lr->creator = std::move(creator);
    lr->flags = flags;
    lr->funcs.reserve(funcs.size());
    for (auto &f : funcs) {
        auto fo = std::make_unique<LibFuncRefl>();
        fo->init(std::move(f));
        lr->funcs.push_back(std::move(fo));
    }
    *out = static_cast<ID3D11LibraryReflection_ *>(lr);
    return S_OK;
}

TT_EXPORTS("d3dcompiler", d3dc_asm, TT_X(D3DAssemble))
TT_EXPORTS("d3dcompiler_47", d3dc_47_link,
    TT_X(D3DLoadModule), TT_X(D3DCreateLinker), TT_X(D3DCreateFunctionLinkingGraph), TT_X(D3DReflectLibrary))

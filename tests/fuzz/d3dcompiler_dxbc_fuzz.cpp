/* D3DCompiler DXBC / RDEF / SM4-SM5 bytecode / D3DCompressShaders / SM1-3 ASM & preprocessor
 * parsers (src/d3dcompiler.cpp + src/d3dcompiler_link.cpp). Links d3dcompiler.o for DXBC
 * container, D3DDecompressShaders, D3DGetTraceInstructionOffsets, D3DDisassembleRegion,
 * D3DStripShader, D3DGetBlobPart, D3DSetBlobPart, and includes d3dcompiler_link.cpp directly
 * for parse_rdef_chunk, parse_library_dxbc, D3DReflectLibrary, D3DLoadModule, preprocess_asm,
 * and assemble_sm13. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "d3dcompiler_link.cpp"
#include <stdlib.h>

std::string tt_bundled_path(const char *) { return {}; }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { setenv("TITANIA_VKD3D_PATH", "0", 1); fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<uint8_t> buf(in.p, in.p + in.n);

    typedef HRESULT (WINAPI *get_part_t)(const void *, SIZE_T, int, UINT, ID3DBlob_ **);
    typedef HRESULT (WINAPI *set_part_t)(const void *, SIZE_T, int, UINT, const void *, SIZE_T, ID3DBlob_ **);
    typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob_ **);
    typedef HRESULT (WINAPI *decomp_t)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, ID3DBlob_ **, UINT *);
    typedef HRESULT (WINAPI *trace_t)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
    typedef HRESULT (WINAPI *disreg_t)(const void *, SIZE_T, UINT, const char *, SIZE_T, SIZE_T, SIZE_T *, ID3DBlob_ **);

    static const get_part_t p_get_part = (get_part_t)tt_builtin_lookup("d3dcompiler", "D3DGetBlobPart");
    static const set_part_t p_set_part = (set_part_t)tt_builtin_lookup("d3dcompiler", "D3DSetBlobPart");
    static const strip_t    p_strip    = (strip_t)tt_builtin_lookup("d3dcompiler", "D3DStripShader");
    static const decomp_t   p_decomp   = (decomp_t)tt_builtin_lookup("d3dcompiler", "D3DDecompressShaders");
    static const trace_t    p_trace    = (trace_t)tt_builtin_lookup("d3dcompiler", "D3DGetTraceInstructionOffsets");
    static const disreg_t   p_disreg   = (disreg_t)tt_builtin_lookup("d3dcompiler", "D3DDisassembleRegion");

    switch (mode & 7) {
    case 0: {
        /* DXBC container parse + rebuild + GetBlobPart(PRIVATE_DATA) + SetBlobPart + StripShader(PRIVATE_DATA) */
        std::vector<tt_d3dc::dxbc_chunk> cs;
        if (tt_d3dc::parse_dxbc(buf.data(), buf.size(), cs)) {
            ID3DBlob_ *rebuilt = nullptr;
            if (tt_d3dc::build_dxbc(cs, &rebuilt) == S_OK && rebuilt) rebuilt->Release();
        }
        ID3DBlob_ *out = nullptr;
        if (p_get_part && p_get_part(buf.data(), buf.size(), 9 /* D3D_BLOB_PRIVATE_DATA */, 0, &out) == S_OK && out)
            out->Release();
        out = nullptr;
        const char priv[] = "fuzz";
        if (p_set_part && p_set_part(buf.data(), buf.size(), 9, 0, priv, sizeof priv, &out) == S_OK && out)
            out->Release();
        out = nullptr;
        if (p_strip && p_strip(buf.data(), buf.size(), 8 /* D3DCOMPILER_STRIP_PRIVATE_DATA */, &out) == S_OK && out)
            out->Release();
        break;
    }
    case 1: {
        /* SM4/SM5 SHDR/SHEX instruction parser + D3DGetTraceInstructionOffsets + D3DDisassembleRegion */
        SIZE_T offs[32] = {};
        SIZE_T total = 0;
        if (p_trace) {
            p_trace(buf.data(), buf.size(), (mode & 8) ? 1u : 0u, 0, 32, offs, &total);
        }
        if (p_disreg) {
            SIZE_T fin = 0;
            ID3DBlob_ *dis = nullptr;
            if (p_disreg(buf.data(), buf.size(), 0x24u, "fuzz", offs[0], 16, &fin, &dis) == S_OK && dis)
                dis->Release();
        }
        break;
    }
    case 2: {
        /* D3DDecompressShaders (D3DC zlib bundle parser) */
        if (p_decomp) {
            ID3DBlob_ *blobs[8] = {};
            UINT total = 0;
            if (p_decomp(buf.data(), buf.size(), 8, 0, nullptr, 0, blobs, &total) == S_OK) {
                for (auto *b : blobs) if (b) b->Release();
            }
        }
        break;
    }
    case 3: {
        /* RDEF binary chunk parser */
        parsed_rdef rdef;
        parse_rdef_chunk(buf.data(), buf.size(), rdef);
        break;
    }
    case 4: {
        /* Library DXBC + D3DReflectLibrary + D3DLoadModule */
        std::string creator;
        UINT lflags = 0;
        std::vector<parsed_func> funcs;
        parse_library_dxbc(buf.data(), buf.size(), creator, lflags, funcs, true);

        void *refl = nullptr;
        if (tt_D3DReflectLibrary(buf.data(), buf.size(), &IID_ID3D11LibraryReflection_, &refl) == S_OK && refl) {
            auto *lr = (ID3D11LibraryReflection_ *)refl;
            D3D11_LIBRARY_DESC_ ld{};
            if (lr->GetDesc(&ld) == S_OK) {
                UINT nf = std::min<UINT>(ld.FunctionCount, 16);
                for (UINT i = 0; i < nf; i++) {
                    auto *fn = lr->GetFunctionByIndex((INT)i);
                    if (fn) {
                        D3D11_FUNCTION_DESC_ fd{};
                        fn->GetDesc(&fd);
                    }
                }
            }
            lr->Release();
        }
        ID3D11Module_ *mod = nullptr;
        if (tt_D3DLoadModule(buf.data(), buf.size(), &mod) == S_OK && mod) mod->Release();
        break;
    }
    default: {
        /* SM1-3 shader assembler + HLSL/ASM macro preprocessor */
        ID3DBlob_ *shader = nullptr, *errs = nullptr;
        static const tt_d3dc::SHADER_MACRO defs[] = { { "FOO", "1" }, { "BAR", "2" }, { nullptr, nullptr } };
        tt_D3DAssemble(buf.data(), buf.size(), "fuzz.asm", (mode & 8) ? defs : nullptr, nullptr, 0, &shader, &errs);
        if (shader) shader->Release();
        if (errs) errs->Release();
        break;
    }
    }
    return 0;
}

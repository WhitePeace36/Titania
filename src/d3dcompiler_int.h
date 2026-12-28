#pragma once
/* Internal declarations shared between src/d3dcompiler.cpp and src/d3dcompiler_link.cpp. */
#include "titania.h"
#include "com.h"
#include <cstdint>
#include <cstdlib>
#include <vector>

namespace tt_d3dc {

struct SHADER_MACRO { const char *Name, *Definition; };

/* ID3DInclude: no IUnknown, two methods (d3dcommon.h); vkd3d calls ours, we call the application's.
 * Declared outside any anonymous namespace so GCC never devirtualises calls on caller-supplied objects. */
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

/* Resolves D3D_COMPILE_STANDARD_FILE_INCLUDE ((ID3DInclude *)(ULONG_PTR)1) into a Titania filesystem-backed
 * ID3DInclude implementation and frees it automatically on scope exit. */
struct StdIncludeHolder {
    void *impl = nullptr;
    StdIncludeHolder() = default;
    StdIncludeHolder(const StdIncludeHolder &) = delete;
    StdIncludeHolder &operator=(const StdIncludeHolder &) = delete;
    ID3DInclude_ *resolve(ID3DInclude_ *inc, const char *base_file);
    ~StdIncludeHolder();
};

struct DxbcBuf {
    unsigned char *p = nullptr;
    size_t n = 0;
    DxbcBuf() = default;
    DxbcBuf(DxbcBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    DxbcBuf &operator=(DxbcBuf &&o) noexcept { if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
    DxbcBuf(const DxbcBuf &) = delete;
    DxbcBuf &operator=(const DxbcBuf &) = delete;
    ~DxbcBuf() { free(p); }
    const unsigned char *data() const { return p; }
    size_t size() const { return n; }
};

HRESULT new_blob(const void *src, size_t n, ID3DBlob_ **out);
bool parse_dxbc(const void *src, SIZE_T n, std::vector<dxbc_chunk> &out);
bool verify_dxbc_checksum(const unsigned char *d, size_t n);
HRESULT snapshot_dxbc(const void *src, SIZE_T n, DxbcBuf &out, std::vector<dxbc_chunk> *cs_out, HRESULT fail_hr);
HRESULT build_dxbc(const std::vector<dxbc_chunk> &chunks, ID3DBlob_ **out);
HRESULT compile_hlsl47(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                       const char *entry, const char *target, UINT flags, ID3DBlob_ **shader, ID3DBlob_ **errors);
bool is_sm4_non_exec_opcode(uint32_t op);

} // namespace tt_d3dc

/*
 * d3dcompiler_47 (and _46, which no installer brings) on vkd3d-shader's HLSL compiler (libvkd3d-utils, the same
 * compiler Wine uses), without wined3d: Wine's own d3dcompiler_47.dll imports wined3d.dll, which
 * Titania does not use (Direct3D goes through DXVK and VKD3D-Proton).
 *
 * vkd3d-utils' entry points and COM objects (ID3DBlob, ID3D11/12ShaderReflection) use the Windows
 * calling convention on x86-64 and i386, so its results go to the application unchanged. Titania
 * adds what a Linux library cannot know:
 *   - D3D_COMPILE_STANDARD_FILE_INCLUDE resolves #include through Titania's file system (Windows
 *     paths, drive letters, case-insensitive names), relative to the including file like Windows;
 *   - D3DCompileFromFile, D3DReadFileToBlob, D3DWriteBlobToFile on Windows paths;
 *   - per-DLL compiler versions (_46 behaves like 46, _47 like 47);
 *   - DXBC private data (D3DSetBlobPart, D3DGetBlobPart and D3DStripShader on the PRIV chunk) and
 *     D3DCreateBlob, which need no compiler and work without vkd3d.
 * These DLLs are fallback builtins: a d3dcompiler_NN.dll shipped with the program still wins.
 * d3dcompiler_33 ... _43 are the DirectX End-User Runtime's: Titania installs Microsoft's (src/redist.cpp).
 * Without libvkd3d-utils.so.1 for the runtime's architecture (the 32-bit runtime needs the multilib one,
 * lib32-vkd3d) the functions that compile, preprocess, reflect or disassemble fail with
 * HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) and the runtime logs why once.
 */
#include "d3dcompiler_int.h"
#include "d3d10_effect_ifaces.h"
#include "util/close_error.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/file_save.h"
#include "util/host_io.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "com.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <new>
#include <unistd.h>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <zlib.h>

std::string tt_bundled_path(const char *sub);   /* proton.cpp: Titania's own copy next to the runtime, or "" */

namespace tt_d3dc {
using namespace tt_d3d10_fx;

/* D3D11 Shader Tracing COM interface (d3d11shadertracing.h) */
struct D3D11_TRACE_STEP_ {
    UINT ID;
    BOOL InstructionActive;
    uint8_t NumRegistersWritten;
    uint8_t NumRegistersRead;
    uint16_t MiscOperations;
    UINT OpcodeType;
    alignas(8) uint64_t CurrentGlobalCycle;
};
static_assert(sizeof(D3D11_TRACE_STEP_) == 24 && offsetof(D3D11_TRACE_STEP_, CurrentGlobalCycle) == 16,
              "D3D11_TRACE_STEP layout");
struct D3D11_TRACE_REGISTER_ {
    UINT RegType;
    union { uint16_t Index1D; uint16_t Index2D[2]; };
    uint8_t OperandIndex;
    uint8_t Flags;
};
static_assert(sizeof(D3D11_TRACE_REGISTER_) == 12, "D3D11_TRACE_REGISTER layout");
struct D3D11_TRACE_VALUE_ {
    UINT Bits[4];
    uint8_t ValidMask;
};
static_assert(sizeof(D3D11_TRACE_VALUE_) == 20, "D3D11_TRACE_VALUE layout");
struct ID3D11ShaderTrace_ : tt::IUnknown {
    virtual HRESULT WINAPI TraceReady(uint64_t *pTestCount) = 0;
    virtual void WINAPI ResetTrace() = 0;
    virtual HRESULT WINAPI GetTraceStats(void *pTraceStats) = 0;
    virtual HRESULT WINAPI PSSelectStamp(UINT stampIndex) = 0;
    virtual HRESULT WINAPI GetInitialRegisterContents(D3D11_TRACE_REGISTER_ *pRegister, D3D11_TRACE_VALUE_ *pValue) = 0;
    virtual HRESULT WINAPI GetStep(UINT stepIndex, D3D11_TRACE_STEP_ *pTraceStep) = 0;
    virtual HRESULT WINAPI GetWrittenRegister(UINT stepIndex, UINT writtenRegisterIndex, D3D11_TRACE_REGISTER_ *pRegister, D3D11_TRACE_VALUE_ *pValue) = 0;
    virtual HRESULT WINAPI GetReadRegister(UINT stepIndex, UINT readRegisterIndex, D3D11_TRACE_REGISTER_ *pRegister, D3D11_TRACE_VALUE_ *pValue) = 0;
};
} // namespace tt_d3dc
using namespace tt_d3dc;

namespace {

constexpr HRESULT E_FAIL_ = (HRESULT)0x80004005, E_INVALIDARG_ = (HRESULT)0x80070057, E_OUTOFMEMORY_ = (HRESULT)0x8007000E,
                  D3DERR_INVALIDCALL_ = (HRESULT)0x8876086C,
    MOD_NOT_FOUND = (HRESULT)0x8007007E;
inline HRESULT hr_from_win32(DWORD e) { return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : 0; }

#define VK_WINAPI WINAPI
typedef HRESULT (VK_WINAPI *compile2vkd3d_t)(const void *, SIZE_T, const char *, const SHADER_MACRO *, ID3DInclude_ *, const char *, const char *,
                                             UINT, UINT, UINT, const void *, SIZE_T, ID3DBlob_ **, ID3DBlob_ **, unsigned);
typedef HRESULT (VK_WINAPI *preprocessvkd3d_t)(const void *, SIZE_T, const char *, const SHADER_MACRO *, ID3DInclude_ *, ID3DBlob_ **, ID3DBlob_ **, unsigned);
typedef HRESULT (VK_WINAPI *reflectvkd3d_t)(const void *, SIZE_T, const GUID &, void **, unsigned);
typedef HRESULT (VK_WINAPI *preprocess_t)(const void *, SIZE_T, const char *, const SHADER_MACRO *, ID3DInclude_ *, ID3DBlob_ **, ID3DBlob_ **);
typedef HRESULT (VK_WINAPI *reflect_t)(const void *, SIZE_T, const GUID &, void **);
typedef HRESULT (VK_WINAPI *createblob_t)(SIZE_T, ID3DBlob_ **);
typedef HRESULT (VK_WINAPI *blobpart_t)(const void *, SIZE_T, int, UINT, ID3DBlob_ **);
typedef HRESULT (VK_WINAPI *blob1_t)(const void *, SIZE_T, ID3DBlob_ **);
typedef HRESULT (VK_WINAPI *strip_t)(const void *, SIZE_T, UINT, ID3DBlob_ **);
typedef HRESULT (VK_WINAPI *disasm_t)(const void *, SIZE_T, UINT, const char *, ID3DBlob_ **);

struct vkd3d_utils {
    bool tried = false;
    void *lib = nullptr;
    compile2vkd3d_t compile2;
    preprocessvkd3d_t preprocess;
    reflectvkd3d_t reflect;
    preprocess_t preprocess47;   /* vkd3d before 2.1 (the multilib lib32-vkd3d may lag): no *VKD3D variants */
    reflect_t reflect47;
    createblob_t create_blob;
    blobpart_t blob_part;
    blob1_t debug_info, input_sig, output_sig, io_sig;
    strip_t strip;
    disasm_t disassemble;
} vk;
pthread_mutex_t vk_lock = PTHREAD_MUTEX_INITIALIZER;

/* Titania's own vkd3d (packaging/vkd3d.sh: vkd3d/<x64|x86>, installed, Steam tool or deps/ of the build tree; the
 * build it was tested with), else the distribution's for this runtime's architecture (the 32-bit runtime finds the
 * multilib one, /usr/lib32 or /usr/lib/i386-linux-gnu, through the same soname). TITANIA_VKD3D_PATH=<absolute
 * directory> loads libvkd3d-utils.so.1 and its libvkd3d-shader.so.1 and libvkd3d.so.1 from there instead (a vkd3d build
 * outside the library path); TITANIA_VKD3D_PATH=0 disables the compiler. */
#if defined(__i386__)
#define VKD3D_PACKAGE "lib32-vkd3d (Arch multilib) or libvkd3d-utils1:i386"
#else
#define VKD3D_PACKAGE "vkd3d or libvkd3d-utils1"
#endif
/* libvkd3d-utils.so.1 from directory <d> (ending in '/') with its dependencies loaded from there first: their
 * sonames satisfy its dependencies (one missing there: the library path's, or dlopen says which is missing).
 * SPIRV-Tools is optional (Titania's own build has none): only a present file that fails is a cause. */
void *open_dir(const std::string &d)
{
    static const char *const deps[] = { "libSPIRV-Tools-shared.so", "libvkd3d-shader.so.1", "libvkd3d.so.1" };
    void *dep[3];
    std::string why;   /* the first dependency's failure: in Steam's runtime container usually the real cause */
    for (int i = 0; i < 3; i++)
        if (!(dep[i] = dlopen((d + deps[i]).c_str(), RTLD_NOW | RTLD_LOCAL)) && why.empty() && !access((d + deps[i]).c_str(), F_OK))
            if (const char *e = dlerror()) why = e;
    void *lib = dlopen((d + "libvkd3d-utils.so.1").c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        const char *e = dlerror();
        tt_log("d3dcompiler: %slibvkd3d-utils.so.1 failed to load: %s%s%s\n", d.c_str(), e ? e : "?",
               why.empty() ? "" : "; first dependency failure: ", why.c_str());
    }
    for (void *h : dep)
        if (h) dlclose(h); /* utils keeps its own references */
    return lib;
}
void *open_lib()
{
    const char *dir = getenv("TITANIA_VKD3D_PATH");
    if (!dir || !dir[0]) {
        std::string own = tt_bundled_path(TT_64 ? "vkd3d/x64/libvkd3d-utils.so.1" : "vkd3d/x86/libvkd3d-utils.so.1");
        if (!own.empty())
            if (void *lib = open_dir(own.substr(0, own.size() - strlen("libvkd3d-utils.so.1")))) return lib;
        if (void *lib = dlopen("libvkd3d-utils.so.1", RTLD_NOW | RTLD_LOCAL)) return lib;
        const char *e = dlerror();
        tt_log("d3dcompiler: library path: %s%s\n", e ? e : "?", own.empty() ? "; no bundled copy (make deps)" : "");
        return nullptr;
    }
    if (!strcmp(dir, "0")) { tt_log("d3dcompiler: disabled by TITANIA_VKD3D_PATH=0\n"); return nullptr; }
    if (dir[0] != '/') { tt_log("d3dcompiler: TITANIA_VKD3D_PATH=%s is not an absolute path\n", dir); return nullptr; }
    std::string d(dir);
    if (d.back() != '/') d += '/';
    return open_dir(d);
}

bool load()
{
    tt::SysvScopedLock lk(vk_lock);
    if (!vk.tried) {
        vk.tried = true;
        vk.lib = open_lib();
        if (vk.lib) {
#define SYM(f, n) vk.f = (decltype(vk.f))dlsym(vk.lib, n)
            SYM(compile2, "D3DCompile2VKD3D"); SYM(preprocess, "D3DPreprocessVKD3D"); SYM(reflect, "D3DReflectVKD3D");
            SYM(create_blob, "D3DCreateBlob"); SYM(blob_part, "D3DGetBlobPart"); SYM(debug_info, "D3DGetDebugInfo");
            SYM(input_sig, "D3DGetInputSignatureBlob"); SYM(output_sig, "D3DGetOutputSignatureBlob");
            SYM(io_sig, "D3DGetInputAndOutputSignatureBlob"); SYM(strip, "D3DStripShader"); SYM(disassemble, "D3DDisassemble");
            SYM(preprocess47, "D3DPreprocess"); SYM(reflect47, "D3DReflect");
#undef SYM
            if (!vk.compile2 || !vk.create_blob) { dlclose(vk.lib); vk.lib = nullptr; }
            else if (!vk.reflect)
                tt_log("d3dcompiler: libvkd3d-utils older than vkd3d 2.1 (no D3DReflectVKD3D): ID3D11ShaderReflection is a "
                       "wrapper of its ID3D12ShaderReflection, the 46 and 47 compilers reflect alike\n");
        }
        if (!vk.lib)
            tt_log("d3dcompiler: no usable %s-bit libvkd3d-utils.so.1 (install %s); D3DCompile, D3DPreprocess, D3DReflect and "
                   "D3DDisassemble fail with ERROR_MOD_NOT_FOUND\n", sizeof(void *) == 8 ? "64" : "32", VKD3D_PACKAGE);
    }
    return vk.lib != nullptr;
}

/* ---- Windows-path file access through kernel32 ---- */
#define K32_FN(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "kernel32", "" name); })
bool read_file(const std::u16string &path, tt::TryBuf &out, DWORD *err)
{
    auto cf = K32_FN("CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto sz = K32_FN("GetFileSizeEx", BOOL (WINAPI *)(HANDLE, int64_t *));
    auto ch = K32_FN("CloseHandle", BOOL (WINAPI *)(HANDLE));
    auto gle = K32_FN("GetLastError", DWORD (WINAPI *)(void));
    HANDLE h = cf((const WCHAR *)path.c_str(), 0x80000000 /* GENERIC_READ */, 1 /* SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { *err = gle(); return false; }
    int64_t s = 0;
    out.drop_front(out.size());
    bool ok = sz(h, &s) && s >= 0 && (uint64_t)s <= (uint64_t)SIZE_MAX;
    if (!ok) {
        DWORD e = gle();
        *err = e ? e : (s < 0 ? 1u /* ERROR_INVALID_FUNCTION */ : 8u /* ERROR_NOT_ENOUGH_MEMORY */);
        ch(h);
        return false;
    }
    if (s > 0) {
        constexpr size_t CHUNK = 65536u;
        char *buf = (char *)malloc(CHUNK);
        if (!buf) { *err = 8u /* ERROR_NOT_ENOUGH_MEMORY */; ch(h); return false; }
        uint64_t rem = (uint64_t)s;
        while (rem > 0) {
            DWORD want = rem > CHUNK ? (DWORD)CHUNK : (DWORD)rem;
            DWORD got = 0;
            if (!tt_file_read_host(h, buf, want, &got, nullptr) || !got) {
                DWORD e = gle();
                *err = e ? e : 1u;
                free(buf);
                out.drop_front(out.size());
                ch(h);
                return false;
            }
            if (!out.append(buf, got)) {
                *err = 8u /* ERROR_NOT_ENOUGH_MEMORY */;
                free(buf);
                out.drop_front(out.size());
                ch(h);
                return false;
            }
            rem -= got;
        }
        free(buf);
    }
    ch(h);
    return true;
}
bool try_dir_of(const std::u16string &p, std::u16string &out)
{
    out.clear();
    size_t s = p.find_last_of(u"\\/");
    if (s == std::u16string::npos) return true;
    if (!tt::try_str_reserve(out, s + 1)) return false;
    out.assign(p.data(), s + 1);
    return true;
}
bool absolute(const std::u16string &p) { return (p.size() > 1 && p[1] == u':') || (!p.empty() && (p[0] == u'\\' || p[0] == u'/')); }

/* D3D_COMPILE_STANDARD_FILE_INCLUDE: "file" and <file> are looked up next to the including file
 * (the main file's directory for the first level), then in the current directory */
struct std_include final : ID3DInclude_ {
    std::u16string base;
    struct opened {
        void *buf = nullptr;
        UINT len = 0;
        std::u16string dir;
        ~opened() { if (buf) tt_heap_free(buf); }
    };
    std::vector<opened *> files;
    HRESULT WINAPI Open(int type, const char *name, const void *parent, const void **data, UINT *bytes) override
    {
        (void)type;
        if (!name || !data || !bytes ||
            !tt_mem_writable(data, sizeof(*data)) || !tt_mem_writable(bytes, sizeof(*bytes)))
            return E_INVALIDARG_;
        std::string name_a;
        bool name_oom = false;
        if (!tt_peek_guest_astr(name, name_a, false, &name_oom))
            return name_oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
        /* #include "..." codepage inside HLSL source is unrecorded on Windows; keep main's UTF-8 decode. */
        std::u16string n;
        if (!tt_utf8_to_u16(name_a.data(), name_a.size(), n)) return E_OUTOFMEMORY_;
        const std::u16string *dir = &base;
        for (auto *f : files) if (parent && f->buf == parent) dir = &f->dir;
        tt::TryBuf tmp;
        DWORD err = 0;
        bool abs_n = absolute(n);
        std::u16string path;
        if (!abs_n) {
            size_t plen = 0;
            if (!tt::checked_add(dir->size(), n.size(), &plen) || !tt::try_str_reserve(path, plen))
                return E_OUTOFMEMORY_;
            path.assign(*dir);
            path.append(n);
        }
        const std::u16string &open_path = abs_n ? n : path;
        bool used_fallback = false;
        if (!read_file(open_path, tmp, &err)) {
            if (!dir->empty() && !abs_n && read_file(n, tmp, &err)) {
                used_fallback = true;
            } else {
                return hr_from_win32(err);
            }
        }
        if (tmp.size() > UINT32_MAX) return E_OUTOFMEMORY_;
        opened *o = new (std::nothrow) opened();
        if (!o) return E_OUTOFMEMORY_;
        size_t sz = tmp.size();
        o->buf = tt_heap_alloc(sz ? sz : 1u, sz == 0);   /* non-null <2 GiB pointer even for empty files */
        if (!o->buf) { delete o; return E_OUTOFMEMORY_; }
        if (sz) memcpy(o->buf, tmp.data(), sz);
        o->len = (UINT)sz;
        if (!try_dir_of((used_fallback || abs_n) ? n : path, o->dir)) { delete o; return E_OUTOFMEMORY_; }
        if (!tt::try_vec_grow(files, files.size() + 1)) { delete o; return E_OUTOFMEMORY_; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<void **>(data)), o->buf)) {
            delete o;
            return E_INVALIDARG_;
        }
        if (!tt::com_poke_u32_ms(bytes, o->len)) {
            (void)tt::com_clear(const_cast<void **>(data));
            delete o;
            return E_INVALIDARG_;
        }
        files.push_back(o);
        return S_OK;
    }
    HRESULT WINAPI Close(const void *data) override
    {
        for (size_t i = 0; i < files.size(); i++) if (files[i]->buf == data) { delete files[i]; files.erase(files.begin() + (long)i); return S_OK; }
        return E_FAIL_;
    }
    ~std_include() { for (auto *f : files) delete f; }
};
ID3DInclude_ *const STANDARD_INCLUDE = (ID3DInclude_ *)(ULONG_PTR)1;

/* ---- ID3DBlob of our own (D3DCreateBlob, D3DSetBlobPart): works without vkd3d ---- */
TT_GUID(IID_ID3D10Blob_, 0x8ba5fb08, 0x5195, 0x40e2, 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02);
struct blob final : tt::Com<blob, ID3DBlob_> {
    void *p = nullptr;
    SIZE_T n = 0;
    ~blob() { if (p) tt_heap_free(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10Blob_ }); }
    void *WINAPI GetBufferPointer() override { return p; }
    SIZE_T WINAPI GetBufferSize() override { return n; }
};
HRESULT new_blob_impl(const void *src, size_t n, ID3DBlob_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    blob *b = new (std::nothrow) blob();
    if (!b || !(b->p = tt_heap_alloc(n ? n : 1, true))) { if (b) b->Release(); return E_OUTOFMEMORY_; }
    b->n = n;
    if (src && n) memcpy(b->p, src, n);
    return tt::com_publish_owned(out, b);
}

/* ---- DXBC container: "DXBC", 16-byte checksum, version 1, total size, chunk count, chunk offsets;
 * each chunk is a FourCC, its size and its data ---- */
constexpr uint32_t TAG_DXBC = 0x43425844, TAG_PRIV = 0x56495250, TAG_SHDR = 0x52444853, TAG_SHEX = 0x58454853;
constexpr int BLOB_PRIVATE_DATA = 10;
constexpr UINT STRIP_PRIVATE_DATA = 8;
using chunk = dxbc_chunk;
inline uint32_t rd32(const unsigned char *p) { return tt_rd32_le(p); }
inline void wr32(unsigned char *p, uint32_t v) { tt_wr32_le(p, v); }
/* the checksum: MD5 over everything after it, with DXBC's own final block (bit count first, then
 * the bytes left over, 0x80, zeros, and bit count / 4 | 1 in the last word) */
struct md5 {
    uint32_t s[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    void block(const unsigned char *p)
    {
        static const uint32_t K[64] = {
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af,
            0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
            0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
            0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
            0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97,
            0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
            0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391 };
        static const unsigned char R[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
        uint32_t x[16], a = s[0], b = s[1], c = s[2], d = s[3];
        for (int i = 0; i < 16; i++) x[i] = rd32(p + 4 * i);
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | (~b & d); g = (uint32_t)i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5u * (uint32_t)i + 1) & 15; }
            else if (i < 48) { f = b ^ c ^ d; g = (3u * (uint32_t)i + 5) & 15; }
            else { f = c ^ (b | ~d); g = (7u * (uint32_t)i) & 15; }
            f += a + K[i] + x[g];
            unsigned r = R[(i >> 4) * 4 + (i & 3)];
            a = d; d = c; c = b; b += (f << r) | (f >> (32 - r));
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    }
};
void dxbc_checksum_compute(const unsigned char *d, size_t n, unsigned char out[16])
{
    md5 m;
    const unsigned char *p = d + 20;
    size_t len = n - 20, full = len & ~(size_t)63, left = len - full;
    for (size_t i = 0; i < full; i += 64) m.block(p + i);
    uint32_t bits = (uint32_t)(len * 8);
    unsigned char b[64] = {};
    if (left >= 56) {
        memcpy(b, p + full, left);
        b[left] = 0x80;
        m.block(b);
        memset(b, 0, sizeof b);
        wr32(b, bits);
    } else {
        wr32(b, bits);
        memcpy(b + 4, p + full, left);
        b[4 + left] = 0x80;
    }
    wr32(b + 60, (bits >> 2) | 1);
    m.block(b);
    for (int i = 0; i < 4; i++) wr32(out + 4 * i, m.s[i]);
}
void dxbc_checksum(unsigned char *d, size_t n) { dxbc_checksum_compute(d, n, d + 4); }
/* Shared SM4/SM5 SHDR/SHEX bytecode helpers used by fix_dxbc_uint_neg and fix_dxbc_sig_masks */
struct Sm4Op {
    uint32_t off = 0, len = 0, tok = 0;
    uint32_t type = 0, dim = 0, reg = 0, sel_mode = 0, num_comp = 0;
    uint8_t mask = 0;
    bool direct = true, ext = false, is_swizzle = false;
};
static bool sm4_skip_ext(const unsigned char *shdr, uint32_t tok, uint32_t &cur, uint32_t end)
{
    uint32_t ext = tok >> 31;
    while (ext && cur < end) ext = rd32(shdr + 4 * cur++) >> 31;
    return ext == 0;
}
static bool sm4_parse_op(const unsigned char *shdr, uint32_t &cur, uint32_t end, Sm4Op &op)
{
    if (cur >= end) return false;
    op = Sm4Op();
    op.off = cur;
    uint32_t tok = rd32(shdr + 4 * cur++);
    op.tok = tok;
    op.num_comp = tok & 3u;
    op.sel_mode = (tok >> 2) & 3u;
    op.type = (tok >> 12) & 0xffu;
    op.dim = (tok >> 20) & 3u;
    op.ext = (tok >> 31) != 0;
    if (!sm4_skip_ext(shdr, tok, cur, end)) return false;
    if (op.type == 4 /* IMM32 */) {
        uint32_t cnt = (op.num_comp == 1) ? 1u : (op.num_comp == 2 ? 4u : 0u);
        if (cur + cnt > end) return false;
        cur += cnt;
        op.len = cur - op.off;
        return true;
    }
    if (op.type == 5 /* IMM64 */) {
        uint32_t cnt = (op.num_comp == 1) ? 2u : (op.num_comp == 2 ? 4u : 0u); /* 4 components = a dvec2: 2 doubles */
        if (cur + cnt > end) return false;
        cur += cnt;
        op.len = cur - op.off;
        return true;
    }
    if (op.num_comp == 0 && (op.type == 14 || op.type == 21 || op.type == 26 || op.type == 27)) op.mask = 0x1;
    else if (op.num_comp == 1) op.mask = 0x1;
    else if (op.num_comp == 2) {
        if (op.sel_mode == 0) op.mask = (uint8_t)((tok >> 4) & 0xfu);
        else if (op.sel_mode == 1) { op.is_swizzle = true; op.mask = 0xf; }
        else if (op.sel_mode == 2) op.mask = (uint8_t)(1u << ((tok >> 4) & 3u));
    }
    for (uint32_t k = 0; k < op.dim; k++) {
        uint32_t rep = (tok >> (22 + 3 * k)) & 7u;
        if (rep == 0 /* IMM32 */) {
            if (cur >= end) return false;
            op.reg = rd32(shdr + 4 * cur++);
        } else if (rep == 1 /* IMM64 */) {
            if (cur + 2 > end) return false;
            cur += 2;
            op.direct = false;
        } else {
            op.direct = false;
            return false; /* relative indexing: abort conservatively */
        }
    }
    op.len = cur - op.off;
    return true;
}
static uint32_t sm4_n_dst(uint32_t opc)
{
    bool no_dst = (opc == 0x03 /* BREAKC */ || opc == 0x04 /* CALL */ || opc == 0x05 /* CALLC */ ||
                   opc == 0x08 /* CONTINUEC */ || opc == 0x09 /* CUT */ || opc == 0x0d /* DISCARD */ ||
                   opc == 0x13 /* EMIT */ || opc == 0x14 /* EMITTHENCUT */ || opc == 0x1f /* IF */ ||
                   opc == 0x3e /* RET */ || opc == 0x3f /* RETC */ || opc == 0x4c /* SWITCH */ ||
                   opc == 0x75 /* EMIT_STREAM */ || opc == 0x76 /* CUT_STREAM */ || opc == 0x77 /* EMITTHENCUT_STREAM */);
    if (no_dst) return 0u;
    return (opc == 0x26 /* IMUL */ || opc == 0x4d /* SINCOS */ || opc == 0x4e /* UDIV */ ||
            opc == 0x51 /* UMUL */ || opc == 0x71 /* SWAPC */ || opc == 0x82 /* UADDC */ ||
            opc == 0x83 /* USUBB */) ? 2u : 1u;
}
static uint8_t sm4_fixed_src_lanes(uint32_t opc)
{
    bool tex_all = (opc >= 0x45 && opc <= 0x4a) /* SAMPLE* */ || opc == 0x2d /* LD */ || opc == 0x2e /* LD_MS */ ||
                   opc == 0x6c /* LOD */ || opc == 0x6d /* GATHER4 */ || (opc >= 0x7e && opc <= 0x80) /* GATHER4_* */;
    return tex_all ? 0xf : (opc == 0x0f /* DP2 */) ? 0x3 : (opc == 0x10 /* DP3 */) ? 0x7 : (opc == 0x11 /* DP4 */) ? 0xf : 0;
}

/* vkd3d-shader 2.1 lowers HLSL `float - uint` (and `float - int`) as `float + (-uint)` before
 * promoting the integer operand to float, emitting `ineg rD, src; utof/itof dst, rD` which wraps
 * unsigned values through 2^32 (and INT_MIN to INT_MIN) instead of negating after conversion.
 * Rewrite those SM4/SM5 bytecode pairs so conversion happens on the un-negated source followed by
 * IEEE float negation (`mov dst, -dst` / `-rD`).
 * shortcut: explicit `float(-u)` emits identical `ineg; utof` in vkd3d-shader 2.1, distinguish in HLSL AST when packaging/vkd3d.sh is patched. */
static void fix_dxbc_uint_neg(ID3DBlob_ **blob_p)
{
    if (!blob_p || !*blob_p) return;
    ID3DBlob_ *blob = *blob_p;
    const unsigned char *d = (const unsigned char *)blob->GetBufferPointer();
    size_t n = blob->GetBufferSize();
    std::vector<tt_d3dc::dxbc_chunk> chunks;
    if (!tt_d3dc::parse_dxbc(d, n, chunks)) return;
    int sh_idx = -1;
    for (size_t i = 0; i < chunks.size(); i++)
        if (chunks[i].tag == 0x52444853u /* SHDR */ || chunks[i].tag == 0x58454853u /* SHEX */) { sh_idx = (int)i; break; }
    if (sh_idx < 0 || chunks[sh_idx].size < 8 || (chunks[sh_idx].size & 3u)) return;
    const unsigned char *shdr = chunks[sh_idx].data;
    uint32_t nwords = chunks[sh_idx].size / 4;
    uint32_t prog_words = rd32(shdr + 4);
    if (prog_words < 2 || prog_words > nwords) return;
    auto rd_w = [&](uint32_t idx) -> uint32_t { return rd32(shdr + (size_t)idx * 4u); };

    struct Inst {
        uint32_t pos = 0, len = 0, opc = 0, tok = 0;
        uint32_t n_dst = 0, n_ops = 0;
        Sm4Op ops[8];
        bool non_exec = false, barrier = false;
    };

    bool has_ineg = false;
    uint32_t max_temp = 0;
    std::vector<Inst> insts;
    for (uint32_t pos = 2; pos < prog_words;) {
        uint32_t tok = rd_w(pos);
        uint32_t opc = tok & 0x7ffu;
        Inst in;
        in.pos = pos; in.opc = opc; in.tok = tok;
        if (opc == 53 /* CUSTOMDATA */) {
            if (pos + 1 >= prog_words) return;
            uint32_t clen = rd_w(pos + 1);
            if (clen < 2 || clen > prog_words - pos) return;
            in.len = clen; in.non_exec = true;
            if (!tt::try_vec_grow(insts, insts.size() + 1u)) return;
            insts.push_back(in);
            pos += clen;
            continue;
        }
        uint32_t ilen = (tok >> 24) & 0x7fu;
        if (ilen == 0 || ilen > prog_words - pos) return;
        in.len = ilen;
        if (opc == 0x28 /* INEG */) has_ineg = true;
        if (tt_d3dc::is_sm4_non_exec_opcode(opc)) {
            in.non_exec = true;
        } else {
            in.barrier = (opc == 0x02 || opc == 0x03 || opc == 0x04 || opc == 0x05 || opc == 0x06 ||
                          opc == 0x07 || opc == 0x08 || opc == 0x0b || opc == 0x12 || opc == 0x15 ||
                          opc == 0x16 || opc == 0x17 || opc == 0x1f || opc == 0x2c || opc == 0x30 ||
                          opc == 0x3e || opc == 0x3f || opc == 0x4c || opc == 0x70 || opc == 0x71);
            in.n_dst = sm4_n_dst(opc);
            uint32_t cur = pos + 1, end = pos + ilen;
            if (!sm4_skip_ext(shdr, tok, cur, end)) return;
            while (cur < end) {
                if (in.n_ops >= 8) return;
                Sm4Op &op = in.ops[in.n_ops++];
                if (!sm4_parse_op(shdr, cur, end, op)) return;
                if (op.type == 0 /* TEMP */ && op.direct) {
                    if (op.reg >= 4096) return;
                    if (op.reg + 1u > max_temp) max_temp = op.reg + 1u;
                }
            }
        }
        if (!tt::try_vec_grow(insts, insts.size() + 1u)) return;
        insts.push_back(in);
        pos += ilen;
    }
    if (!has_ineg || !max_temp) return;

    auto lane_of = [](const Sm4Op &op, int lane) -> int {
        if (op.num_comp == 1) return 0;
        if (op.sel_mode == 1) return (int)((op.tok >> (4 + 2 * lane)) & 3u);
        if (op.sel_mode == 2) return (int)((op.tok >> 4) & 3u);
        return lane;
    };
    auto src_read_mask = [&](const Inst &in, uint32_t oi) -> uint8_t {
        const Sm4Op &op = in.ops[oi];
        if (op.num_comp == 1) return 0x1;
        if (op.sel_mode == 2) return (uint8_t)(1u << ((op.tok >> 4) & 3u));
        if (op.sel_mode != 1) return op.mask;
        uint8_t dmask = 0;
        for (uint32_t k = 0; k < in.n_dst && k < in.n_ops; k++)
            if (in.ops[k].type != 13 /* NULL */) dmask |= in.ops[k].mask;
        uint8_t fl = sm4_fixed_src_lanes(in.opc);
        uint8_t lanes = fl ? fl : (dmask ? dmask : 0xf);
        uint8_t rm = 0;
        for (int c = 0; c < 4; c++) if (lanes & (1u << c)) rm |= (uint8_t)(1u << ((op.tok >> (4 + 2 * c)) & 3u));
        return rm;
    };
    auto inst_reads_temp = [&](const Inst &in, uint32_t reg, uint8_t mask) -> bool {
        if (in.non_exec) return false;
        for (uint32_t oi = in.n_dst; oi < in.n_ops; oi++) {
            const Sm4Op &op = in.ops[oi];
            if (op.type == 0 /* TEMP */ && (!op.direct || (op.reg == reg && (src_read_mask(in, oi) & mask)))) return true;
        }
        return false;
    };
    auto inst_writes_temp_mask = [&](const Inst &in, uint32_t reg) -> uint8_t {
        if (in.non_exec) return 0;
        uint8_t wm = 0;
        for (uint32_t oi = 0; oi < in.n_dst && oi < in.n_ops; oi++) {
            const Sm4Op &op = in.ops[oi];
            if (op.type == 0 /* TEMP */ && op.direct && op.reg == reg) wm |= op.mask;
        }
        return wm;
    };
    auto self_swiz_tok = [](const Sm4Op &dst) -> uint32_t {
        int first = 0;
        for (int c = 0; c < 4; c++) if (dst.mask & (1u << c)) { first = c; break; }
        uint32_t swiz = 0;
        for (int c = 0; c < 4; c++) swiz |= (uint32_t)((dst.mask & (1u << c)) ? c : first) << (2 * c);
        return (2u /* 4-comp */) | (1u << 2 /* SWIZZLE */) | (swiz << 4) | (1u << 20 /* 1D */);
    };
    auto make_self_neg_mov = [&](const Sm4Op &dst, uint32_t sat, std::vector<uint32_t> &out) -> bool {
        if (!tt::try_vec_grow(out, out.size() + 6u)) return false;
        uint32_t stok = self_swiz_tok(dst);
        out.push_back((6u << 24) | sat | 0x36u /* MOV */);
        out.push_back(dst.tok);
        out.push_back(dst.reg);
        out.push_back(stok | 0x80000000u);
        out.push_back(0x00000041u /* EXT_OPERAND_MODIFIER | NEG */);
        out.push_back(dst.reg);
        return true;
    };

    struct NegDef {
        int ni = -1;
        int src_temp = -1;
        uint8_t src_rmask = 0;
        bool src_clobbered = false;
    };
    std::vector<NegDef> defs;
    size_t defs_n = 0;
    if (!tt::checked_mul((size_t)max_temp, (size_t)4u, &defs_n) || !tt::try_vec_grow(defs, defs_n)) return;
    defs.resize(defs_n);
    auto def_at = [&](uint32_t r, int c) -> NegDef & { return defs[(size_t)r * 4u + (size_t)c]; };
    std::vector<uint8_t> ineg_other_use;
    std::vector<std::vector<uint32_t>> repl;
    std::vector<uint8_t> replaced;
    if (!tt::try_vec_grow(ineg_other_use, insts.size()) || !tt::try_vec_grow(repl, insts.size()) ||
        !tt::try_vec_grow(replaced, insts.size())) return;
    ineg_other_use.resize(insts.size(), 0);
    repl.resize(insts.size());
    replaced.resize(insts.size(), 0);
    bool changed = false;

    for (size_t ii = 0; ii < insts.size(); ii++) {
        const Inst &in = insts[ii];
        if (in.non_exec) continue;
        if (in.barrier) {
            std::fill(defs.begin(), defs.end(), NegDef());
            continue;
        }
        bool matched_tof = false;
        if ((in.opc == 0x56 /* UTOF */ || in.opc == 0x2b /* ITOF */) && !(in.tok & ~0x7f0027ffu) && in.n_ops == 2) {
            const Sm4Op &dst = in.ops[0], &src = in.ops[1];
            uint32_t sat = in.tok & 0x2000u; /* D3D10_SB_INSTRUCTION_SATURATE_MASK */
            if (dst.direct && dst.num_comp == 2 && dst.sel_mode == 0 && dst.mask && !dst.ext &&
                src.type == 0 /* TEMP */ && src.direct && src.reg < max_temp && !src.ext && src.num_comp == 2) {
                int ni = -1;
                bool ok = true;
                for (int c = 0; c < 4; c++) {
                    if (!(dst.mask & (1u << c))) continue;
                    int k = lane_of(src, c);
                    if (def_at(src.reg, k).ni < 0) { ok = false; break; }
                    if (ni < 0) ni = def_at(src.reg, k).ni;
                    else if (def_at(src.reg, k).ni != ni) { ok = false; break; }
                }
                if (ok && ni >= 0 && !replaced[(size_t)ni]) {
                    const Inst &nin = insts[(size_t)ni];
                    const Sm4Op &ndst = nin.ops[0], &nsrc = nin.ops[1];
                    uint8_t nmask = ndst.mask;
                    bool used_before = ineg_other_use[(size_t)ni] != 0;
                    bool clobbered = false;
                    for (int c = 0; c < 4; c++) if ((nmask & (1u << c)) && def_at(src.reg, c).ni == ni)
                        clobbered |= def_at(src.reg, c).src_clobbered;
                    /* Check whether any lane of rD.nmask is read after ii before overwrite/ret */
                    bool used_after = false;
                    uint8_t live = nmask;
                    if (dst.type == 0 && dst.reg == src.reg) live &= (uint8_t)~dst.mask;
                    for (size_t jj = ii + 1; live && jj < insts.size(); jj++) {
                        if (insts[jj].non_exec) continue;
                        if (inst_reads_temp(insts[jj], src.reg, live)) { used_after = true; break; }
                        if (insts[jj].opc == 0x3e /* RET */) break;
                        if (insts[jj].barrier) { used_after = true; break; }
                        live &= (uint8_t)~inst_writes_temp_mask(insts[jj], src.reg);
                    }
                    if (!used_before && !used_after) {
                        /* Case A: turn `ineg rD, src` -> `utof/itof rD, src`, and `utof/itof[_sat] dst, rD` -> `mov[_sat] dst, -rD` */
                        std::vector<uint32_t> nwords_new;
                        if (!tt::try_vec_grow(nwords_new, nin.len)) return;
                        nwords_new.push_back((nin.tok & ~0x7ffu) | in.opc);
                        for (uint32_t w = 1; w < nin.len; w++) nwords_new.push_back(rd_w(nin.pos + w));

                        std::vector<uint32_t> iwords_new;
                        size_t ineed = (size_t)3u + (size_t)dst.len + (src.len > 1u ? (size_t)(src.len - 1u) : 0u);
                        if (!tt::try_vec_grow(iwords_new, ineed)) return;
                        iwords_new.push_back(((in.len + 1u) << 24) | sat | 0x36u /* MOV */);
                        for (uint32_t w = 0; w < dst.len; w++) iwords_new.push_back(rd_w(dst.off + w));
                        iwords_new.push_back(src.tok | 0x80000000u);
                        iwords_new.push_back(0x00000041u /* EXT_OPERAND_MODIFIER | NEG */);
                        for (uint32_t w = 1; w < src.len; w++) iwords_new.push_back(rd_w(src.off + w));
                        repl[(size_t)ni] = std::move(nwords_new);
                        replaced[(size_t)ni] = 1;
                        repl[ii] = std::move(iwords_new);
                        replaced[ii] = 1;
                        changed = true;
                        matched_tof = true;
                    } else if (dst.type == 0 /* TEMP */ && dst.dim == 1 && dst.reg < max_temp) {
                        bool nsrc_immut = (nsrc.type == 1 /* INPUT */ || nsrc.type == 8 /* CBUFFER */ ||
                                           nsrc.type == 9 /* TBUFFER */ || nsrc.type == 11 /* PRIMID */ ||
                                           (nsrc.type >= 32 && nsrc.type <= 36));
                        bool can_b1 = !clobbered && !nsrc.ext && (nsrc.num_comp == 2 || nsrc.num_comp == 1) &&
                                      (nsrc.type == 0 /* tracked TEMP */ || nsrc_immut);
                        std::vector<uint32_t> iwords_new;
                        if (can_b1) {
                            /* Case B1: keep `ineg` for other readers, convert un-negated nsrc then float-negate */
                            uint32_t new_stok = nsrc.tok;
                            if (nsrc.num_comp == 2) {
                                int first_m = 0; bool have_first = false;
                                int mapped[4] = {};
                                for (int c = 0; c < 4; c++) {
                                    if (!(dst.mask & (1u << c))) continue;
                                    int m = lane_of(nsrc, lane_of(src, c));
                                    mapped[c] = m;
                                    if (!have_first) { first_m = m; have_first = true; }
                                }
                                uint32_t swiz = 0;
                                for (int c = 0; c < 4; c++) swiz |= (uint32_t)((dst.mask & (1u << c)) ? mapped[c] : first_m) << (2 * c);
                                new_stok = (nsrc.tok & ~0xffcu) | (1u << 2 /* SWIZZLE */) | (swiz << 4);
                            }
                            uint32_t ulen = 1u + dst.len + nsrc.len;
                            size_t b1_need = (size_t)8u + (size_t)dst.len + (nsrc.len > 1u ? (size_t)(nsrc.len - 1u) : 0u);
                            if (!tt::try_vec_grow(iwords_new, b1_need)) return;
                            iwords_new.push_back((ulen << 24) | in.opc);
                            for (uint32_t w = 0; w < dst.len; w++) iwords_new.push_back(rd_w(dst.off + w));
                            iwords_new.push_back(new_stok);
                            for (uint32_t w = 1; w < nsrc.len; w++) iwords_new.push_back(rd_w(nsrc.off + w));
                            if (!make_self_neg_mov(dst, sat, iwords_new)) return;
                        } else {
                            /* Case B2: nsrc clobbered/mutable; recover exact x = ineg(ineg(x)) from rD, convert, then float-negate */
                            uint32_t ilen2 = 1u + dst.len + src.len;
                            size_t b2_need = (size_t)12u + (size_t)dst.len + (size_t)src.len;
                            if (!tt::try_vec_grow(iwords_new, b2_need)) return;
                            iwords_new.push_back((ilen2 << 24) | 0x28u /* INEG */);
                            for (uint32_t w = 0; w < dst.len; w++) iwords_new.push_back(rd_w(dst.off + w));
                            for (uint32_t w = 0; w < src.len; w++) iwords_new.push_back(rd_w(src.off + w));
                            iwords_new.push_back((5u << 24) | in.opc);
                            iwords_new.push_back(dst.tok);
                            iwords_new.push_back(dst.reg);
                            iwords_new.push_back(self_swiz_tok(dst));
                            iwords_new.push_back(dst.reg);
                            if (!make_self_neg_mov(dst, sat, iwords_new)) return;
                        }
                        repl[ii] = std::move(iwords_new);
                        replaced[ii] = 1;
                        changed = true;
                        matched_tof = true;
                    }
                }
            }
        }
        /* Mark non-matched reads on tracked `ineg` destinations (keyed by ni so partial overwrites cannot clear it) */
        if (!matched_tof) {
            for (uint32_t oi = in.n_dst; oi < in.n_ops; oi++) {
                const Sm4Op &op = in.ops[oi];
                if (op.type != 0 /* TEMP */) continue;
                if (!op.direct) {
                    for (const NegDef &nd : defs) if (nd.ni >= 0) ineg_other_use[(size_t)nd.ni] = 1;
                } else if (op.reg < max_temp) {
                    uint8_t rm = src_read_mask(in, oi);
                    for (int c = 0; c < 4; c++) if ((rm & (1u << c)) && def_at(op.reg, c).ni >= 0)
                        ineg_other_use[(size_t)def_at(op.reg, c).ni] = 1;
                }
            }
        }
        /* Invalidate definitions overwritten by this instruction's dsts and mark clobbered sources */
        for (uint32_t oi = 0; oi < in.n_dst && oi < in.n_ops; oi++) {
            const Sm4Op &op = in.ops[oi];
            if (op.type != 0 /* TEMP */) continue;
            if (!op.direct) {
                std::fill(defs.begin(), defs.end(), NegDef());
            } else if (op.reg < max_temp) {
                for (int c = 0; c < 4; c++) if (op.mask & (1u << c)) def_at(op.reg, c) = NegDef();
                for (NegDef &nd : defs)
                    if (nd.ni >= 0 && nd.src_temp == (int)op.reg && (nd.src_rmask & op.mask))
                        nd.src_clobbered = true;
            }
        }
        /* Record new `ineg rD, src` definitions */
        if (in.opc == 0x28 /* INEG */ && !(in.tok & ~0x7f0007ffu) && in.n_ops == 2) {
            const Sm4Op &dst = in.ops[0], &src = in.ops[1];
            if (dst.type == 0 /* TEMP */ && dst.direct && dst.reg < max_temp && dst.num_comp == 2 && dst.sel_mode == 0 && dst.mask && !dst.ext && !src.ext) {
                int st = (src.type == 0 && src.direct && src.reg < max_temp) ? (int)src.reg : -1;
                uint8_t srm = st >= 0 ? src_read_mask(in, 1) : 0;
                bool self_clob = (st == (int)dst.reg && (srm & dst.mask) != 0) || (src.type == 0 && !src.direct);
                for (int c = 0; c < 4; c++) {
                    if (!(dst.mask & (1u << c))) continue;
                    def_at(dst.reg, c) = { (int)ii, st, srm, self_clob };
                }
            }
        }
    }
    if (!changed) return;

    size_t total_out = 2u;
    for (size_t ii = 0; ii < insts.size(); ii++) {
        size_t add = replaced[ii] ? repl[ii].size() : (size_t)insts[ii].len;
        if (!tt::checked_add(total_out, add, &total_out)) return;
    }
    std::vector<uint32_t> out_words;
    if (total_out > UINT32_MAX / 4u || !tt::try_vec_grow(out_words, total_out)) return;
    out_words.push_back(rd_w(0));
    out_words.push_back(0); /* updated below */
    for (size_t ii = 0; ii < insts.size(); ii++) {
        if (replaced[ii]) out_words.insert(out_words.end(), repl[ii].begin(), repl[ii].end());
        else for (uint32_t w = 0; w < insts[ii].len; w++) out_words.push_back(rd_w(insts[ii].pos + w));
    }
    out_words[1] = (uint32_t)out_words.size();
    chunks[sh_idx].data = (const unsigned char *)out_words.data();
    chunks[sh_idx].size = (uint32_t)(out_words.size() * 4u);
    ID3DBlob_ *rebuilt = nullptr;
    if (tt_d3dc::build_dxbc(chunks, &rebuilt) == S_OK && rebuilt) {
        blob->Release();
        *blob_p = rebuilt;
    }
}

/* vkd3d-shader emits declared Mask into ISGN/OSGN ReadWriteMask instead of per-component usage;
 * compute exact SM4/5 input read masks and output unwritten masks from SHDR/SHEX bytecode. */
static void fix_dxbc_sig_masks(ID3DBlob_ *blob)
{
    if (!blob) return;
    unsigned char *d = (unsigned char *)blob->GetBufferPointer();
    size_t n = blob->GetBufferSize();
    if (!d || n < 36 || rd32(d) != TAG_DXBC) return;
    uint32_t total = rd32(d + 24), nchunks = rd32(d + 28);
    if (total < 36 || total > n || nchunks > (total - 32u) / 4u) return;
    unsigned char *isgn = nullptr, *osgn = nullptr, *shdr = nullptr;
    uint32_t isgn_sz = 0, osgn_sz = 0, shdr_sz = 0;
    for (uint32_t i = 0; i < nchunks; i++) {
        uint32_t off = rd32(d + 32u + (size_t)i * 4u);
        if (off > total - 8) return;
        uint32_t tag = rd32(d + off), csz = rd32(d + off + 4);
        if (csz > total - 8 - off) return;
        if (tag == 0x4e475349u /* ISGN */) { isgn = d + off + 8; isgn_sz = csz; }
        else if (tag == 0x4e47534fu /* OSGN */) { osgn = d + off + 8; osgn_sz = csz; }
        else if (tag == 0x52444853u /* SHDR */ || tag == 0x58454853u /* SHEX */) { shdr = d + off + 8; shdr_sz = csz; }
    }
    if (!shdr || shdr_sz < 8 || (!isgn && !osgn)) return;
    uint32_t nwords = shdr_sz / 4;
    uint32_t prog_words = rd32(shdr + 4);
    if (prog_words < 2 || prog_words > nwords) return;
    uint32_t stype = (rd32(shdr) >> 16) & 0xffffu;
    if (stype > 2u) return; /* VS/PS/GS only */

    uint8_t in_read[64] = {}, out_written[64] = {}, temp_written[64] = {};
    bool prim_id_read = false, depth_written = false, cov_written = false, saw_loop = false;
    auto rd_w = [&](uint32_t idx) -> uint32_t { return rd32(shdr + (size_t)idx * 4u); };

    for (uint32_t pos = 2; pos < prog_words;) {
        uint32_t tok = rd_w(pos);
        uint32_t opc = tok & 0x7ffu;
        if (opc == 53 /* CUSTOMDATA */) {
            if (pos + 1 >= prog_words) return;
            uint32_t clen = rd_w(pos + 1);
            if (clen < 2 || clen > prog_words - pos) return;
            pos += clen;
            continue;
        }
        uint32_t ilen = (tok >> 24) & 0x7fu;
        if (ilen == 0 || ilen > prog_words - pos) return;
        uint32_t end = pos + ilen;
        if (!tt_d3dc::is_sm4_non_exec_opcode(opc)) {
            uint32_t cur = pos + 1;
            if (!sm4_skip_ext(shdr, tok, cur, end)) return;
            uint32_t n_dst = sm4_n_dst(opc);
            uint8_t fixed_src_lanes = sm4_fixed_src_lanes(opc);
            if (opc == 0x30 /* LOOP */ || opc == 0x16 /* ENDLOOP */ ||
                opc == 0x04 /* CALL */ || opc == 0x05 /* CALLC */ || opc == 0x70 /* FCALL */) {
                saw_loop = true;
                memset(temp_written, 0xf, sizeof(temp_written));
            }
            uint8_t dst_mask = 0;
            uint32_t oi = 0;
            bool defer_mov_out = false;
            Sm4Op mov_dst = {};
            while (cur < end) {
                Sm4Op op;
                if (!sm4_parse_op(shdr, cur, end, op)) return;
                bool is_dst = oi < n_dst;
                if (is_dst) {
                    if (op.type != 13 /* NULL */) dst_mask |= op.mask;
                    if (opc == 0x36 /* MOV */ && oi == 0 && !saw_loop && op.direct && op.reg < 64 &&
                        (op.type == 2 /* OUTPUT */ || op.type == 0 /* TEMP */)) {
                        defer_mov_out = true;
                        mov_dst = op;
                    } else if (op.type == 2 /* OUTPUT */ && op.direct && op.reg < 64) {
                        out_written[op.reg] |= op.mask;
                    } else if (op.type == 0 /* TEMP */ && op.direct && op.reg < 64) {
                        temp_written[op.reg] |= op.mask;
                    } else if (op.type == 21 || op.type == 26 || op.type == 27) depth_written = true;
                    else if (op.type == 14) cov_written = true;
                } else {
                    if (defer_mov_out && oi == 1) {
                        uint8_t eff = mov_dst.mask;
                        if (op.type == 0 /* TEMP */ && op.direct && op.reg < 64) {
                            uint8_t src_def = temp_written[op.reg];
                            uint32_t sel_mode = (op.tok >> 2) & 3u;
                            eff = 0;
                            for (int c = 0; c < 4; c++) {
                                if (!(mov_dst.mask & (1u << c))) continue;
                                int sc = op.is_swizzle ? (int)((op.tok >> (4 + 2 * c)) & 3u)
                                                       : (sel_mode == 2 ? (int)((op.tok >> 4) & 3u) : c);
                                if (src_def & (1u << sc)) eff |= (uint8_t)(1u << c);
                            }
                        }
                        if (mov_dst.type == 2 /* OUTPUT */) out_written[mov_dst.reg] |= eff;
                        else temp_written[mov_dst.reg] |= eff;
                        defer_mov_out = false;
                    }
                    uint8_t rmask = op.mask;
                    if (op.is_swizzle) {
                        uint8_t lanes = fixed_src_lanes ? fixed_src_lanes : (dst_mask ? dst_mask : 0xf);
                        rmask = 0;
                        for (int c = 0; c < 4; c++)
                            if (lanes & (1u << c)) rmask |= (uint8_t)(1u << ((op.tok >> (4 + 2 * c)) & 3u));
                    }
                    if (op.type == 1 /* INPUT */ && op.direct && op.reg < 64) in_read[op.reg] |= rmask;
                    else if (op.type == 11 /* INPUT_PRIMITIVEID */) prim_id_read = true;
                }
                oi++;
            }
            if (defer_mov_out) {
                if (mov_dst.type == 2) out_written[mov_dst.reg] |= mov_dst.mask;
                else temp_written[mov_dst.reg] |= mov_dst.mask;
            }
        }
        pos = end;
    }

    bool changed = false;
    if (isgn && isgn_sz >= 8) {
        uint32_t cnt = std::min<uint32_t>(rd32(isgn), (isgn_sz - 8u) / 24u);
        for (uint32_t i = 0; i < cnt; i++) {
            unsigned char *e = isgn + 8u + (size_t)i * 24u;
            uint32_t sysv = rd32(e + 8), reg = rd32(e + 16);
            uint8_t mask = e[20], rw = e[21], nw = rw;
            if (reg < 64) nw = (uint8_t)(in_read[reg] & mask);
            else if (sysv == 7 /* PRIMITIVE_ID */) nw = prim_id_read ? (uint8_t)(mask & 1u) : 0;
            if (nw != rw) { e[21] = nw; changed = true; }
        }
    }
    if (osgn && osgn_sz >= 8) {
        uint32_t cnt = std::min<uint32_t>(rd32(osgn), (osgn_sz - 8u) / 24u);
        for (uint32_t i = 0; i < cnt; i++) {
            unsigned char *e = osgn + 8u + (size_t)i * 24u;
            uint32_t sysv = rd32(e + 8), reg = rd32(e + 16);
            uint8_t rw = e[21], nw = rw;
            if (reg < 64) nw = (uint8_t)((~out_written[reg]) & 0xfu);
            else if (sysv == 65 || sysv == 67 || sysv == 68) nw = depth_written ? 0xe : 0xf;
            else if (sysv == 66) nw = cov_written ? 0xe : 0xf;
            if (nw != rw) { e[21] = nw; changed = true; }
        }
    }
    if (changed) dxbc_checksum(d, total);
}

/* no vkd3d: ERROR_MOD_NOT_FOUND with a message blob, as callers print errors->GetBufferPointer() on failure */
HRESULT no_compiler(ID3DBlob_ **errors)
{
    static const char msg[] = "Titania d3dcompiler: no usable libvkd3d-utils.so.1 (install " VKD3D_PACKAGE ")\n";
    if (errors) new_blob_impl(msg, sizeof msg, errors);
    return MOD_NOT_FOUND;
}
/* Proxy for guest ID3DInclude passed to host libvkd3d-utils: enters tt::AppCall around Open/Close
 * (so guest Win32/NT calls do not clobber x86_64 tt_sys_stack) and snapshots returned include bytes. */

struct guest_include_state {
    ID3DInclude_ *inner = nullptr;
    struct opened {
        char *copy = nullptr;
        const void *guest_ptr = nullptr;
        ~opened() { free(copy); }
    };
    std::vector<opened *> files;
    void drain(bool call_close)
    {
        while (!files.empty()) {
            opened *f = files.back();
            files.pop_back();
            const void *gp = f->guest_ptr;
            delete f;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (call_close && inner && tt_probe_com_iface(inner, 2, true)) {
                tt::AppCall app;
                inner->Close(gp);
            }
        }
    }
    ID3DBlob_ *loc_s = nullptr;
    ID3DBlob_ *loc_e = nullptr;
    std::string target_copy, file_copy, entry_copy;
    std::vector<std::string> def_strs;
    std::vector<SHADER_MACRO> def_copy;
    DxbcBuf data_snap, sdata_snap;
    ~guest_include_state() { drain(false); }
};

void guest_inc_unwind(void *p)
{
    auto *st = (guest_include_state *)p;
    if (!st) return;
    if (st->loc_s) { ID3DBlob_ *b = st->loc_s; st->loc_s = nullptr; b->Release(); }
    if (st->loc_e) { ID3DBlob_ *b = st->loc_e; st->loc_e = nullptr; b->Release(); }
    if (!tt_unwind_ending && !st->files.empty()) {
        tt::UnwindUndo retry(st, guest_inc_unwind);
        st->drain(true);
        retry.end();
    }
    delete st;
}

struct guest_include_proxy final : ID3DInclude_ {
    guest_include_state *st;
    explicit guest_include_proxy(guest_include_state *s) : st(s) {}
    struct OpenOut { const void *gdata; UINT gbytes; };
    HRESULT WINAPI Open(int type, const char *name, const void *parent, const void **data, UINT *bytes) override
    {
        if (!data || !bytes ||
            !tt_mem_writable(data, sizeof(*data)) || !tt_mem_writable(bytes, sizeof(*bytes)) ||
            !tt::com_clear(const_cast<void **>(data)) || !tt::com_poke_u32_ms(bytes, 0u))
            return E_INVALIDARG_;
        if (!st || !tt_probe_com_iface(st->inner, 2, true)) return E_FAIL_;
        const void *gparent = parent;
        for (auto *f : st->files) if (parent && f->copy == parent) { gparent = f->guest_ptr; break; }
        char *gname = nullptr;
        if (name) {
            size_t nlen = strlen(name) + 1;
            gname = (char *)tt_heap_alloc(nlen, false);
            if (!gname) return E_OUTOFMEMORY_;
            memcpy(gname, name, nlen);
        }
        tt::UnwindUndo gname_undo(gname, [](void *p) { if (p) tt_heap_free(p); });
        auto *gout = (OpenOut *)tt_heap_alloc(sizeof(OpenOut), true);
        if (!gout) { gname_undo.end(); if (gname) tt_heap_free(gname); return E_OUTOFMEMORY_; }
        tt::UnwindUndo gout_undo(gout, tt_heap_free);
        HRESULT hr = E_FAIL_;
        { tt::AppCall app; hr = st->inner->Open(type, gname, gparent, &gout->gdata, &gout->gbytes); }
        const void *gdata = gout->gdata;
        UINT gbytes = gout->gbytes;
        gout_undo.end();
        tt_heap_free(gout);
        gname_undo.end();
        if (gname) tt_heap_free(gname);
        if (hr < 0) return hr;
        if (gbytes && !gdata) {
            return E_FAIL_;
        }
        auto *o = new (std::nothrow) guest_include_state::opened();
        if (!o || !(o->copy = (char *)malloc(gbytes ? gbytes : 1))) {
            delete o;
            if (gdata && tt_probe_com_iface(st->inner, 2, true)) { tt::AppCall app; st->inner->Close(gdata); }
            return E_OUTOFMEMORY_;
        }
        o->guest_ptr = gdata;
        if (gbytes) {
            if (!tt_peek_copy(o->copy, gdata, gbytes)) {
                delete o;
                if (tt_probe_com_iface(st->inner, 2, true)) { tt::AppCall app; st->inner->Close(gdata); }
                return E_FAIL_;
            }
        } else {
            o->copy[0] = 0;
        }
        if (!tt::try_vec_grow(st->files, st->files.size() + 1u)) {
            delete o;
            if (gdata && tt_probe_com_iface(st->inner, 2, true)) { tt::AppCall app; st->inner->Close(gdata); }
            return E_OUTOFMEMORY_;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<void **>(data)), o->copy)) {
            delete o;
            if (gdata && tt_probe_com_iface(st->inner, 2, true)) { tt::AppCall app; st->inner->Close(gdata); }
            return E_INVALIDARG_;
        }
        if (!tt::com_poke_u32_ms(bytes, gbytes)) {
            (void)tt::com_clear(const_cast<void **>(data));
            delete o;
            if (gdata && tt_probe_com_iface(st->inner, 2, true)) { tt::AppCall app; st->inner->Close(gdata); }
            return E_INVALIDARG_;
        }
        st->files.push_back(o);
        return S_OK;
    }
    HRESULT WINAPI Close(const void *data) override
    {
        if (!st) return E_FAIL_;
        const void *gptr = data;
        for (size_t i = 0; i < st->files.size(); i++) {
            if (st->files[i]->copy == data) {
                gptr = st->files[i]->guest_ptr;
                delete st->files[i];
                st->files.erase(st->files.begin() + (long)i);
                break;
            }
        }
        if (!tt_probe_com_iface(st->inner, 2, true)) return E_FAIL_;
        tt::AppCall app;
        return st->inner->Close(gptr);
    }
};

bool snapshot_macros(const SHADER_MACRO *defs, std::vector<std::string> &strs, std::vector<SHADER_MACRO> &out)
{
    strs.clear();
    out.clear();
    if (!defs) return true;
    struct pair_idx { size_t n, d; bool has_d; };
    tt::TryBuf idx_buf;
    size_t count = 0;
    for (size_t i = 0; ; i++) {
        SHADER_MACRO m{};
        if (!tt_peek_copy(&m, defs + i, sizeof(m))) return false;
        if (!m.Name) break;
        std::string ns, ds;
        if (!tt_read_guest_astr(m.Name, ns, SIZE_MAX)) return false;
        bool has_d = m.Definition != nullptr;
        if (has_d && !tt_read_guest_astr(m.Definition, ds, SIZE_MAX)) return false;
        size_t need_strs = strs.size() + (has_d ? 2u : 1u);
        if (!tt::try_vec_grow(strs, need_strs)) return false;
        size_t ni = strs.size();
        strs.push_back(std::move(ns));
        size_t di = 0;
        if (has_d) { di = strs.size(); strs.push_back(std::move(ds)); }
        pair_idx pi{ ni, di, has_d };
        if (!idx_buf.append(&pi, sizeof pi)) return false;
        count++;
    }
    const auto *idx = (const pair_idx *)idx_buf.data();
    if (!tt::try_vec_grow(out, count + 1u)) return false;
    for (size_t i = 0; i < count; i++)
        out.push_back({ strs[idx[i].n].c_str(), idx[i].has_d ? strs[idx[i].d].c_str() : nullptr });
    out.push_back({ nullptr, nullptr });
    return true;
}

bool snapshot_guest_bytes(const void *src, SIZE_T n, DxbcBuf &out, HRESULT *err_hr)
{
    if (!n) return true;
    if (!src) { *err_hr = E_INVALIDARG_; return false; }
    if (!tt_mem_readable(src, n)) { *err_hr = E_INVALIDARG_; return false; }
    unsigned char *buf = (unsigned char *)malloc(n);
    if (!buf) { *err_hr = E_OUTOFMEMORY_; return false; }
    if (!tt_peek_copy(buf, src, n)) { free(buf); *err_hr = E_INVALIDARG_; return false; }
    free(out.p);
    out.p = buf;
    out.n = n;
    return true;
}

template <unsigned V> HRESULT compile2_impl(const void *data, SIZE_T size, const char *file, const WCHAR *wide_file,
                                            const SHADER_MACRO *defs, ID3DInclude_ *inc, const char *entry, const char *target,
                                            UINT flags, UINT eff, UINT sflags, const void *sdata, SIZE_T ssize,
                                            ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    if ((shader && !tt_mem_writable(shader, sizeof(*shader))) ||
        (errors && !tt_mem_writable(errors, sizeof(*errors))))
        return E_INVALIDARG_;
    if ((shader && !tt::com_clear(shader)) || (errors && !tt::com_clear(errors)))
        return E_INVALIDARG_;
    if (inc && inc != STANDARD_INCLUDE && !tt_probe_com_iface(inc, 2, true)) return E_INVALIDARG_;
    auto *gst = new (std::nothrow) guest_include_state();
    if (!gst) return E_OUTOFMEMORY_;
    gst->inner = (inc && inc != STANDARD_INCLUDE) ? inc : nullptr;
    if (!target || !tt_read_guest_astr(target, gst->target_copy)) { delete gst; return E_INVALIDARG_; }
    if (!data) { delete gst; return size ? D3DERR_INVALIDCALL_ : E_FAIL_; }
    if (file && !tt_read_guest_astr(file, gst->file_copy)) { delete gst; return E_INVALIDARG_; }
    if (entry && !tt_read_guest_astr(entry, gst->entry_copy)) { delete gst; return E_INVALIDARG_; }
    if (!snapshot_macros(defs, gst->def_strs, gst->def_copy)) { delete gst; return E_INVALIDARG_; }
    HRESULT snap_hr = E_INVALIDARG_;
    if (!snapshot_guest_bytes(data, size, gst->data_snap, &snap_hr)) { delete gst; return snap_hr; }
    if (ssize > 0 && !snapshot_guest_bytes(sdata, ssize, gst->sdata_snap, &snap_hr)) { delete gst; return snap_hr; }
    if (!load()) { delete gst; return no_compiler(errors); }
    std_include si;
    guest_include_proxy ginc(gst);
    ID3DInclude_ *use_inc = inc;
    if (inc == STANDARD_INCLUDE) {
        std::u16string wbase;
        if (wide_file) {
            size_t wl = std::char_traits<char16_t>::length((const char16_t *)wide_file);
            if (!tt::try_str_reserve(wbase, wl)) { delete gst; return E_OUTOFMEMORY_; }
            wbase.assign((const char16_t *)wide_file, wl);
        } else if (file && !tt_acp_to_u16(gst->file_copy, wbase)) {
            delete gst; return E_OUTOFMEMORY_;
        }
        if (!try_dir_of(wbase, si.base)) { delete gst; return E_OUTOFMEMORY_; }
        use_inc = &si;
    } else if (inc) {
        use_inc = &ginc;
    }
    ID3DBlob_ **ps = &gst->loc_s;
    ID3DBlob_ **pe = errors ? &gst->loc_e : nullptr;
    const void *use_data = size ? (const void *)gst->data_snap.data() : (const void *)"";
    const void *use_sdata = ssize ? (const void *)gst->sdata_snap.data() : nullptr;
    HRESULT hr = E_FAIL_;
    {
        tt::UnwindUndo ginc_undo(gst, guest_inc_unwind);
        hr = vk.compile2(use_data, size, file ? gst->file_copy.c_str() : nullptr,
                         defs ? gst->def_copy.data() : nullptr, use_inc,
                         entry ? gst->entry_copy.c_str() : nullptr, gst->target_copy.c_str(),
                         flags, eff, sflags, use_sdata, ssize, ps, pe, V);
        ginc_undo.end();
    }
    ID3DBlob_ *bs = *ps, *be = pe ? *pe : nullptr;
    gst->loc_s = nullptr; gst->loc_e = nullptr;
    delete gst;
    if (hr == E_NOTIMPL) hr = D3DERR_INVALIDCALL_;
    if (hr >= 0 && shader && bs) { fix_dxbc_uint_neg(&bs); fix_dxbc_sig_masks(bs); }
    if (shader) {
        if (bs && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(shader), bs)) {
            bs->Release();
            if (be) be->Release();
            return E_INVALIDARG_;
        }
    } else if (bs) {
        bs->Release();
        bs = nullptr;
    }
    if (errors && be && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(errors), be)) {
        be->Release();
        if (shader && bs) { (void)tt::com_clear(shader); bs->Release(); }
        return E_INVALIDARG_;
    }
    return hr;
}
template <unsigned V> HRESULT compile2(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                       const char *entry, const char *target, UINT flags, UINT eff, UINT sflags, const void *sdata,
                                       SIZE_T ssize, ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    return compile2_impl<V>(data, size, file, nullptr, defs, inc, entry, target, flags, eff, sflags, sdata, ssize, shader, errors);
}
template <unsigned V> HRESULT preprocess_impl(const void *d, SIZE_T n, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                              ID3DBlob_ **out, ID3DBlob_ **err)
{
    if ((out && !tt_mem_writable(out, sizeof(*out))) ||
        (err && !tt_mem_writable(err, sizeof(*err))))
        return E_INVALIDARG_;
    if ((out && !tt::com_clear(out)) || (err && !tt::com_clear(err)))
        return E_INVALIDARG_;
    if (!d || !out) return E_INVALIDARG_;
    if (inc && inc != STANDARD_INCLUDE && !tt_probe_com_iface(inc, 2, true)) return E_INVALIDARG_;
    auto *gst = new (std::nothrow) guest_include_state();
    if (!gst) return E_OUTOFMEMORY_;
    gst->inner = (inc && inc != STANDARD_INCLUDE) ? inc : nullptr;
    if (file && !tt_read_guest_astr(file, gst->file_copy)) { delete gst; return E_INVALIDARG_; }
    if (!snapshot_macros(defs, gst->def_strs, gst->def_copy)) { delete gst; return E_INVALIDARG_; }
    HRESULT snap_hr = E_INVALIDARG_;
    if (!snapshot_guest_bytes(d, n, gst->data_snap, &snap_hr)) { delete gst; return snap_hr; }
    if (!load() || (!vk.preprocess && !vk.preprocess47)) { delete gst; return no_compiler(err); }
    std_include si;
    guest_include_proxy ginc(gst);
    ID3DInclude_ *use_inc = inc;
    if (inc == STANDARD_INCLUDE) {
        std::u16string wbase;
        if ((file && !tt_acp_to_u16(gst->file_copy, wbase)) || !try_dir_of(wbase, si.base)) {
            delete gst; return E_OUTOFMEMORY_;
        }
        use_inc = &si;
    } else if (inc) { use_inc = &ginc; }
    const void *use_d = n ? (const void *)gst->data_snap.data() : (const void *)"";
    const char *use_f = file ? gst->file_copy.c_str() : nullptr;
    const SHADER_MACRO *use_defs = defs ? gst->def_copy.data() : nullptr;
    /* vkd3d before 2.1 preprocesses like 47 only; the preprocessor is the same for 46 */
    ID3DBlob_ **po = &gst->loc_s;
    ID3DBlob_ **pe = err ? &gst->loc_e : nullptr;
    HRESULT hr = E_FAIL_;
    {
        tt::UnwindUndo ginc_undo(gst, guest_inc_unwind);
        hr = vk.preprocess ? vk.preprocess(use_d, n, use_f, use_defs, use_inc, po, pe, V)
                           : vk.preprocess47(use_d, n, use_f, use_defs, use_inc, po, pe);
        ginc_undo.end();
    }
    ID3DBlob_ *bo = *po, *be = pe ? *pe : nullptr;
    gst->loc_s = nullptr; gst->loc_e = nullptr;
    delete gst;
    if (bo && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), bo)) {
        bo->Release();
        if (be) be->Release();
        return E_INVALIDARG_;
    }
    if (err && be && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(err), be)) {
        be->Release();
        if (bo) { (void)tt::com_clear(out); bo->Release(); }
        return E_INVALIDARG_;
    }
    return hr;
}
bool append_comments(tt::TryBuf &out, const char *comments);
HRESULT disassemble_dxbc_impl(const void *data, SIZE_T size, UINT flags, const char *comments, ID3DBlob_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    if (!data) return D3DERR_INVALIDCALL_;
    if (!size) return E_INVALIDARG_;
    DxbcBuf snap;
    HRESULT snap_hr = E_INVALIDARG_;
    if (!snapshot_guest_bytes(data, size, snap, &snap_hr)) return snap_hr;
    std::string cmt;
    if (comments && !tt_read_guest_astr(comments, cmt, SIZE_MAX)) return E_INVALIDARG_;
    std::vector<dxbc_chunk> cs;   /* (legacy SM1-3 bytecode has no container) */
    if (snap.size() >= 4 && rd32(snap.data()) == TAG_DXBC && parse_dxbc(snap.data(), snap.size(), cs) && cs.empty())
        return E_FAIL_;           /* a container without chunks (Win11 26100) */
    if (!load() || !vk.disassemble) return MOD_NOT_FOUND;
    ID3DBlob_ *local = nullptr;
    HRESULT hr = vk.disassemble(snap.data(), snap.size(), flags, cmt.empty() ? nullptr : cmt.c_str(), &local);
    if (hr == S_OK && local && !cmt.empty()) {
        const char *txt = (const char *)local->GetBufferPointer();
        SIZE_T len = local->GetBufferSize();
        size_t slen = (txt && len) ? (txt[len - 1] == '\0' ? len - 1 : len) : 0;
        std::string_view body(txt ? txt : "", slen);
        if (body.find(cmt) == std::string_view::npos) {
            tt::TryBuf prefix;
            if (!append_comments(prefix, cmt.c_str())) {
                local->Release();
                return E_OUTOFMEMORY_;
            }
            size_t total = 0, blob_sz = 0;
            if (tt::checked_add(prefix.size(), slen, &total) &&
                tt::checked_add(total, (size_t)1, &blob_sz)) {
                ID3DBlob_ *wrapped = nullptr;
                if (new_blob_impl(nullptr, blob_sz, &wrapped) == S_OK) {
                    char *dst = (char *)wrapped->GetBufferPointer();
                    if (prefix.size()) memcpy(dst, prefix.data(), prefix.size());
                    if (slen) memcpy(dst + prefix.size(), body.data(), slen);
                    dst[total] = '\0';
                    local->Release();
                    local = wrapped;
                }
            }
        }
    }
    if (local && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), local)) {
        local->Release();
        return E_INVALIDARG_;
    }
    return hr;
}
} // namespace

namespace tt_d3dc {
ID3DInclude_ *StdIncludeHolder::resolve(ID3DInclude_ *inc, const char *base_file)
{
    if (inc != STANDARD_INCLUDE) return inc;
    auto *si = new (std::nothrow) std_include();
    if (!si) return nullptr;
    std::u16string wbase;
    if ((base_file && !tt_acp_to_u16(base_file, strlen(base_file), wbase)) || !try_dir_of(wbase, si->base)) {
        delete si;
        return nullptr;
    }
    impl = si;
    return si;
}
StdIncludeHolder::~StdIncludeHolder()
{
    delete static_cast<std_include *>(impl);
}
HRESULT new_blob(const void *src, size_t n, ID3DBlob_ **out) { return new_blob_impl(src, n, out); }

bool parse_dxbc(const void *src, SIZE_T n, std::vector<dxbc_chunk> &out)
{
    out.clear();
    const unsigned char *d = (const unsigned char *)src;
    if (!d || n < 32 || rd32(d) != TAG_DXBC) return false;
    uint32_t total = rd32(d + 24), count = rd32(d + 28);
    if (total < 32 || total > n || count > (total - 32) / 12) return false;
    uint32_t hdr_end = 32u + 4u * count;
    struct span_pair { uint32_t first, second; };
    size_t spans_bytes = 0;
    if (count && !tt::checked_mul((size_t)count, sizeof(span_pair), &spans_bytes)) return false;
    std::unique_ptr<span_pair[]> spans(count ? new (std::nothrow) span_pair[count] : nullptr);
    if (count && !spans) return false;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off = rd32(d + 32 + 4 * i);
        if (off < hdr_end || off > total - 8) return false;
        uint32_t sz = rd32(d + off + 4);
        if (sz > total - 8 - off) return false;
        spans[i] = { off, off + 8u + sz };
    }
    if (count > 1) {
        std::sort(spans.get(), spans.get() + count, [](const span_pair &a, const span_pair &b) {
            return a.first < b.first || (a.first == b.first && a.second < b.second);
        });
        for (uint32_t i = 1; i < count; i++) {
            if (spans[i].first < spans[i - 1].second) return false;
        }
    }
    spans.reset();
    if (!tt::try_vec_grow(out, count)) return false;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off = rd32(d + 32 + 4 * i);
        uint32_t sz = rd32(d + off + 4);
        out.push_back({ rd32(d + off), d + off + 8, sz });
    }
    return true;
}
bool verify_dxbc_checksum(const unsigned char *d, size_t n)
{
    if (!d || n < 32) return false;
    unsigned char got[16];
    dxbc_checksum_compute(d, n, got);
    return memcmp(d + 4, got, 16) == 0;
}
HRESULT snapshot_dxbc(const void *src, SIZE_T n, DxbcBuf &out, std::vector<dxbc_chunk> *cs_out, HRESULT fail_hr)
{
    if (cs_out) cs_out->clear();
    if (!src || n < 32) return fail_hr;
    unsigned char hdr[32];
    if (!tt_peek_copy(hdr, src, sizeof(hdr)) || rd32(hdr) != TAG_DXBC) return fail_hr;
    uint32_t hdr_total = rd32(hdr + 24), hdr_count = rd32(hdr + 28);
    if (hdr_total < 32 || hdr_total > n || hdr_count > (hdr_total - 32) / 12)
        return fail_hr;
    if (!tt_mem_readable(src, hdr_total)) return fail_hr;

    unsigned char *buf = (unsigned char *)malloc(hdr_total);
    if (!buf) return E_OUTOFMEMORY_;
    if (!tt_peek_copy(buf, src, hdr_total)) { free(buf); return fail_hr; }

    uint32_t snap_total = rd32(buf + 24);
    if (snap_total < 32 || snap_total > hdr_total) { free(buf); return fail_hr; }
    free(out.p);
    out.p = buf;
    out.n = snap_total;
    if (cs_out && !parse_dxbc(out.p, out.n, *cs_out)) {
        free(out.p); out.p = nullptr; out.n = 0;
        return fail_hr;
    }
    return S_OK;
}
/* a new container with the chunks (each starting on a 4-byte boundary) and a fresh checksum */
HRESULT build_dxbc(const std::vector<dxbc_chunk> &chunks, ID3DBlob_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    if (chunks.size() > (0xffffffffu - 32u) / 12u) return E_INVALIDARG_;
    uint64_t total = 32u + 4u * (uint64_t)chunks.size();
    for (auto &c : chunks) {
        total = ((total + 3u) & ~(uint64_t)3u) + 8u + (uint64_t)c.size;
        if (total > 0xffffffffu) return E_INVALIDARG_;
    }
    ID3DBlob_ *b = nullptr;
    HRESULT hr = new_blob(nullptr, (size_t)total, &b);
    if (hr != S_OK) return hr;
    unsigned char *d = (unsigned char *)b->GetBufferPointer();
    wr32(d, TAG_DXBC); wr32(d + 20, 1); wr32(d + 24, (uint32_t)total); wr32(d + 28, (uint32_t)chunks.size());
    size_t off = 32 + 4 * chunks.size();
    for (size_t i = 0; i < chunks.size(); i++) {
        off = (off + 3) & ~(size_t)3;
        wr32(d + 32 + 4 * i, (uint32_t)off);
        wr32(d + off, chunks[i].tag); wr32(d + off + 4, chunks[i].size);
        if (chunks[i].size) memcpy(d + off + 8, chunks[i].data, chunks[i].size);
        off += 8 + chunks[i].size;
    }
    dxbc_checksum(d, (size_t)total);
    return tt::com_publish_owned(out, b);
}
HRESULT compile_hlsl47(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                       const char *entry, const char *target, UINT flags, ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    return compile2<47>(data, size, file, defs, inc, entry, target, flags, 0, 0, nullptr, 0, shader, errors);
}
bool is_sm4_non_exec_opcode(uint32_t op)
{
    if (op == 53 /* CUSTOMDATA */) return true;
    if (op >= 88 && op <= 106) return true;        /* DCL_RESOURCE .. DCL_GLOBAL_FLAGS */
    if (op >= 113 && op <= 116) return true;       /* HS_DECLS .. HS_JOIN_PHASE */
    if (op >= 143 && op <= 162) return true;       /* DCL_STREAM .. DCL_RESOURCE_STRUCTURED */
    if (op == 206) return true;                    /* DCL_GS_INSTANCE_COUNT */
    return false;
}
} // namespace tt_d3dc

/* ---- per-version entry points ---- */
template <unsigned V> static WINAPI HRESULT tt_D3DCompile_v(const void *d, SIZE_T n, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                                            const char *entry, const char *target, UINT flags, UINT eff, ID3DBlob_ **shader, ID3DBlob_ **err)
{ return compile2<V>(d, n, file, defs, inc, entry, target, flags, eff, 0, nullptr, 0, shader, err); }
template <unsigned V> static WINAPI HRESULT tt_D3DCompile2_v(const void *d, SIZE_T n, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                                             const char *entry, const char *target, UINT flags, UINT eff, UINT sf, const void *sd,
                                                             SIZE_T ss, ID3DBlob_ **shader, ID3DBlob_ **err)
{ return compile2<V>(d, n, file, defs, inc, entry, target, flags, eff, sf, sd, ss, shader, err); }
template <unsigned V> static WINAPI HRESULT tt_D3DPreprocess_v(const void *d, SIZE_T n, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                                               ID3DBlob_ **out, ID3DBlob_ **err)
{ return preprocess_impl<V>(d, n, file, defs, inc, out, err); }
namespace {
/* vkd3d before 2.1 (Arch's lib32-vkd3d 2.0) reflects into ID3D12ShaderReflection only. ID3D11ShaderReflection (47)
 * has the same methods in the same order, and its shader, signature, constant buffer, variable and type
 * descriptions have the D3D12 layout; only D3D12_SHADER_INPUT_BIND_DESC is longer (BindSpace, uID at the end). The
 * constant buffer, variable and type objects (no IUnknown, the same methods) are handed out unchanged. */
TT_GUID(IID_ID3D11ShaderReflection_, 0x8d536ca1, 0x0cca, 0x4956, 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84);
TT_GUID(IID_ID3D11ShaderReflection46_, 0x0a233719, 0x3960, 0x4578, 0x9d, 0x7c, 0x20, 0x3b, 0x8b, 0x1d, 0x9c, 0xc1);   /* _43 ... _46 */
TT_GUID(IID_ID3D12ShaderReflection_, 0x5a58797d, 0xa72c, 0x478d, 0x8b, 0xa2, 0xef, 0xc6, 0xb0, 0xef, 0xe8, 0x8e);
} // namespace
/* vkd3d's ID3D12ShaderReflection: declared outside the anonymous namespace, else GCC devirtualises calls on it
 * to refl11, the only implementation in this file (CLAUDE.md, known gotchas) */
namespace tt_d3dc {
struct ShaderRefl : tt::IUnknown {
    virtual HRESULT WINAPI GetDesc(void *desc) = 0;
    virtual void *WINAPI GetConstantBufferByIndex(UINT i) = 0;
    virtual void *WINAPI GetConstantBufferByName(const char *name) = 0;
    virtual HRESULT WINAPI GetResourceBindingDesc(UINT i, void *desc) = 0;
    virtual HRESULT WINAPI GetInputParameterDesc(UINT i, void *desc) = 0;
    virtual HRESULT WINAPI GetOutputParameterDesc(UINT i, void *desc) = 0;
    virtual HRESULT WINAPI GetPatchConstantParameterDesc(UINT i, void *desc) = 0;
    virtual void *WINAPI GetVariableByName(const char *name) = 0;
    virtual HRESULT WINAPI GetResourceBindingDescByName(const char *name, void *desc) = 0;
    virtual UINT WINAPI GetMovInstructionCount() = 0;
    virtual UINT WINAPI GetMovcInstructionCount() = 0;
    virtual UINT WINAPI GetConversionInstructionCount() = 0;
    virtual UINT WINAPI GetBitwiseInstructionCount() = 0;
    virtual int WINAPI GetGSInputPrimitive() = 0;
    virtual BOOL WINAPI IsSampleFrequencyShader() = 0;
    virtual UINT WINAPI GetNumInterfaceSlots() = 0;
    virtual HRESULT WINAPI GetMinFeatureLevel(int *level) = 0;
    virtual UINT WINAPI GetThreadGroupSize(UINT *x, UINT *y, UINT *z) = 0;
    virtual uint64_t WINAPI GetRequiresFlags() = 0;
};
struct ShaderReflVar {   /* ID3D12ShaderReflectionVariable (no IUnknown) */
    virtual HRESULT WINAPI GetDesc(void *desc) = 0;
};
struct ShaderReflCB {    /* ID3D12ShaderReflectionConstantBuffer (no IUnknown) */
    virtual HRESULT WINAPI GetDesc(void *desc) = 0;
    virtual ShaderReflVar *WINAPI GetVariableByIndex(UINT i) = 0;
    virtual ShaderReflVar *WINAPI GetVariableByName(const char *name) = 0;
};
}
using tt_d3dc::ShaderRefl;
using tt_d3dc::ShaderReflCB;
using tt_d3dc::ShaderReflVar;
namespace {
/* the descriptions of a shader (D3D12_SHADER_DESC: counts at fixed offsets), a constant buffer and a variable
 * (the name first); room for all */
struct shader_desc { UINT Version; const char *Creator; UINT Flags, ConstantBuffers, BoundResources; UINT rest[64]; };
struct shader_desc11 { UINT Version; const char *Creator; UINT fields[36]; };
static_assert(sizeof(shader_desc11) == (TT_64 ? 160 : 152), "D3D11_SHADER_DESC layout");
struct sig_desc11 { const char *SemanticName; UINT SemanticIndex, Register, SystemValueType, ComponentType; BYTE Mask, ReadWriteMask; UINT Stream, MinPrecision; };
static_assert(sizeof(sig_desc11) == (TT_64 ? 40 : 32), "D3D11_SIGNATURE_PARAMETER_DESC layout");
struct named_desc { const char *Name; UINT rest[32]; };
struct bind_desc12 { const char *Name; UINT Type, BindPoint, BindCount, uFlags, ReturnType, Dimension, NumSamples, Space, uID; };
constexpr size_t BIND_DESC11 = offsetof(bind_desc12, Space);   /* D3D11_SHADER_INPUT_BIND_DESC */

struct refl11 final : tt::Com<refl11, ShaderRefl> {
    ShaderRefl *in;   /* vkd3d's ID3D12ShaderReflection, one reference */
    explicit refl11(ShaderRefl *r) : in(r) {}
    ~refl11() { in->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D11ShaderReflection_, &IID_ID3D11ShaderReflection46_ }); }
    HRESULT WINAPI GetDesc(void *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof(shader_desc11))) return E_INVALIDARG_;
        shader_desc11 tmp{};
        HRESULT hr = in->GetDesc(&tmp);
        if (hr >= 0 && (!tt_mem_writable(d, sizeof tmp) || !tt_poke_copy(d, &tmp, sizeof tmp))) return E_INVALIDARG_;
        return hr;
    }
    void *WINAPI GetConstantBufferByIndex(UINT i) override { return in->GetConstantBufferByIndex(i); }
    /* not found: vkd3d's own answer (its invalid object, whose methods fail, like Windows') */
    void *WINAPI GetConstantBufferByName(const char *n) override
    {
        std::string nc;
        if (n) {
            if (!tt_read_guest_astr(n, nc)) return in->GetConstantBufferByName("");
            n = nc.c_str();
        }
        ShaderReflCB *c = cb_named(n);
        return c ? c : in->GetConstantBufferByName(n);
    }
    static HRESULT bind11(HRESULT hr, const bind_desc12 &b, void *d)
    {
        if (hr >= 0 && (!tt_mem_writable(d, BIND_DESC11) || !tt_poke_copy(d, &b, BIND_DESC11))) return E_INVALIDARG_;
        return hr;
    }
    HRESULT WINAPI GetResourceBindingDesc(UINT i, void *d) override
    { if (!d || !tt_mem_writable(d, BIND_DESC11)) return E_INVALIDARG_; bind_desc12 b{}; return bind11(in->GetResourceBindingDesc(i, &b), b, d); }
    /* vkd3d 2.0 answers the lookups by index only: the by-name ones search those */
    HRESULT WINAPI GetResourceBindingDescByName(const char *n, void *d) override
    {
        std::string nc;
        if (!d || !tt_mem_writable(d, BIND_DESC11) || !n || !tt_read_guest_astr(n, nc)) return E_INVALIDARG_;
        shader_desc sd{};
        if (in->GetDesc(&sd) < 0) return E_FAIL_;
        for (UINT i = 0; i < sd.BoundResources; i++) {
            bind_desc12 b{};
            if (in->GetResourceBindingDesc(i, &b) >= 0 && b.Name && nc == b.Name) return bind11(S_OK, b, d);
        }
        return E_INVALIDARG_;
    }
    ShaderReflCB *cb_named(const char *n)
    {
        shader_desc sd{};
        if (!n || in->GetDesc(&sd) < 0) return nullptr;
        for (UINT i = 0; i < sd.ConstantBuffers; i++) {
            auto *cb = (ShaderReflCB *)in->GetConstantBufferByIndex(i);
            named_desc nd{};
            if (cb && cb->GetDesc(&nd) >= 0 && nd.Name && !strcmp(nd.Name, n)) return cb;
        }
        return nullptr;
    }
    ShaderReflVar *var_named(const char *n)
    {
        shader_desc sd{};
        if (!n || in->GetDesc(&sd) < 0) return nullptr;
        for (UINT i = 0; i < sd.ConstantBuffers; i++) {
            auto *cb = (ShaderReflCB *)in->GetConstantBufferByIndex(i);
            named_desc bd{};
            if (!cb || cb->GetDesc(&bd) < 0) continue;
            for (UINT j = 0; j < bd.rest[1]; j++) {   /* D3D12_SHADER_BUFFER_DESC: Name, Type, Variables */
                ShaderReflVar *v = cb->GetVariableByIndex(j);
                named_desc vd{};
                if (v && v->GetDesc(&vd) >= 0 && vd.Name && !strcmp(vd.Name, n)) return v;
            }
        }
        return nullptr;
    }
    HRESULT WINAPI GetInputParameterDesc(UINT i, void *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof(sig_desc11))) return E_INVALIDARG_;
        sig_desc11 tmp{};
        HRESULT hr = in->GetInputParameterDesc(i, &tmp);
        if (hr >= 0 && (!tt_mem_writable(d, sizeof tmp) || !tt_poke_copy(d, &tmp, sizeof tmp))) return E_INVALIDARG_;
        return hr;
    }
    HRESULT WINAPI GetOutputParameterDesc(UINT i, void *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof(sig_desc11))) return E_INVALIDARG_;
        sig_desc11 tmp{};
        HRESULT hr = in->GetOutputParameterDesc(i, &tmp);
        if (hr >= 0 && (!tt_mem_writable(d, sizeof tmp) || !tt_poke_copy(d, &tmp, sizeof tmp))) return E_INVALIDARG_;
        return hr;
    }
    HRESULT WINAPI GetPatchConstantParameterDesc(UINT i, void *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof(sig_desc11))) return E_INVALIDARG_;
        sig_desc11 tmp{};
        HRESULT hr = in->GetPatchConstantParameterDesc(i, &tmp);
        if (hr >= 0 && (!tt_mem_writable(d, sizeof tmp) || !tt_poke_copy(d, &tmp, sizeof tmp))) return E_INVALIDARG_;
        return hr;
    }
    void *WINAPI GetVariableByName(const char *n) override
    {
        std::string nc;
        if (n) {
            if (!tt_read_guest_astr(n, nc)) return in->GetVariableByName("");
            n = nc.c_str();
        }
        ShaderReflVar *v = var_named(n);
        return v ? v : in->GetVariableByName(n);
    }
    UINT WINAPI GetMovInstructionCount() override { return in->GetMovInstructionCount(); }
    UINT WINAPI GetMovcInstructionCount() override { return in->GetMovcInstructionCount(); }
    UINT WINAPI GetConversionInstructionCount() override { return in->GetConversionInstructionCount(); }
    UINT WINAPI GetBitwiseInstructionCount() override { return in->GetBitwiseInstructionCount(); }
    int WINAPI GetGSInputPrimitive() override { return in->GetGSInputPrimitive(); }
    BOOL WINAPI IsSampleFrequencyShader() override { return in->IsSampleFrequencyShader(); }
    UINT WINAPI GetNumInterfaceSlots() override { return in->GetNumInterfaceSlots(); }
    HRESULT WINAPI GetMinFeatureLevel(int *l) override
    {
        if (!l || !tt_mem_writable(l, sizeof(*l))) return E_INVALIDARG_;
        int tmp = 0;
        HRESULT hr = in->GetMinFeatureLevel(&tmp);
        if (hr >= 0 && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(l), static_cast<uint32_t>(tmp))) return E_INVALIDARG_;
        return hr;
    }
    UINT WINAPI GetThreadGroupSize(UINT *x, UINT *y, UINT *z) override
    {
        if ((x && !tt_mem_writable(x, sizeof(*x))) ||
            (y && !tt_mem_writable(y, sizeof(*y))) ||
            (z && !tt_mem_writable(z, sizeof(*z)))) return 0;
        UINT tx = 0, ty = 0, tz = 0;
        UINT r = in->GetThreadGroupSize(&tx, &ty, &tz);
        if (x && !tt::com_poke_u32_ms(x, tx)) return 0;
        if (y && !tt::com_poke_u32_ms(y, ty)) return 0;
        if (z && !tt::com_poke_u32_ms(z, tz)) return 0;
        return r;
    }
    uint64_t WINAPI GetRequiresFlags() override { return in->GetRequiresFlags(); }
};

HRESULT reflect_vkd3d20(const void *d, SIZE_T n, const GUID &iid, void **out)
{
    if (iid == IID_ID3D12ShaderReflection_) return vk.reflect47(d, n, iid, out);
    /* 43 ... 46's interface is 47's without GetRequiresFlags at the end: the same wrapper serves */
    if (!(iid == IID_ID3D11ShaderReflection_ || iid == IID_ID3D11ShaderReflection46_)) return E_NOINTERFACE;
    ShaderRefl *r = nullptr;
    HRESULT hr = vk.reflect47(d, n, IID_ID3D12ShaderReflection_, (void **)&r);
    if (hr < 0 || !r) return hr < 0 ? hr : E_FAIL_;
    refl11 *w = new (std::nothrow) refl11(r);
    if (!w) { r->Release(); return E_OUTOFMEMORY_; }
    if (!tt::com_poke_ptr_ms(out, static_cast<ShaderRefl *>(w))) {
        w->Release();
        return E_INVALIDARG_;
    }
    return S_OK;
}
} // namespace

template <unsigned V> static WINAPI HRESULT tt_D3DReflect_v(const void *d, SIZE_T n, const GUID *iid, void **out)
{
    if (!out) return E_FAIL_;
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    GUID giid{};
    if (!tt_probe_read_guid_ms(iid, &giid)) return E_INVALIDARG_;
    DxbcBuf snap;
    std::vector<chunk> cs;
    HRESULT shr = snapshot_dxbc(d, n, snap, &cs, D3DERR_INVALIDCALL_);
    if (shr < 0) return shr;
    if (cs.empty()) return E_FAIL_;   /* a container without chunks (Win11 26100), also with no backend */
    /* unsupported interface: d3dcompiler_47 returns E_INVALIDARG, _46 returns E_NOINTERFACE (Windows) */
    if (!(giid == IID_ID3D11ShaderReflection_ || giid == IID_ID3D11ShaderReflection46_ || giid == IID_ID3D12ShaderReflection_))
        return V >= 47 ? E_INVALIDARG_ : E_NOINTERFACE;
    if (!load() || (!vk.reflect && !vk.reflect47)) return MOD_NOT_FOUND;
    /* vkd3d before 2.1: the same reflection for 46 and 47 (47's interface) */
    void *res = nullptr;
    HRESULT hr = !vk.reflect ? reflect_vkd3d20(snap.data(), snap.size(), giid, &res)
                             : vk.reflect(snap.data(), snap.size(), giid, &res, V);
    if (hr >= 0) {
        if (!tt::com_poke_ptr_ms(out, res)) {
            if (res) static_cast<tt::IUnknown *>(res)->Release();
            return E_INVALIDARG_;
        }
    } else if (res) {
        static_cast<tt::IUnknown *>(res)->Release();
    }
    return hr;
}
/* D3DCompileFromFile (d3dcompiler_47): the file is read through Titania's file system */
static WINAPI HRESULT tt_D3DCompileFromFile(const WCHAR *file, const SHADER_MACRO *defs, ID3DInclude_ *inc, const char *entry,
                                            const char *target, UINT flags, UINT eff, ID3DBlob_ **shader, ID3DBlob_ **err)
{
    if ((shader && !tt_mem_writable(shader, sizeof(*shader))) ||
        (err && !tt_mem_writable(err, sizeof(*err))))
        return E_INVALIDARG_;
    if ((shader && !tt::com_clear(shader)) || (err && !tt::com_clear(err)))
        return E_INVALIDARG_;
    if (!file || !target || !shader) return E_INVALIDARG_;
    struct CompileFileCtx {
        std::u16string wfile;
        tt::TryBuf src;
        std::string name;
    };
    auto *ctx = new (std::nothrow) CompileFileCtx();
    if (!ctx) return E_OUTOFMEMORY;
    tt::UnwindUndo ctx_undo(ctx, [](void *p) { delete static_cast<CompileFileCtx *>(p); });
    if (!tt_read_guest_wstr(file, ctx->wfile)) { ctx_undo.end(); delete ctx; return E_INVALIDARG_; }
    DWORD e = 0;
    if (!read_file(ctx->wfile, ctx->src, &e)) { ctx_undo.end(); delete ctx; return hr_from_win32(e); }
    {
        tt::U8 u8((const WCHAR *)ctx->wfile.c_str());
        if (!u8.c_str()) { ctx_undo.end(); delete ctx; return E_OUTOFMEMORY; }
        size_t ulen = strlen(u8.c_str());
        if (!tt::try_str_reserve(ctx->name, ulen)) { ctx_undo.end(); delete ctx; return E_OUTOFMEMORY; }
        ctx->name.assign(u8.c_str(), ulen);
    }
    HRESULT hr = compile2_impl<47>(ctx->src.data(), ctx->src.size(), ctx->name.c_str(), (const WCHAR *)ctx->wfile.c_str(), defs, inc, entry, target, flags, eff, 0, nullptr, 0, shader, err);
    ctx_undo.end();
    delete ctx;
    return hr;
}

/* ---- version-independent ---- */
static WINAPI HRESULT tt_D3DCreateBlob(SIZE_T n, ID3DBlob_ **out)
{
    if (!out || !tt::com_clear(out)) return D3DERR_INVALIDCALL_;
    HRESULT hr = new_blob(nullptr, n, out);
    return hr == E_POINTER ? D3DERR_INVALIDCALL_ : hr;
}
static bool valid_blob_part(int part)
{
    return (part >= 0 && part <= 12) || (part >= 0x8000 && part <= 0x8003);
}
static WINAPI HRESULT tt_D3DGetBlobPart(const void *d, SIZE_T n, int part, UINT flags, ID3DBlob_ **out)
{
    /* Windows leaves *out untouched on failure and returns D3DERR_INVALIDCALL on invalid args/DXBC; a container
     * without chunks is E_FAIL even before the part and flags are checked (Win11 26100, as D3DStripShader) */
    if (!out || !tt_mem_writable(out, sizeof(*out))) return D3DERR_INVALIDCALL_;
    DxbcBuf snap;
    std::vector<chunk> cs;
    HRESULT shr = snapshot_dxbc(d, n, snap, &cs, D3DERR_INVALIDCALL_);
    if (shr < 0) return shr;
    if (cs.empty()) return E_FAIL_;
    if (flags || !valid_blob_part(part)) return D3DERR_INVALIDCALL_;
    if (part == BLOB_PRIVATE_DATA) {                       /* the PRIV chunk's bytes as they are */
        for (auto &c : cs) if (c.tag == TAG_PRIV) {
            HRESULT hr = new_blob(c.data, c.size, out);
            return hr == E_POINTER ? D3DERR_INVALIDCALL_ : hr;
        }
        return E_FAIL_;
    }
    if (!load() || !vk.blob_part) return MOD_NOT_FOUND;
    ID3DBlob_ *res = nullptr;
    HRESULT hr = vk.blob_part(snap.data(), snap.size(), part, flags, &res);
    if (hr >= 0) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) {
            if (res) res->Release();
            return D3DERR_INVALIDCALL_;
        }
    } else if (res) {
        res->Release();
    }
    return hr;
}
/* D3DSetBlobPart: only D3D_BLOB_PRIVATE_DATA can be set (Microsoft's documentation); an existing PRIV
 * chunk is replaced, otherwise one is added at the end */
static WINAPI HRESULT tt_D3DSetBlobPart(const void *d, SIZE_T n, int part, UINT flags, const void *data, SIZE_T size, ID3DBlob_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    if (part != BLOB_PRIVATE_DATA) return D3DERR_INVALIDCALL_;
    if (flags || (!data && size) || size > UINT32_MAX) return E_INVALIDARG_;
    DxbcBuf part_snap;
    HRESULT snap_hr = E_INVALIDARG_;
    if (size && !snapshot_guest_bytes(data, size, part_snap, &snap_hr)) return snap_hr;
    DxbcBuf snap;
    std::vector<chunk> cs;
    HRESULT shr = snapshot_dxbc(d, n, snap, &cs, E_INVALIDARG_);
    if (shr < 0) return shr;
    std::erase_if(cs, [](const chunk &c) { return c.tag == TAG_PRIV; });
    if (!tt::try_vec_grow(cs, cs.size() + 1u)) return E_OUTOFMEMORY_;
    cs.push_back({ TAG_PRIV, size ? part_snap.data() : nullptr, (uint32_t)size });
    HRESULT hr = build_dxbc(cs, out);
    return hr == E_POINTER ? E_INVALIDARG_ : hr;
}
#define BLOB1(name, field) \
    static WINAPI HRESULT tt_##name(const void *d, SIZE_T n, ID3DBlob_ **out) \
    { if (!tt::com_clear(out)) return E_INVALIDARG_; \
      if (!d || !n) return E_FAIL_; \
      DxbcBuf snap; HRESULT snap_hr = E_FAIL_; \
      if (!snapshot_guest_bytes(d, n, snap, &snap_hr)) return snap_hr == E_OUTOFMEMORY_ ? E_OUTOFMEMORY_ : E_FAIL_; \
      if (!load() || !vk.field) return MOD_NOT_FOUND; \
      ID3DBlob_ *res = nullptr; \
      HRESULT hr = vk.field(snap.data(), snap.size(), &res); \
      if (hr >= 0) { \
          if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) { \
              if (res) res->Release(); \
              return E_INVALIDARG_; \
          } \
      } else if (res) { res->Release(); } \
      return hr; }
BLOB1(D3DGetDebugInfo, debug_info)
BLOB1(D3DGetInputSignatureBlob, input_sig)
BLOB1(D3DGetOutputSignatureBlob, output_sig)
BLOB1(D3DGetInputAndOutputSignatureBlob, io_sig)
static WINAPI HRESULT tt_D3DStripShader(const void *d, SIZE_T n, UINT flags, ID3DBlob_ **out)
{
    if (!tt::com_clear(out)) return E_FAIL_;
    DxbcBuf snap;
    std::vector<chunk> cs;
    HRESULT shr = snapshot_dxbc(d, n, snap, &cs, D3DERR_INVALIDCALL_);
    if (shr < 0) return shr;
    if (cs.empty()) return E_FAIL_;   /* a container without chunks (Win11 26100) */
    const void *src = snap.data();
    SIZE_T src_len = snap.size();
    ID3DBlob_ *nopriv = nullptr;              /* D3DCOMPILER_STRIP_PRIVATE_DATA: drop the PRIV chunk ourselves */
    if (flags & STRIP_PRIVATE_DATA) {
        bool had = std::erase_if(cs, [](const chunk &c) { return c.tag == TAG_PRIV; });
        HRESULT hr = had ? build_dxbc(cs, &nopriv) : new_blob(src, src_len, &nopriv);
        if (hr != S_OK) return hr;
        if (!(flags & ~STRIP_PRIVATE_DATA)) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), nopriv)) { nopriv->Release(); return E_FAIL_; }
            return S_OK;
        }
        src = nopriv->GetBufferPointer();
        src_len = nopriv->GetBufferSize();
    }
    ID3DBlob_ *res = nullptr;
    HRESULT hr = !load() || !vk.strip ? MOD_NOT_FOUND : vk.strip(src, src_len, flags & ~STRIP_PRIVATE_DATA, &res);
    if (nopriv) nopriv->Release();
    if (hr >= 0) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) {
            if (res) res->Release();
            return E_FAIL_;
        }
    } else if (res) {
        res->Release();
    }
    return hr;
}
static WINAPI HRESULT tt_D3DDisassemble(const void *d, SIZE_T n, UINT flags, const char *comments, ID3DBlob_ **out)
{
    return disassemble_dxbc_impl(d, n, flags, comments, out);
}
static WINAPI HRESULT tt_D3DReadFileToBlob(const WCHAR *file, ID3DBlob_ **out)
{
    if (!file) return E_INVALIDARG_;
    if (out && !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    std::u16string wfile;
    if (!tt_read_guest_wstr(file, wfile)) return E_INVALIDARG_;
    tt::TryBuf data;
    DWORD e = 0;
    if (!read_file(wfile, data, &e)) return hr_from_win32(e);
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    HRESULT hr = new_blob_impl(data.data(), data.size(), out);
    return hr == E_POINTER ? E_INVALIDARG_ : hr;
}
static WINAPI HRESULT tt_D3DWriteBlobToFile(ID3DBlob_ *blob, const WCHAR *file, BOOL overwrite)
{
    if (!blob || !file) return E_INVALIDARG_;
    auto *wfile = new (std::nothrow) std::u16string();
    if (!wfile) return E_OUTOFMEMORY_;
    if (!tt_read_guest_wstr(file, *wfile)) { delete wfile; return E_INVALIDARG_; }
    if (!tt_probe_com_slots(blob, { 3, 4 }, false)) { delete wfile; return E_INVALIDARG_; }
    void *ptr = nullptr;
    SIZE_T sz = 0;
    {
        tt::UnwindUndo wf_undo(wfile, [](void *p) { delete static_cast<std::u16string *>(p); });
        tt::AppCall app;
        sz = blob->GetBufferSize();
        if (sz) ptr = blob->GetBufferPointer();
    }
    std::u16string path = std::move(*wfile);
    delete wfile;
    if (sz && (!ptr || !tt_mem_readable(ptr, sz))) return E_INVALIDARG_;
    if (overwrite) return hr_from_win32(tt_save_file((const WCHAR *)path.c_str(), ptr, sz, 0, true));
    auto cf = K32_FN("CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto wf = K32_FN("WriteFile", BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *));
    auto ch = K32_FN("CloseHandle", BOOL (WINAPI *)(HANDLE));
    auto gle = K32_FN("GetLastError", DWORD (WINAPI *)(void));
    HANDLE h = cf((const WCHAR *)path.c_str(), 0x40000000 /* GENERIC_WRITE */, 0, nullptr, 1 /* CREATE_NEW */, 0x80, nullptr);
    if (h == INVALID_HANDLE_VALUE) return hr_from_win32(gle());
    BOOL ok = TRUE;
    SIZE_T rem = sz;
    const unsigned char *p = (const unsigned char *)ptr;
    while (ok && rem > 0) {
        DWORD chunk = rem > 0x40000000u ? 0x40000000u : (DWORD)rem;
        DWORD done = 0;
        ok = wf(h, p, chunk, &done, nullptr) && done == chunk;
        p += done;
        rem -= done;
    }
    DWORD e = ok ? tt_handle_close_error(h) : gle();
    ch(h);
    return ok && !e ? S_OK : hr_from_win32(e ? e : 29 /* ERROR_WRITE_FAULT */);
}

/* ---- D3DCompressShaders / D3DDecompressShaders (zlib-backed lossless shader bundle) ---- */
namespace {
constexpr uint32_t TAG_D3DC = 0x43443344u;   /* "D3DC" */
constexpr UINT D3D_COMPRESS_KEEP_ALL = 1;
struct D3D_SHADER_DATA_ { const void *pBytecode; SIZE_T BytecodeLength; };
static_assert(sizeof(D3D_SHADER_DATA_) == 2 * sizeof(void *), "D3D_SHADER_DATA layout");
struct malloc_buf {
    unsigned char *p = nullptr;
    ~malloc_buf() { free(p); }
    void reset() { free(p); p = nullptr; }
};
uLong crc32_chunked(const unsigned char *p, size_t n)
{
    uLong c = crc32(0L, Z_NULL, 0);
    while (n) {
        uInt step = n > 0x40000000u ? 0x40000000u : (uInt)n;
        c = crc32(c, p, step);
        p += step;
        n -= step;
    }
    return c;
}
} // namespace

static WINAPI __attribute__((noinline)) HRESULT compress_shaders_body(UINT num_shaders, const D3D_SHADER_DATA_ *shader_data, UINT flags, ID3DBlob_ **compressed_data)
{
    tt::guest_array<D3D_SHADER_DATA_, 16> entries(num_shaders);
    if (!entries.p) return E_OUTOFMEMORY_;
    if (!entries.read(shader_data, num_shaders)) return E_INVALIDARG_;

    size_t payload_size = 0;
    if (!tt::checked_mul((size_t)num_shaders, (size_t)4, &payload_size) || payload_size > UINT32_MAX)
        return E_OUTOFMEMORY_;
    for (UINT i = 0; i < num_shaders; i++) {
        const D3D_SHADER_DATA_ &item = entries.p[i];
        if (!item.pBytecode || !item.BytecodeLength) return E_INVALIDARG_;
        if (item.BytecodeLength > (size_t)UINT32_MAX - payload_size) return E_OUTOFMEMORY_;
        payload_size += item.BytecodeLength;
    }
    for (UINT i = 0; i < num_shaders; i++) {
        if (!tt_mem_readable(entries.p[i].pBytecode, entries.p[i].BytecodeLength)) return E_INVALIDARG_;
    }

    malloc_buf payload{ (unsigned char *)malloc(payload_size) };
    if (!payload.p) return E_OUTOFMEMORY_;
    size_t pos = (size_t)num_shaders * 4;
    for (UINT i = 0; i < num_shaders; i++) {
        const D3D_SHADER_DATA_ &item = entries.p[i];
        wr32(payload.p + (size_t)i * 4, (uint32_t)item.BytecodeLength);
        if (!tt_peek_copy(payload.p + pos, item.pBytecode, item.BytecodeLength)) return E_INVALIDARG_;
        pos += item.BytecodeLength;
    }

    uLong crc = crc32_chunked(payload.p, payload_size);
    uLongf comp_len = compressBound((uLong)payload_size);
    if ((uint64_t)comp_len < (uint64_t)payload_size || (uint64_t)comp_len > (uint64_t)SIZE_MAX - 24u)
        return E_OUTOFMEMORY_;
    malloc_buf out{ (unsigned char *)malloc(24u + (size_t)comp_len) };
    if (!out.p) return E_OUTOFMEMORY_;
    if (compress2(out.p + 24, &comp_len, payload.p, (uLong)payload_size, Z_BEST_COMPRESSION) != Z_OK)
        return E_FAIL_;
    payload.reset();
    wr32(out.p + 0, TAG_D3DC);
    wr32(out.p + 4, 1);
    wr32(out.p + 8, num_shaders);
    wr32(out.p + 12, (uint32_t)payload_size);
    wr32(out.p + 16, (uint32_t)crc);
    wr32(out.p + 20, flags);
    HRESULT hr = new_blob(out.p, 24u + (size_t)comp_len, compressed_data);
    return hr == E_POINTER ? E_INVALIDARG_ : hr;
}

static WINAPI HRESULT tt_D3DCompressShaders(UINT num_shaders, const D3D_SHADER_DATA_ *shader_data, UINT flags, ID3DBlob_ **compressed_data)
{
    if (!compressed_data || !tt::com_clear(compressed_data))
        return E_INVALIDARG_;
    if (!num_shaders || !shader_data || (flags & ~D3D_COMPRESS_KEEP_ALL))
        return E_INVALIDARG_;
    return compress_shaders_body(num_shaders, shader_data, flags, compressed_data);
}

static WINAPI HRESULT tt_D3DDecompressShaders(const void *src_data, SIZE_T src_data_size, UINT num_shaders, UINT start_index,
                                              UINT *indices, UINT flags, ID3DBlob_ **shaders, UINT *total_shaders)
{
    if (num_shaders > 0 && (!shaders || !tt_mem_writable(shaders, sizeof(*shaders)))) return E_INVALIDARG_;
    if (total_shaders && !tt::com_poke_u32_ms(total_shaders, 0u)) return E_INVALIDARG_;
    if (!src_data || src_data_size < 24 || flags != 0) return E_INVALIDARG_;
    if (!tt_mem_readable(src_data, src_data_size)) return E_INVALIDARG_;

    unsigned char hdr[24];
    if (!tt_peek_copy(hdr, src_data, sizeof(hdr))) return E_INVALIDARG_;
    if (rd32(hdr + 0) != TAG_D3DC || rd32(hdr + 4) != 1) return E_FAIL_;
    uint32_t count = rd32(hdr + 8), uncomp_size = rd32(hdr + 12), expected_crc = rd32(hdr + 16);
    if (!count || (size_t)count > uncomp_size / 4)
        return E_FAIL_;

    size_t comp_size = src_data_size - 24;
    if (comp_size == 0) return E_FAIL_;

    /* Snapshot compressed guest bytes before passing to host libz.so inflate(). */
    malloc_buf comp_buf{ (unsigned char *)malloc(comp_size) };
    if (!comp_buf.p) return E_OUTOFMEMORY_;
    if (!tt_peek_copy(comp_buf.p, (const unsigned char *)src_data + 24, comp_size)) return E_INVALIDARG_;

    size_t cap = std::min<size_t>(uncomp_size, std::max<size_t>(4096u, comp_size > SIZE_MAX / 4 ? uncomp_size : comp_size * 4));
    malloc_buf payload{ (unsigned char *)malloc(cap) };
    if (!payload.p) return E_OUTOFMEMORY_;

    z_stream zs{};
    size_t in_pos = 0;
    if (inflateInit(&zs) != Z_OK) return E_FAIL_;
    struct inflate_guard { z_stream *z; ~inflate_guard() { inflateEnd(z); } } ig{ &zs };

    auto inflate_chunk_limit = []() -> uInt {
        static uInt cached = 0;
        if (!cached) {
            const char *v = getenv("TITANIA_TEST_HOOKS");
            if (v && v[0] == '1') {
                const char *c = getenv("TITANIA_TEST_D3DC_INFLATE_CHUNK");
                unsigned long n = c ? strtoul(c, nullptr, 10) : 0;
                if (n > 0 && n <= 0x40000000u) return (uInt)n;
            }
            cached = 0x40000000u;
        }
        return cached;
    };
    uInt max_chunk = inflate_chunk_limit();
    size_t out_len = 0;
    int zret = Z_OK;
    while (true) {
        if (zs.avail_in == 0 && in_pos < comp_size) {
            size_t rem_in = comp_size - in_pos;
            uInt chunk_in = rem_in > max_chunk ? max_chunk : (uInt)rem_in;
            zs.next_in = (Bytef *)(comp_buf.p + in_pos);
            zs.avail_in = chunk_in;
            in_pos += chunk_in;
        }
        if (out_len == cap) {
            if (cap >= uncomp_size) {
                unsigned char extra = 0;
                zs.next_out = &extra;
                zs.avail_out = 1;
                zret = inflate(&zs, Z_NO_FLUSH);
                if (zs.avail_out != 1) return E_FAIL_;
                if (zret == Z_STREAM_END) break;
                if (zret == Z_OK && zs.avail_in == 0 && in_pos < comp_size) continue;
                return E_FAIL_;
            }
            size_t new_cap = (cap > uncomp_size / 2) ? uncomp_size : cap * 2;
            unsigned char *np = (unsigned char *)realloc(payload.p, new_cap);
            if (!np) return E_OUTOFMEMORY_;
            payload.p = np;
            cap = new_cap;
        }
        size_t rem_out = cap - out_len;
        uInt chunk_out = rem_out > max_chunk ? max_chunk : (uInt)rem_out;
        zs.next_out = payload.p + out_len;
        zs.avail_out = chunk_out;
        zret = inflate(&zs, Z_NO_FLUSH);
        out_len += (size_t)(chunk_out - zs.avail_out);
        if (zret == Z_STREAM_END) break;
        if (zret != Z_OK) return E_FAIL_;
        if (zs.avail_in == 0 && in_pos == comp_size && zs.avail_out > 0) return E_FAIL_;
    }
    comp_buf.reset();
    if (zret != Z_STREAM_END || out_len != uncomp_size || zs.avail_in != 0 || in_pos != comp_size) return E_FAIL_;

    uLong got_crc = crc32_chunked(payload.p, uncomp_size);
    if ((uint32_t)got_crc != expected_crc) return E_FAIL_;

    std::unique_ptr<uint32_t[]> offs(new (std::nothrow) uint32_t[count]);
    std::unique_ptr<uint32_t[]> lens(new (std::nothrow) uint32_t[count]);
    if (!offs || !lens) return E_OUTOFMEMORY_;
    uint32_t pos = count * 4u;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t l = rd32(payload.p + (size_t)i * 4);
        if (l > uncomp_size - pos) return E_FAIL_;
        offs[i] = pos;
        lens[i] = l;
        pos += l;
    }
    if (pos != uncomp_size) return E_FAIL_;

    if (num_shaders == 0) {
        if (total_shaders && !tt::com_poke_u32_ms(total_shaders, count)) return E_INVALIDARG_;
        return S_OK;
    }

    size_t want_n = 0;
    std::unique_ptr<uint32_t[]> want;
    if (indices) {
        tt::guest_array<uint32_t, 16> idx_buf(num_shaders);
        if (!idx_buf.p) return E_OUTOFMEMORY_;
        if (!idx_buf.read(indices, num_shaders)) return E_INVALIDARG_;
        want_n = num_shaders;
        want.reset(new (std::nothrow) uint32_t[want_n]);
        if (!want) return E_OUTOFMEMORY_;
        for (UINT i = 0; i < num_shaders; i++) {
            uint32_t idx = idx_buf.p[i];
            if (idx >= count) return E_INVALIDARG_;
            want[i] = idx;
        }
    } else {
        if (start_index >= count) return E_INVALIDARG_;
        UINT n = std::min(num_shaders, count - start_index);
        want_n = n;
        want.reset(new (std::nothrow) uint32_t[want_n]);
        if (!want) return E_OUTOFMEMORY_;
        for (UINT i = 0; i < n; i++) want[i] = start_index + i;
    }

    size_t out_bytes = 0;
    if (!tt::checked_mul(want_n, sizeof(*shaders), &out_bytes) || !tt_mem_writable(shaders, out_bytes)) return E_INVALIDARG_;
    std::unique_ptr<ID3DBlob_ *[]> out_blobs(new (std::nothrow) ID3DBlob_ *[want_n]());
    if (!out_blobs) return E_OUTOFMEMORY_;
    for (size_t i = 0; i < want_n; i++) {
        uint32_t idx = want[i];
        HRESULT hr = new_blob(payload.p + offs[idx], lens[idx], &out_blobs[i]);
        if (hr != S_OK) {
            for (size_t j = 0; j < i; j++) if (out_blobs[j]) out_blobs[j]->Release();
            return hr;
        }
    }
    if (total_shaders && !tt_mem_writable(total_shaders, sizeof(*total_shaders))) {
        for (size_t i = 0; i < want_n; i++) if (out_blobs[i]) out_blobs[i]->Release();
        return E_INVALIDARG_;
    }
    if (!tt_poke_copy(shaders, out_blobs.get(), out_bytes)) {
        for (size_t i = 0; i < want_n; i++) if (out_blobs[i]) out_blobs[i]->Release();
        return E_INVALIDARG_;
    }
    if (total_shaders && !tt::com_poke_u32_ms(total_shaders, count)) {
        tt_poke_zero(shaders, out_bytes);
        for (size_t i = 0; i < want_n; i++) if (out_blobs[i]) out_blobs[i]->Release();
        return E_INVALIDARG_;
    }
    return S_OK;
}

/* ---- SM4/SM5 SHDR/SHEX instruction parser, D3DGetTraceInstructionOffsets, D3DDisassembleRegion ---- */
namespace {
constexpr UINT GET_INST_INCLUDE_NON_EXEC = 1;
constexpr UINT DISASM_ENABLE_COLOR_CODE = 0x01;
constexpr UINT DISASM_ENABLE_INST_NUM = 0x04;
constexpr UINT DISASM_ENABLE_INST_CYCLE = 0x08;
constexpr UINT DISASM_ENABLE_INST_OFFSET = 0x20;

struct sm4_inst {
    SIZE_T byte_offset;   /* byte offset from first instruction token (after 2-DWORD header) */
    SIZE_T byte_len;
    uint32_t dword_pos;
    uint32_t dword_len;
    uint32_t opcode;
    bool exec;
};

const char *sm4_opcode_name(uint32_t op)
{
    switch (op) {
    case 0: return "add"; case 1: return "and"; case 2: return "break"; case 3: return "breakc";
    case 4: return "call"; case 5: return "callc"; case 6: return "case"; case 7: return "continue";
    case 8: return "continuec"; case 9: return "cut"; case 10: return "default";
    case 11: return "deriv_rtx"; case 12: return "deriv_rty"; case 13: return "discard"; case 14: return "div";
    case 15: return "dp2"; case 16: return "dp3"; case 17: return "dp4"; case 18: return "else";
    case 19: return "emit"; case 20: return "emitThenCut"; case 21: return "endif"; case 22: return "endloop";
    case 23: return "endswitch"; case 24: return "eq"; case 25: return "exp"; case 26: return "frc";
    case 27: return "ftoi"; case 28: return "ftou"; case 29: return "ge"; case 30: return "iadd";
    case 31: return "if"; case 32: return "ieq"; case 33: return "ige"; case 34: return "ilt";
    case 35: return "imad"; case 36: return "imax"; case 37: return "imin"; case 38: return "imul";
    case 39: return "ine"; case 40: return "ineg"; case 41: return "ishl"; case 42: return "ishr";
    case 43: return "itof"; case 44: return "label"; case 45: return "ld"; case 46: return "ld_ms";
    case 47: return "log"; case 48: return "loop"; case 49: return "lt"; case 50: return "mad";
    case 51: return "min"; case 52: return "max"; case 53: return "customdata";
    case 54: return "mov"; case 55: return "movc";
    case 56: return "mul"; case 57: return "ne"; case 58: return "nop"; case 59: return "not";
    case 60: return "or"; case 61: return "resinfo"; case 62: return "ret"; case 63: return "retc";
    case 64: return "round_ne"; case 65: return "round_ni"; case 66: return "round_pi"; case 67: return "round_z";
    case 68: return "rsq"; case 69: return "sample"; case 70: return "sample_c"; case 71: return "sample_c_lz";
    case 72: return "sample_l"; case 73: return "sample_d"; case 74: return "sample_b"; case 75: return "sqrt";
    case 76: return "switch"; case 77: return "sincos"; case 78: return "udiv"; case 79: return "ult";
    case 80: return "uge"; case 81: return "umul"; case 82: return "umad"; case 83: return "umax";
    case 84: return "umin"; case 85: return "ushr"; case 86: return "utof"; case 87: return "xor";
    case 88: return "dcl_resource"; case 89: return "dcl_constantbuffer"; case 90: return "dcl_sampler";
    case 91: return "dcl_indexRange"; case 92: return "dcl_outputTopology"; case 93: return "dcl_inputPrimitive";
    case 94: return "dcl_maxOutputVertexCount"; case 95: return "dcl_input"; case 96: return "dcl_input_sgv";
    case 97: return "dcl_input_siv"; case 98: return "dcl_input_ps"; case 99: return "dcl_input_ps_sgv";
    case 100: return "dcl_input_ps_siv"; case 101: return "dcl_output"; case 102: return "dcl_output_sgv";
    case 103: return "dcl_output_siv"; case 104: return "dcl_temps"; case 105: return "dcl_indexableTemp";
    case 106: return "dcl_globalFlags";
    case 143: return "dcl_stream"; case 144: return "dcl_function_body"; case 145: return "dcl_function_table";
    case 146: return "dcl_interface"; case 147: return "dcl_input_control_point_count";
    case 148: return "dcl_output_control_point_count"; case 149: return "dcl_tessellator_domain";
    case 150: return "dcl_tessellator_partitioning"; case 151: return "dcl_tessellator_output_primitive";
    case 152: return "dcl_hs_max_tessfactor"; case 153: return "dcl_hs_fork_phase_instance_count";
    case 154: return "dcl_hs_join_phase_instance_count"; case 155: return "dcl_thread_group";
    case 156: return "dcl_uav_typed"; case 157: return "dcl_uav_raw"; case 158: return "dcl_uav_structured";
    case 159: return "dcl_tgsm_raw"; case 160: return "dcl_tgsm_structured";
    case 161: return "dcl_resource_raw"; case 162: return "dcl_resource_structured";
    case 163: return "ld_uav_typed"; case 164: return "store_uav_typed";
    case 165: return "ld_raw"; case 166: return "store_raw";
    case 167: return "ld_structured"; case 168: return "store_structured";
    case 173: return "atomic_iadd"; case 206: return "dcl_gs_instance_count";
    default: return "op";
    }
}

bool parse_shdr_insts(const void *src, SIZE_T size, std::vector<sm4_inst> &insts, SIZE_T *stream_end_bytes, uint32_t *ver_out = nullptr)
{
    std::vector<dxbc_chunk> cs;
    if (!parse_dxbc(src, size, cs)) return false;
    const dxbc_chunk *sh = nullptr;
    for (auto &c : cs) if (c.tag == TAG_SHEX || c.tag == TAG_SHDR) { sh = &c; break; }
    if (!sh || sh->size < 8) return false;
    uint32_t ver = rd32(sh->data);
    uint32_t total_dwords = rd32(sh->data + 4);
    if (total_dwords < 2 || total_dwords > sh->size / 4) return false;
    if (ver_out) *ver_out = ver;

    insts.clear();
    uint32_t pos = 2;
    while (pos < total_dwords) {
        uint32_t tok = rd32(sh->data + (size_t)pos * 4);
        uint32_t op = tok & 0x7FFu;
        uint32_t len = (tok >> 24) & 0x7Fu;
        if (op == 53 /* CUSTOMDATA */) {
            if (total_dwords - pos < 2) return false;
            len = rd32(sh->data + (size_t)(pos + 1) * 4);
            if (len < 2 || len > total_dwords - pos) return false;
        } else if (len == 0 || len > total_dwords - pos) {
            return false;
        }
        if (!tt::try_vec_grow(insts, insts.size() + 1u)) return false;
        insts.push_back({ (SIZE_T)(pos - 2) * 4, (SIZE_T)len * 4, pos, len, op, !is_sm4_non_exec_opcode(op) });
        pos += len;
    }
    if (stream_end_bytes) *stream_end_bytes = (SIZE_T)(total_dwords - 2) * 4;
    return true;
}

bool is_shader_target_header(const std::string &line)
{
    if (line.size() < 6 || line.size() > 16) return false;
    char c = line[0];
    if ((c == 'v' || c == 'p' || c == 'g' || c == 'h' || c == 'd' || c == 'c') &&
        line[1] == 's' && line[2] == '_' && line[3] >= '0' && line[3] <= '9' && line[4] == '_')
        return true;
    return false;
}

void split_disasm_inst_lines(const char *text, size_t len, std::vector<std::string> &out)
{
    out.clear();
    size_t i = 0;
    bool in_block = false;
    while (i < len) {
        size_t nl = i;
        while (nl < len && text[nl] != '\n' && text[nl] != '\0') nl++;
        size_t end = nl;
        if (end > i && text[end - 1] == '\r') end--;
        size_t s = i;
        while (s < end && (text[s] == ' ' || text[s] == '\t')) s++;
        std::string line;
        if (!tt::try_str_reserve(line, end - s)) return;
        line.assign(text + s, end - s);
        if (in_block) {
            if (!out.empty()) {
                size_t need = 0;
                if (__builtin_add_overflow(out.back().size(), line.size() + 1u, &need) || !tt::try_str_reserve(out.back(), need))
                    return;
                out.back().push_back('\n');
                out.back().append(line);
            }
            if (line.find('}') != std::string::npos) in_block = false;
        } else if (!line.empty() && !(line.size() >= 2 && line[0] == '/' && line[1] == '/') && !is_shader_target_header(line)) {
            bool opens = (line.find('{') != std::string::npos && line.find('}') == std::string::npos);
            if (!tt::try_vec_grow(out, out.size() + 1u)) return;
            out.push_back(std::move(line));
            if (opens) in_block = true;
        }
        if (nl < len && text[nl] == '\0') break;
        i = nl + 1;
    }
}

size_t format_sm4_inst_fallback(const sm4_inst &inst, char *buf, size_t cap)
{
    const char *name = sm4_opcode_name(inst.opcode);
    int n = !strcmp(name, "op") ? snprintf(buf, cap, "op_%u", inst.opcode)
                                : snprintf(buf, cap, "%s", name);
    if (n <= 0) return 0;
    return (size_t)n < cap ? (size_t)n : (cap ? cap - 1 : 0);
}

bool append_comments(tt::TryBuf &out, const char *comments)
{
    if (!comments || !comments[0]) return true;
    const char *p = comments;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len && p[len - 1] == '\r') len--;
        if (!(len >= 2 && p[0] == '/' && p[1] == '/')) {
            if (!out.append("// ", 3)) return false;
        }
        if (len && !out.append(p, len)) return false;
        if (!out.append("\n", 1)) return false;
        if (!nl) break;
        p = nl + 1;
    }
    return true;
}
} // namespace

static WINAPI HRESULT tt_D3DGetTraceInstructionOffsets(const void *src, SIZE_T src_size, UINT flags, SIZE_T start_index,
                                                       SIZE_T num_insts, SIZE_T *offsets, SIZE_T *total_insts)
{
    if (num_insts > 0 && offsets && !tt_mem_writable(offsets, sizeof(*offsets))) return E_INVALIDARG_;
    if (total_insts && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(total_insts), nullptr)) return E_INVALIDARG_;
    if (!src || src_size < 32 || (flags & ~GET_INST_INCLUDE_NON_EXEC)) return E_INVALIDARG_;

    DxbcBuf snap;
    if (snapshot_dxbc(src, src_size, snap, nullptr, E_INVALIDARG_) < 0) return E_INVALIDARG_;

    std::vector<sm4_inst> insts;
    SIZE_T end_bytes = 0;
    if (!parse_shdr_insts(snap.data(), snap.size(), insts, &end_bytes)) return E_INVALIDARG_;

    bool include_non_exec = (flags & GET_INST_INCLUDE_NON_EXEC) != 0;
    std::vector<SIZE_T> matched;
    if (!tt::try_vec_grow(matched, insts.size())) return E_OUTOFMEMORY_;
    for (const auto &in : insts) if (include_non_exec || in.exec) matched.push_back(in.byte_offset);

    if (num_insts == 0) {
        if (total_insts && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(total_insts), reinterpret_cast<void *>(matched.size())))
            return E_INVALIDARG_;
        return S_OK;
    }
    if (start_index >= matched.size()) {
        if (total_insts && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(total_insts), reinterpret_cast<void *>(matched.size())))
            return E_INVALIDARG_;
        return E_INVALIDARG_;
    }

    SIZE_T count = std::min(num_insts, matched.size() - start_index);
    size_t obytes = 0;
    if (offsets) {
        if (!tt::checked_mul((size_t)count, sizeof(SIZE_T), &obytes) || !tt_mem_writable(offsets, obytes))
            return E_INVALIDARG_;
    }
    if (total_insts && !tt_mem_writable(total_insts, sizeof(*total_insts))) return E_INVALIDARG_;
    if (offsets && !tt_poke_copy(offsets, matched.data() + start_index, obytes))
        return E_INVALIDARG_;
    if (total_insts && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(total_insts), reinterpret_cast<void *>(matched.size())))
        return E_INVALIDARG_;
    return S_OK;
}

static WINAPI __attribute__((noinline)) HRESULT disassemble_region_body(const void *src, SIZE_T src_size, UINT flags, const char *comments,
                                                        SIZE_T start_offset, SIZE_T num_insts, SIZE_T *finish_offset, ID3DBlob_ **out)
{
    std::string cmt;
    if (comments && !tt_read_guest_astr(comments, cmt)) return E_INVALIDARG_;

    DxbcBuf snap;
    if (snapshot_dxbc(src, src_size, snap, nullptr, E_INVALIDARG_) < 0) return E_INVALIDARG_;

    std::vector<sm4_inst> insts;
    SIZE_T stream_end = 0;
    if (!parse_shdr_insts(snap.data(), snap.size(), insts, &stream_end)) return E_INVALIDARG_;

    auto publish_region = [&](const void *buf, size_t len, SIZE_T fin_off) -> HRESULT {
        ID3DBlob_ *local = nullptr;
        HRESULT hr = new_blob(buf, len, &local);
        if (hr != S_OK) return hr;
        if (finish_offset && !tt_mem_writable(finish_offset, sizeof(*finish_offset))) {
            local->Release();
            return E_INVALIDARG_;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), local)) {
            local->Release();
            return E_INVALIDARG_;
        }
        if (finish_offset && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(finish_offset), reinterpret_cast<void *>(fin_off))) {
            (void)tt::com_clear(out);
            local->Release();
            return E_INVALIDARG_;
        }
        return S_OK;
    };

    SIZE_T start_idx = insts.size();
    if (start_offset == stream_end && num_insts == 0) {
        tt::TryBuf text;
        if (!append_comments(text, cmt.empty() ? nullptr : cmt.c_str()) || !text.append("\0", 1))
            return E_OUTOFMEMORY_;
        return publish_region(text.data(), text.size(), stream_end);
    }
    for (SIZE_T i = 0; i < insts.size(); i++) {
        if (insts[i].byte_offset == start_offset) { start_idx = i; break; }
    }
    if (start_idx == insts.size()) return E_INVALIDARG_;

    SIZE_T end_idx = (num_insts > insts.size() - start_idx) ? insts.size() : start_idx + num_insts;
    SIZE_T fin_off = (end_idx < insts.size()) ? insts[end_idx].byte_offset : stream_end;

    std::vector<std::string> disasm_lines;
    ID3DBlob_ *full = nullptr;
    UINT vk_flags = flags & ~(DISASM_ENABLE_COLOR_CODE | DISASM_ENABLE_INST_NUM | DISASM_ENABLE_INST_OFFSET);
    if (load() && vk.disassemble) {
        HRESULT dhr = vk.disassemble(snap.data(), snap.size(), vk_flags, nullptr, &full);
        if (dhr == S_OK && full)
            split_disasm_inst_lines((const char *)full->GetBufferPointer(), full->GetBufferSize(), disasm_lines);
        if (full) full->Release();
    }

    tt::TryBuf text;
    if (!append_comments(text, cmt.empty() ? nullptr : cmt.c_str())) return E_OUTOFMEMORY_;
    bool use_vk = disasm_lines.size() == insts.size();
    for (SIZE_T i = start_idx; i < end_idx; i++) {
        if (flags & DISASM_ENABLE_INST_NUM) {
            char nb[32]; int nn = snprintf(nb, sizeof nb, "/* %4zu */ ", (size_t)i);
            if (nn > 0 && !text.append(nb, (size_t)nn < sizeof nb ? (size_t)nn : sizeof(nb) - 1)) return E_OUTOFMEMORY_;
        }
        if (flags & DISASM_ENABLE_INST_OFFSET) {
            char ob[32]; int on = snprintf(ob, sizeof ob, "/* 0x%04zx */ ", (size_t)insts[i].byte_offset);
            if (on > 0 && !text.append(ob, (size_t)on < sizeof ob ? (size_t)on : sizeof(ob) - 1)) return E_OUTOFMEMORY_;
        }
        if (use_vk) {
            if (!disasm_lines[i].empty() && !text.append(disasm_lines[i].data(), disasm_lines[i].size()))
                return E_OUTOFMEMORY_;
        } else {
            char fb[64];
            size_t fn = format_sm4_inst_fallback(insts[i], fb, sizeof fb);
            if (fn && !text.append(fb, fn)) return E_OUTOFMEMORY_;
        }
        if (!text.append("\n", 1)) return E_OUTOFMEMORY_;
    }
    if (!text.append("\0", 1)) return E_OUTOFMEMORY_;
    return publish_region(text.data(), text.size(), fin_off);
}

static WINAPI HRESULT tt_D3DDisassembleRegion(const void *src, SIZE_T src_size, UINT flags, const char *comments,
                                              SIZE_T start_offset, SIZE_T num_insts, SIZE_T *finish_offset, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    if (!tt_mem_writable(out, sizeof(*out)) ||
        (finish_offset && !tt_mem_writable(finish_offset, sizeof(*finish_offset))))
        return E_INVALIDARG_;
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    if (finish_offset && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(finish_offset), reinterpret_cast<void *>(start_offset)))
        return E_INVALIDARG_;
    if (!src || src_size < 32) return E_INVALIDARG_;
    return disassemble_region_body(src, src_size, flags, comments, start_offset, num_insts, finish_offset, out);
}

/* ---- D3DDisassemble10Effect: inspect any ID3D10Effect through its public COM interface ---- */
namespace {
bool tb_str(tt::TryBuf &dst, const char *s) { return !s || dst.append(s, strlen(s)); }
bool tb_chr(tt::TryBuf &dst, char c) { return dst.append(&c, 1); }

bool append_effect_str(tt::TryBuf &dst, const char *s, const char *fallback)
{
    std::string out;
    if (s && tt_read_guest_astr(s, out)) return dst.append(out.data(), out.size());
    return tb_str(dst, fallback);
}

bool append_indented(tt::TryBuf &dst, const char *src, size_t len, const char *prefix)
{
    size_t plen = strlen(prefix);
    size_t i = 0;
    while (i < len && src[i] != '\0') {
        size_t nl = i;
        while (nl < len && src[nl] != '\n' && src[nl] != '\0') nl++;
        size_t end = nl;
        if (end > i && src[end - 1] == '\r') end--;
        if (!dst.append(prefix, plen) || !dst.append(src + i, end - i) || !tb_chr(dst, '\n')) return false;
        if (nl >= len || src[nl] == '\0') break;
        i = nl + 1;
    }
    return true;
}

struct EffectScratch {
    D3D10_EFFECT_DESC_ desc;
    D3D10_EFFECT_VARIABLE_DESC_ vd;
    D3D10_EFFECT_TYPE_DESC_ td;
    D3D10_EFFECT_VARIABLE_DESC_ mvd;
    D3D10_EFFECT_TYPE_DESC_ mtd;
    D3D10_TECHNIQUE_DESC_ tdesc;
    D3D10_PASS_DESC_ pdesc;
    D3D10_PASS_SHADER_DESC_ psd;
    D3D10_EFFECT_SHADER_DESC_ sd;
};

bool emit_pass_shader(tt::TryBuf &out, EffectScratch *es, const char *setter, const D3D10_PASS_SHADER_DESC_ &psd, UINT flags)
{
    if (!psd.pShaderVariable || !tt_probe_com_slots(psd.pShaderVariable, { 0, 25 }, false)) return true;
    BOOL valid = FALSE;
    { tt::AppCall app; valid = psd.pShaderVariable->IsValid(); }
    if (!valid) return true;
    es->sd = {};
    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = psd.pShaderVariable->GetShaderDesc(psd.ShaderIndex, &es->sd); }
    D3D10_EFFECT_SHADER_DESC_ sd = es->sd;
    if (hr < 0 || !sd.pBytecode || !sd.BytecodeLength) return true;

    char hdr[128];
    snprintf(hdr, sizeof hdr, "        %s( asm {\n", setter);
    if (!tb_str(out, hdr)) return false;
    ID3DBlob_ *dis = nullptr;
    if (disassemble_dxbc_impl(sd.pBytecode, sd.BytecodeLength, flags, nullptr, &dis) == S_OK && dis) {
        bool ok = append_indented(out, (const char *)dis->GetBufferPointer(), dis->GetBufferSize(), "            ");
        dis->Release();
        if (!ok) return false;
    } else {
        DxbcBuf snap;
        std::vector<sm4_inst> insts;
        SIZE_T end_b = 0;
        if (snapshot_dxbc(sd.pBytecode, sd.BytecodeLength, snap, nullptr, E_FAIL_) == S_OK &&
            parse_shdr_insts(snap.data(), snap.size(), insts, &end_b)) {
            for (const auto &in : insts) {
                char fb[64];
                size_t fn = format_sm4_inst_fallback(in, fb, sizeof fb);
                if (!tb_str(out, "            ") || (fn && !out.append(fb, fn)) || !tb_chr(out, '\n')) return false;
            }
        } else {
            snprintf(hdr, sizeof hdr, "            // %u bytes\n", sd.BytecodeLength);
            if (!tb_str(out, hdr)) return false;
        }
    }
    return tb_str(out, "        } );\n");
}
} // namespace

static WINAPI HRESULT tt_D3DDisassemble10Effect(ID3D10Effect_ *effect, UINT flags, ID3DBlob_ **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    if (!effect || !tt_probe_com_slots(effect, { 3, 6 }, false)) return E_INVALIDARG_;
    BOOL eff_valid = FALSE;
    { tt::AppCall app; eff_valid = effect->IsValid(); }
    if (!eff_valid) return E_INVALIDARG_;

    auto *es = (EffectScratch *)tt_heap_alloc(sizeof(EffectScratch), true);
    if (!es) return E_OUTOFMEMORY_;
    tt::UnwindUndo es_undo(es, tt_heap_free);
    auto *text_p = new (std::nothrow) tt::TryBuf();
    if (!text_p) { es_undo.end(); tt_heap_free(es); return E_OUTOFMEMORY_; }
    tt::UnwindUndo text_undo(text_p, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    tt::TryBuf &text = *text_p;
    auto finish = [&](HRESULT r) -> HRESULT {
        text_undo.end();
        delete text_p;
        es_undo.end();
        tt_heap_free(es);
        return r;
    };

    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = effect->GetDesc(&es->desc); }
    if (hr < 0) return finish(hr);
    D3D10_EFFECT_DESC_ desc = es->desc;

    char buf[256];
    if (!tb_str(text, "//\n// FX Version: fx_4_0\n")) return finish(E_OUTOFMEMORY_);
    if (desc.IsChildEffect && !tb_str(text, "// Child effect\n")) return finish(E_OUTOFMEMORY_);
    snprintf(buf, sizeof buf, "// %u local buffer(s), %u global variable(s), %u technique(s)\n//\n\n",
             desc.ConstantBuffers, desc.GlobalVariables, desc.Techniques);
    if (!tb_str(text, buf)) return finish(E_OUTOFMEMORY_);

    UINT n_cbs = desc.ConstantBuffers;
    if (n_cbs && tt_probe_com_slots(effect, { 7 }, false)) {
        for (UINT i = 0; i < n_cbs; i++) {
            ID3D10EffectConstantBuffer_ *cb = nullptr;
            { tt::AppCall app; cb = effect->GetConstantBufferByIndex(i); }
            if (!cb || !tt_probe_com_slots(cb, { 0, 1, 2 }, false)) continue;
            BOOL cb_valid = FALSE;
            { tt::AppCall app; cb_valid = cb->IsValid(); }
            if (!cb_valid) continue;
            es->vd = {};
            { tt::AppCall app; hr = cb->GetDesc(&es->vd); }
            if (hr < 0) continue;
            if (!tb_str(text, "cbuffer ") || !append_effect_str(text, es->vd.Name, "<unnamed>") || !tb_str(text, "\n{\n"))
                return finish(E_OUTOFMEMORY_);
            ID3D10EffectType_ *ty = nullptr;
            { tt::AppCall app; ty = cb->GetType(); }
            es->td = {};
            BOOL ty_valid = FALSE;
            HRESULT ty_hr = E_FAIL_;
            if (ty && tt_probe_com_slots(ty, { 0, 1 }, false)) {
                tt::AppCall app;
                ty_valid = ty->IsValid();
                if (ty_valid) ty_hr = ty->GetDesc(&es->td);
            }
            if (ty_valid && ty_hr >= 0 && tt_probe_com_slots(cb, { 5 }, false)) {
                UINT n_mem = es->td.Members;
                for (UINT m = 0; m < n_mem; m++) {
                    ID3D10EffectVariable_ *mv = nullptr;
                    { tt::AppCall app; mv = cb->GetMemberByIndex(m); }
                    if (!mv || !tt_probe_com_slots(mv, { 0, 1, 2 }, false)) continue;
                    BOOL mv_valid = FALSE;
                    es->mvd = {};
                    HRESULT mv_hr = E_FAIL_;
                    {
                        tt::AppCall app;
                        mv_valid = mv->IsValid();
                        if (mv_valid) mv_hr = mv->GetDesc(&es->mvd);
                    }
                    if (!mv_valid || mv_hr < 0) continue;
                    D3D10_EFFECT_VARIABLE_DESC_ mvd = es->mvd;
                    ID3D10EffectType_ *mty = nullptr;
                    { tt::AppCall app; mty = mv->GetType(); }
                    es->mtd = {};
                    BOOL mty_ok = FALSE;
                    HRESULT mty_hr = E_FAIL_;
                    if (mty && tt_probe_com_slots(mty, { 0, 1 }, false)) {
                        tt::AppCall app;
                        mty_ok = mty->IsValid();
                        if (mty_ok) mty_hr = mty->GetDesc(&es->mtd);
                    }
                    snprintf(buf, sizeof buf, "; // Offset: %u, size: %u\n", mvd.BufferOffset, es->mtd.UnpackedSize);
                    if (!tb_str(text, "    ") ||
                        !append_effect_str(text, (mty_ok && mty_hr >= 0) ? es->mtd.TypeName : nullptr, "var") ||
                        !tb_chr(text, ' ') || !append_effect_str(text, mvd.Name, "<unnamed>") || !tb_str(text, buf))
                        return finish(E_OUTOFMEMORY_);
                }
            }
            if (!tb_str(text, "}\n\n")) return finish(E_OUTOFMEMORY_);
        }
    }

    UINT n_globs = desc.GlobalVariables;
    if (n_globs && tt_probe_com_slots(effect, { 9 }, false)) {
        for (UINT i = 0; i < n_globs; i++) {
            ID3D10EffectVariable_ *v = nullptr;
            { tt::AppCall app; v = effect->GetVariableByIndex(i); }
            if (!v || !tt_probe_com_slots(v, { 0, 1, 2, 9 }, false)) continue;
            BOOL v_valid = FALSE;
            { tt::AppCall app; v_valid = v->IsValid(); }
            if (!v_valid) continue;
            ID3D10EffectConstantBuffer_ *parent = nullptr;
            { tt::AppCall app; parent = v->GetParentConstantBuffer(); }
            if (parent && tt_probe_com_slots(parent, { 0 }, false)) {
                BOOL p_valid = FALSE;
                { tt::AppCall app; p_valid = parent->IsValid(); }
                if (p_valid) continue;
            }
            es->vd = {};
            { tt::AppCall app; hr = v->GetDesc(&es->vd); }
            if (hr < 0) continue;
            D3D10_EFFECT_VARIABLE_DESC_ vd = es->vd;
            ID3D10EffectType_ *ty = nullptr;
            { tt::AppCall app; ty = v->GetType(); }
            es->td = {};
            BOOL ty_ok = FALSE;
            HRESULT ty_hr = E_FAIL_;
            if (ty && tt_probe_com_slots(ty, { 0, 1 }, false)) {
                tt::AppCall app;
                ty_ok = ty->IsValid();
                if (ty_ok) ty_hr = ty->GetDesc(&es->td);
            }
            if (!append_effect_str(text, (ty_ok && ty_hr >= 0) ? es->td.TypeName : nullptr, "var") ||
                !tb_chr(text, ' ') || !append_effect_str(text, vd.Name, "<unnamed>"))
                return finish(E_OUTOFMEMORY_);
            std::string sem;
            if (vd.Semantic && tt_read_guest_astr(vd.Semantic, sem) && !sem.empty()) {
                if (!tb_str(text, " : ") || !text.append(sem.data(), sem.size())) return finish(E_OUTOFMEMORY_);
            }
            if (!tb_str(text, ";\n")) return finish(E_OUTOFMEMORY_);
        }
    }
    if (desc.GlobalVariables && !tb_chr(text, '\n')) return finish(E_OUTOFMEMORY_);

    UINT n_techs = desc.Techniques;
    if (n_techs && tt_probe_com_slots(effect, { 12 }, false)) {
        for (UINT t = 0; t < n_techs; t++) {
            ID3D10EffectTechnique_ *tech = nullptr;
            { tt::AppCall app; tech = effect->GetTechniqueByIndex(t); }
            if (!tech || !tt_probe_com_slots(tech, { 0, 1 }, false)) continue;
            BOOL t_valid = FALSE;
            es->tdesc = {};
            HRESULT t_hr = E_FAIL_;
            { tt::AppCall app; t_valid = tech->IsValid(); if (t_valid) t_hr = tech->GetDesc(&es->tdesc); }
            if (!t_valid || t_hr < 0) continue;
            D3D10_TECHNIQUE_DESC_ tdesc = es->tdesc;
            if (!tb_str(text, "technique10 ") || !append_effect_str(text, tdesc.Name, "<unnamed>") || !tb_str(text, "\n{\n"))
                return finish(E_OUTOFMEMORY_);
            UINT n_passes = tdesc.Passes;
            if (n_passes && tt_probe_com_slots(tech, { 4 }, false)) {
                for (UINT p = 0; p < n_passes; p++) {
                    ID3D10EffectPass_ *pass = nullptr;
                    { tt::AppCall app; pass = tech->GetPassByIndex(p); }
                    if (!pass || !tt_probe_com_slots(pass, { 0, 1, 2, 3, 4 }, false)) continue;
                    BOOL p_valid = FALSE;
                    es->pdesc = {};
                    HRESULT p_hr = E_FAIL_;
                    { tt::AppCall app; p_valid = pass->IsValid(); if (p_valid) p_hr = pass->GetDesc(&es->pdesc); }
                    if (!p_valid || p_hr < 0) continue;
                    if (!tb_str(text, "    pass ") || !append_effect_str(text, es->pdesc.Name, "<unnamed>") || !tb_str(text, "\n    {\n"))
                        return finish(E_OUTOFMEMORY_);
                    es->psd = {};
                    HRESULT sh_hr = E_FAIL_;
                    { tt::AppCall app; sh_hr = pass->GetVertexShaderDesc(&es->psd); }
                    if (sh_hr >= 0 && !emit_pass_shader(text, es, "SetVertexShader", es->psd, flags)) return finish(E_OUTOFMEMORY_);
                    es->psd = {};
                    { tt::AppCall app; sh_hr = pass->GetGeometryShaderDesc(&es->psd); }
                    if (sh_hr >= 0 && !emit_pass_shader(text, es, "SetGeometryShader", es->psd, flags)) return finish(E_OUTOFMEMORY_);
                    es->psd = {};
                    { tt::AppCall app; sh_hr = pass->GetPixelShaderDesc(&es->psd); }
                    if (sh_hr >= 0 && !emit_pass_shader(text, es, "SetPixelShader", es->psd, flags)) return finish(E_OUTOFMEMORY_);
                    if (!tb_str(text, "    }\n")) return finish(E_OUTOFMEMORY_);
                }
            }
            if (!tb_str(text, "}\n")) return finish(E_OUTOFMEMORY_);
        }
    }

    if (!tb_chr(text, '\0')) return finish(E_OUTOFMEMORY_);
    HRESULT nhr = new_blob(text.data(), text.size(), out);
    return finish(nhr == E_POINTER ? E_INVALIDARG_ : nhr);
}

/* ---- D3DDisassemble11Trace ---- */
namespace {
/* D3D11_TRACE_REGISTER_TYPE (d3d11shadertracing.h) */
const char *trace_reg_prefix(UINT reg_type)
{
    switch (reg_type) {
    case 0:  return "oNull";
    case 1:  return "v";
    case 2:  return "vPrim";
    case 3:  return "icb";
    case 4:  return "r";
    case 5:  return "x";
    case 6:  return "o";
    case 7:  return "oDepth";
    case 8:  return "cb";
    case 9:  return "l";
    case 10: return "s";
    case 11: return "t";
    case 12: return "rasterizer";
    case 13: return "oMask";
    case 14: return "m";
    case 15: return "this";
    case 16: return "vOutputControlPointID";
    case 17: return "vForkInstanceID";
    case 18: return "vJoinInstanceID";
    case 19: return "vicp";
    case 20: return "vocp";
    case 21: return "vpc";
    case 22: return "vDomain";
    case 23: return "u";
    case 24: return "g";
    case 25: return "vThreadID";
    case 26: return "vThreadGroupID";
    case 27: return "vThreadIDInGroup";
    case 28: return "vCoverage";
    case 29: return "vThreadIDInGroupFlattened";
    case 30: return "vGSInstanceID";
    case 31: return "oDepthGE";
    case 32: return "oDepthLE";
    case 33: return "d";
    case 34: return "vCycleCounter";
    case 35: return "fp";
    default: return "reg";
    }
}

bool format_trace_reg(tt::TryBuf &out, const char *tag, const D3D11_TRACE_REGISTER_ &reg, const D3D11_TRACE_VALUE_ &val)
{
    char buf[192];
    bool is_2d = (reg.RegType == 5 /* x */ || reg.RegType == 8 /* cb */ ||
                  reg.RegType == 19 /* vicp */ || reg.RegType == 20 /* vocp */);
    int n = 0;
    if (is_2d) {
        n = snprintf(buf, sizeof buf, "    // %s %s[%u][%u] = (0x%08x, 0x%08x, 0x%08x, 0x%08x) mask=0x%x\n",
                     tag, trace_reg_prefix(reg.RegType), (unsigned)reg.Index2D[0], (unsigned)reg.Index2D[1],
                     val.Bits[0], val.Bits[1], val.Bits[2], val.Bits[3], (unsigned)val.ValidMask);
    } else {
        n = snprintf(buf, sizeof buf, "    // %s %s%u = (0x%08x, 0x%08x, 0x%08x, 0x%08x) mask=0x%x\n",
                     tag, trace_reg_prefix(reg.RegType), (unsigned)reg.Index1D,
                     val.Bits[0], val.Bits[1], val.Bits[2], val.Bits[3], (unsigned)val.ValidMask);
    }
    if (n <= 0) return true;
    size_t len = (size_t)n < sizeof buf ? (size_t)n : sizeof(buf) - 1;
    return out.append(buf, len);
}
} // namespace

static WINAPI __attribute__((noinline)) HRESULT disassemble_11_trace_body(const void *src, SIZE_T src_size, ID3D11ShaderTrace_ *trace,
                                                          UINT start_step, UINT num_steps, UINT flags, ID3DBlob_ **out)
{
    if (!tt_probe_com_slots(trace, { 3, 8, 9, 10 }, false)) return E_INVALIDARG_;

    struct TraceState {
        DxbcBuf snap;
        std::vector<sm4_inst> insts;
        std::vector<size_t> exec_to_all;
        std::vector<std::string> disasm_lines;
        tt::TryBuf text;
    };
    struct TraceScratch {
        uint64_t test_count;
        D3D11_TRACE_STEP_ step;
        D3D11_TRACE_REGISTER_ reg;
        D3D11_TRACE_VALUE_ val;
    };
    auto *ts = new (std::nothrow) TraceState();
    if (!ts) return E_OUTOFMEMORY_;
    tt::UnwindUndo ts_undo(ts, [](void *p) { delete static_cast<TraceState *>(p); });
    auto *sc = (TraceScratch *)tt_heap_alloc(sizeof(TraceScratch), true);
    if (!sc) { ts_undo.end(); delete ts; return E_OUTOFMEMORY_; }
    tt::UnwindUndo sc_undo(sc, tt_heap_free);
    auto finish = [&](HRESULT hr) -> HRESULT {
        sc_undo.end();
        tt_heap_free(sc);
        ts_undo.end();
        delete ts;
        return hr;
    };

    if (snapshot_dxbc(src, src_size, ts->snap, nullptr, E_INVALIDARG_) < 0) return finish(E_INVALIDARG_);

    SIZE_T end_b = 0;
    if (!parse_shdr_insts(ts->snap.data(), ts->snap.size(), ts->insts, &end_b)) return finish(E_INVALIDARG_);

    /* D3D11_TRACE_STEP::ID is a 0-based index into executable instructions (matching D3DGetTraceInstructionOffsets) */
    if (!tt::try_vec_grow(ts->exec_to_all, ts->insts.size())) return finish(E_OUTOFMEMORY_);
    for (size_t i = 0; i < ts->insts.size(); i++) {
        if (ts->insts[i].exec) ts->exec_to_all.push_back(i);
    }

    HRESULT hr = E_FAIL_;
    { tt::AppCall app; hr = trace->TraceReady(&sc->test_count); }
    if (hr < 0) return finish(hr);
    if (hr != S_OK) return finish(E_FAIL_);

    ID3DBlob_ *full = nullptr;
    if (load() && vk.disassemble) {
        HRESULT dhr = vk.disassemble(ts->snap.data(), ts->snap.size(), 0, nullptr, &full);
        if (dhr == S_OK && full)
            split_disasm_inst_lines((const char *)full->GetBufferPointer(), full->GetBufferSize(), ts->disasm_lines);
        if (full) full->Release();
    }
    bool use_vk = ts->disasm_lines.size() == ts->insts.size();

    auto append_str = [&](const char *s, size_t n) -> bool {
        return ts->text.append(s, n);
    };
    static const char hdr[] = "// Shader trace disassembly\n";
    if (!append_str(hdr, sizeof(hdr) - 1)) return finish(E_OUTOFMEMORY_);
    for (UINT k = 0; k < num_steps; k++) {
        if (k > 0xffffffffu - start_step) break;
        UINT step_idx = start_step + k;
        sc->step = {};
        { tt::AppCall app; hr = trace->GetStep(step_idx, &sc->step); }
        if (hr < 0) {
            if (k == 0) return finish(hr);
            break;
        }
        D3D11_TRACE_STEP_ step = sc->step;
        char buf[160];
        int n = 0;
        if (flags & DISASM_ENABLE_INST_CYCLE)
            n = snprintf(buf, sizeof buf, "// step %u (inst %u, %s, cycle %llu)\n",
                         step_idx, step.ID, step.InstructionActive ? "active" : "inactive",
                         (unsigned long long)step.CurrentGlobalCycle);
        else
            n = snprintf(buf, sizeof buf, "// step %u (inst %u, %s)\n",
                         step_idx, step.ID, step.InstructionActive ? "active" : "inactive");
        if (n > 0 && !append_str(buf, (size_t)n < sizeof buf ? (size_t)n : sizeof(buf) - 1)) return finish(E_OUTOFMEMORY_);
        if (step.ID < ts->exec_to_all.size()) {
            size_t idx = ts->exec_to_all[step.ID];
            char fb[64];
            const char *lp = nullptr;
            size_t ln = 0;
            if (use_vk) {
                lp = ts->disasm_lines[idx].data();
                ln = ts->disasm_lines[idx].size();
            } else {
                ln = format_sm4_inst_fallback(ts->insts[idx], fb, sizeof fb);
                lp = fb;
            }
            if ((ln && !append_str(lp, ln)) || !append_str("\n", 1)) return finish(E_OUTOFMEMORY_);
        }
        for (UINT r = 0; r < step.NumRegistersRead; r++) {
            sc->reg = {}; sc->val = {};
            HRESULT rhr = E_FAIL_;
            { tt::AppCall app; rhr = trace->GetReadRegister(step_idx, r, &sc->reg, &sc->val); }
            if (rhr >= 0 && !format_trace_reg(ts->text, "read", sc->reg, sc->val)) return finish(E_OUTOFMEMORY_);
        }
        for (UINT w = 0; w < step.NumRegistersWritten; w++) {
            sc->reg = {}; sc->val = {};
            HRESULT whr = E_FAIL_;
            { tt::AppCall app; whr = trace->GetWrittenRegister(step_idx, w, &sc->reg, &sc->val); }
            if (whr >= 0 && !format_trace_reg(ts->text, "write", sc->reg, sc->val)) return finish(E_OUTOFMEMORY_);
        }
    }
    if (!ts->text.append("", 1)) return finish(E_OUTOFMEMORY_);
    return finish(new_blob(ts->text.data(), ts->text.size(), out));
}

static WINAPI HRESULT tt_D3DDisassemble11Trace(const void *src, SIZE_T src_size, ID3D11ShaderTrace_ *trace,
                                               UINT start_step, UINT num_steps, UINT flags, ID3DBlob_ **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    if (!src || src_size < 32 || !trace) return E_INVALIDARG_;
    return disassemble_11_trace_body(src, src_size, trace, start_step, num_steps, flags, out);
}

static int g_d3dc_debug_mute = 0;

static WINAPI BOOL tt_DebugSetMute(void)
{
    __atomic_store_n(&g_d3dc_debug_mute, 1, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI HRESULT tt_D3DReturnFailure1(HRESULT hr, DWORD line, const char *file)
{
    if (__builtin_expect(tt_debug, 0) && hr < 0 && !__atomic_load_n(&g_d3dc_debug_mute, __ATOMIC_ACQUIRE)) {
        std::string fsnap;
        if (file && tt_peek_guest_astr(file, fsnap))
            TT_TRACE("D3DReturnFailure1: hr=0x%08x at %s:%u\n", (unsigned)hr, fsnap.c_str(), (unsigned)line);
        else
            TT_TRACE("D3DReturnFailure1: hr=0x%08x at <d3dcompiler>:%u\n", (unsigned)hr, (unsigned)line);
    }
    return hr;
}

TT_EXPORTS("d3dcompiler_46", d3dc_46,
    { "D3DCompile", (void *)tt_D3DCompile_v<46> },
    { "D3DCompile2", (void *)tt_D3DCompile2_v<46> },
    { "D3DPreprocess", (void *)tt_D3DPreprocess_v<46> },
    { "D3DReflect", (void *)tt_D3DReflect_v<46> })
TT_EXPORTS("d3dcompiler_47", d3dc_47,
    { "D3DCompile", (void *)tt_D3DCompile_v<47> },
    { "D3DCompile2", (void *)tt_D3DCompile2_v<47> },
    { "D3DPreprocess", (void *)tt_D3DPreprocess_v<47> },
    { "D3DReflect", (void *)tt_D3DReflect_v<47> })
TT_EXPORTS("d3dcompiler", d3dc_common,
    TT_X(D3DCompileFromFile), TT_X(D3DCreateBlob), TT_X(D3DGetBlobPart), TT_X(D3DGetDebugInfo), TT_X(D3DGetInputSignatureBlob),
    TT_X(D3DGetOutputSignatureBlob), TT_X(D3DGetInputAndOutputSignatureBlob), TT_X(D3DStripShader), TT_X(D3DDisassemble), TT_X(D3DSetBlobPart),
    TT_X(D3DReadFileToBlob), TT_X(D3DWriteBlobToFile),
    TT_X(D3DCompressShaders), TT_X(D3DDecompressShaders), TT_X(D3DGetTraceInstructionOffsets),
    TT_X(D3DDisassembleRegion), TT_X(D3DDisassemble10Effect), TT_X(D3DDisassemble11Trace),
    TT_X(D3DReturnFailure1), TT_X(DebugSetMute))

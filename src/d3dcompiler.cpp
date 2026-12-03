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
 * Without libvkd3d-utils.so.1 the functions fail with HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND).
 */
#include "titania.h"
#include "com.h"
#include <dlfcn.h>
#include <new>
#include <string>
#include <vector>

namespace tt_d3dc {
/* ID3DInclude: no IUnknown, two methods (d3dcommon.h); vkd3d calls ours, we call the application's */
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
} // namespace tt_d3dc
using namespace tt_d3dc;

namespace {

constexpr HRESULT E_FAIL_ = (HRESULT)0x80004005, E_INVALIDARG_ = (HRESULT)0x80070057, E_OUTOFMEMORY_ = (HRESULT)0x8007000E,
    MOD_NOT_FOUND = (HRESULT)0x8007007E;
inline HRESULT hr_from_win32(DWORD e) { return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : 0; }
struct SHADER_MACRO { const char *Name, *Definition; };

#define VK_WINAPI WINAPI
typedef HRESULT (VK_WINAPI *compile2vkd3d_t)(const void *, SIZE_T, const char *, const SHADER_MACRO *, ID3DInclude_ *, const char *, const char *,
                                             UINT, UINT, UINT, const void *, SIZE_T, ID3DBlob_ **, ID3DBlob_ **, unsigned);
typedef HRESULT (VK_WINAPI *preprocessvkd3d_t)(const void *, SIZE_T, const char *, const SHADER_MACRO *, ID3DInclude_ *, ID3DBlob_ **, ID3DBlob_ **, unsigned);
typedef HRESULT (VK_WINAPI *reflectvkd3d_t)(const void *, SIZE_T, const GUID &, void **, unsigned);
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
    createblob_t create_blob;
    blobpart_t blob_part;
    blob1_t debug_info, input_sig, output_sig, io_sig;
    strip_t strip;
    disasm_t disassemble;
} vk;
pthread_mutex_t vk_lock = PTHREAD_MUTEX_INITIALIZER;

bool load()
{
    pthread_mutex_lock(&vk_lock);
    if (!vk.tried) {
        vk.tried = true;
        vk.lib = dlopen("libvkd3d-utils.so.1", RTLD_NOW | RTLD_LOCAL);
        if (vk.lib) {
#define SYM(f, n) vk.f = (decltype(vk.f))dlsym(vk.lib, n)
            SYM(compile2, "D3DCompile2VKD3D"); SYM(preprocess, "D3DPreprocessVKD3D"); SYM(reflect, "D3DReflectVKD3D");
            SYM(create_blob, "D3DCreateBlob"); SYM(blob_part, "D3DGetBlobPart"); SYM(debug_info, "D3DGetDebugInfo");
            SYM(input_sig, "D3DGetInputSignatureBlob"); SYM(output_sig, "D3DGetOutputSignatureBlob");
            SYM(io_sig, "D3DGetInputAndOutputSignatureBlob"); SYM(strip, "D3DStripShader"); SYM(disassemble, "D3DDisassemble");
#undef SYM
            if (!vk.compile2 || !vk.create_blob) { dlclose(vk.lib); vk.lib = nullptr; }
        }
        if (!vk.lib) tt_log("d3dcompiler: libvkd3d-utils.so.1 (vkd3d) not found or too old; shader compilation is unavailable\n");
    }
    pthread_mutex_unlock(&vk_lock);
    return vk.lib != nullptr;
}

/* ---- Windows-path file access through kernel32 ---- */
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
bool read_file(const std::u16string &path, std::vector<char> &out, DWORD *err)
{
    auto cf = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW");
    auto rf = k32<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("ReadFile");
    auto sz = k32<BOOL (WINAPI *)(HANDLE, int64_t *)>("GetFileSizeEx");
    auto ch = k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle");
    auto gle = k32<DWORD (WINAPI *)(void)>("GetLastError");
    HANDLE h = cf((const WCHAR *)path.c_str(), 0x80000000 /* GENERIC_READ */, 1 /* SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { *err = gle(); return false; }
    int64_t s = 0;
    bool ok = sz(h, &s) && s < 0x40000000;
    if (ok) {
        out.resize((size_t)s);
        DWORD got = 0;
        ok = out.empty() || (rf(h, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size());
    }
    if (!ok) *err = gle() ? gle() : 1 /* ERROR_INVALID_FUNCTION */;
    ch(h);
    return ok;
}
std::u16string widen(const char *s)
{
    std::u16string r;
    if (!s) return r;
    int n = tt_utf8_to_utf16(s, -1, nullptr, 0);
    if (n > 0) { r.resize((size_t)n); tt_utf8_to_utf16(s, -1, (WCHAR *)r.data(), n); r.resize((size_t)n - 1); }
    return r;
}
std::u16string dir_of(const std::u16string &p)
{
    size_t s = p.find_last_of(u"\\/");
    return s == std::u16string::npos ? std::u16string() : p.substr(0, s + 1);
}
bool absolute(const std::u16string &p) { return (p.size() > 1 && p[1] == u':') || (!p.empty() && (p[0] == u'\\' || p[0] == u'/')); }

/* D3D_COMPILE_STANDARD_FILE_INCLUDE: "file" and <file> are looked up next to the including file
 * (the main file's directory for the first level), then in the current directory */
struct std_include : ID3DInclude_ {
    std::u16string base;
    struct opened { std::vector<char> data; std::u16string dir; };
    std::vector<opened *> files;
    HRESULT WINAPI Open(int type, const char *name, const void *parent, const void **data, UINT *bytes) override
    {
        (void)type;
        if (!name || !data || !bytes) return E_INVALIDARG_;
        std::u16string n = widen(name), dir = base;
        for (auto *f : files) if (parent && f->data.data() == parent) dir = f->dir;
        opened *o = new opened();
        DWORD err = 0;
        std::u16string path = absolute(n) ? n : dir + n;
        if (!read_file(path, o->data, &err) && !(dir.size() && !absolute(n) && read_file(n, o->data, &err))) { delete o; return hr_from_win32(err); }
        o->dir = dir_of(absolute(n) ? n : path);
        if (o->data.empty()) o->data.push_back(0);                 /* a non-null pointer for an empty file */
        files.push_back(o);
        *data = o->data.data();
        *bytes = (UINT)o->data.size() - (o->data.size() == 1 && !o->data[0] ? 1 : 0);
        return S_OK;
    }
    HRESULT WINAPI Close(const void *data) override
    {
        for (size_t i = 0; i < files.size(); i++) if (files[i]->data.data() == data) { delete files[i]; files.erase(files.begin() + (long)i); return S_OK; }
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
    ~blob() { free(p); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10Blob_ }); }
    void *WINAPI GetBufferPointer() override { return p; }
    SIZE_T WINAPI GetBufferSize() override { return n; }
};
HRESULT new_blob(const void *src, size_t n, ID3DBlob_ **out)
{
    blob *b = new (std::nothrow) blob();
    if (!b || !(b->p = calloc(1, n ? n : 1))) { if (b) b->Release(); return E_OUTOFMEMORY_; }
    b->n = n;
    if (src && n) memcpy(b->p, src, n);
    *out = b;
    return S_OK;
}

/* ---- DXBC container: "DXBC", 16-byte checksum, version 1, total size, chunk count, chunk offsets;
 * each chunk is a FourCC, its size and its data ---- */
constexpr uint32_t TAG_DXBC = 0x43425844, TAG_PRIV = 0x56495250;
constexpr int BLOB_PRIVATE_DATA = 10;
constexpr UINT STRIP_PRIVATE_DATA = 8;
struct chunk { uint32_t tag; const unsigned char *data; uint32_t size; };
uint32_t rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
void wr32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
bool parse_dxbc(const void *src, SIZE_T n, std::vector<chunk> &out)
{
    const unsigned char *d = (const unsigned char *)src;
    if (!d || n < 32 || rd32(d) != TAG_DXBC) return false;
    uint32_t total = rd32(d + 24), count = rd32(d + 28);
    if (total < 32 || total > n || count > (total - 32) / 12) return false;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t off = rd32(d + 32 + 4 * i);
        if (off < 32 + 4 * count || off > total - 8 || rd32(d + off + 4) > total - 8 - off) return false;
        out.push_back({ rd32(d + off), d + off + 8, rd32(d + off + 4) });
    }
    return true;
}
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
void dxbc_checksum(unsigned char *d, size_t n)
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
    for (int i = 0; i < 4; i++) wr32(d + 4 + 4 * i, m.s[i]);
}
/* a new container with the chunks (each starting on a 4-byte boundary) and a fresh checksum */
HRESULT build_dxbc(const std::vector<chunk> &chunks, ID3DBlob_ **out)
{
    size_t total = 32 + 4 * chunks.size();
    for (auto &c : chunks) total = ((total + 3) & ~(size_t)3) + 8 + c.size;
    if (total > 0xffffffffu) return E_INVALIDARG_;
    ID3DBlob_ *b = nullptr;
    HRESULT hr = new_blob(nullptr, total, &b);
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
    dxbc_checksum(d, total);
    *out = b;
    return S_OK;
}

template <unsigned V> HRESULT compile2(const void *data, SIZE_T size, const char *file, const SHADER_MACRO *defs, ID3DInclude_ *inc,
                                       const char *entry, const char *target, UINT flags, UINT eff, UINT sflags, const void *sdata,
                                       SIZE_T ssize, ID3DBlob_ **shader, ID3DBlob_ **errors)
{
    if (shader) *shader = nullptr;
    if (errors) *errors = nullptr;
    if (!data || !target || !shader) return E_INVALIDARG_;
    if (!load()) return MOD_NOT_FOUND;
    std_include si;
    if (inc == STANDARD_INCLUDE) { si.base = dir_of(widen(file)); inc = &si; }
    return vk.compile2(data, size, file, defs, inc, entry, target, flags, eff, sflags, sdata, ssize, shader, errors, V);
}

} // namespace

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
{
    if (out) *out = nullptr;
    if (err) *err = nullptr;
    if (!d || !out) return E_INVALIDARG_;
    if (!load() || !vk.preprocess) return MOD_NOT_FOUND;
    std_include si;
    if (inc == STANDARD_INCLUDE) { si.base = dir_of(widen(file)); inc = &si; }
    return vk.preprocess(d, n, file, defs, inc, out, err, V);
}
template <unsigned V> static WINAPI HRESULT tt_D3DReflect_v(const void *d, SIZE_T n, const GUID &iid, void **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!d || n < 32) return E_INVALIDARG_;
    if (!load() || !vk.reflect) return MOD_NOT_FOUND;
    return vk.reflect(d, n, iid, out, V);
}
/* D3DCompileFromFile (d3dcompiler_47): the file is read through Titania's file system */
static WINAPI HRESULT tt_D3DCompileFromFile(const WCHAR *file, const SHADER_MACRO *defs, ID3DInclude_ *inc, const char *entry,
                                            const char *target, UINT flags, UINT eff, ID3DBlob_ **shader, ID3DBlob_ **err)
{
    if (shader) *shader = nullptr;
    if (err) *err = nullptr;
    if (!file || !target || !shader) return E_INVALIDARG_;
    std::vector<char> src;
    DWORD e = 0;
    if (!read_file((const char16_t *)file, src, &e)) return hr_from_win32(e);
    tt::U8 name(file);
    return compile2<47>(src.data(), src.size(), name.c_str(), defs, inc, entry, target, flags, eff, 0, nullptr, 0, shader, err);
}

/* ---- version-independent ---- */
static WINAPI HRESULT tt_D3DCreateBlob(SIZE_T n, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    return new_blob(nullptr, n, out);
}
static WINAPI HRESULT tt_D3DGetBlobPart(const void *d, SIZE_T n, int part, UINT flags, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!d || !n) return E_FAIL_;
    if (part == BLOB_PRIVATE_DATA) {                       /* the PRIV chunk's bytes as they are */
        std::vector<chunk> cs;
        if (flags || !parse_dxbc(d, n, cs)) return E_FAIL_;
        for (auto &c : cs) if (c.tag == TAG_PRIV) return new_blob(c.data, c.size, out);
        return E_FAIL_;
    }
    if (!load() || !vk.blob_part) return MOD_NOT_FOUND;
    return vk.blob_part(d, n, part, flags, out);
}
/* D3DSetBlobPart: only D3D_BLOB_PRIVATE_DATA can be set (Microsoft's documentation); an existing PRIV
 * chunk is replaced, otherwise one is added at the end */
static WINAPI HRESULT tt_D3DSetBlobPart(const void *d, SIZE_T n, int part, UINT flags, const void *data, SIZE_T size, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (part != BLOB_PRIVATE_DATA) return E_NOTIMPL;
    std::vector<chunk> cs;
    if (flags || (!data && size) || size > 0x7fffffff || !parse_dxbc(d, n, cs)) return E_INVALIDARG_;
    std::erase_if(cs, [](const chunk &c) { return c.tag == TAG_PRIV; });
    cs.push_back({ TAG_PRIV, (const unsigned char *)data, (uint32_t)size });
    return build_dxbc(cs, out);
}
#define BLOB1(name, field) \
    static WINAPI HRESULT tt_##name(const void *d, SIZE_T n, ID3DBlob_ **out) \
    { if (!out) return E_INVALIDARG_; *out = nullptr; if (!d || !n) return E_FAIL_; if (!load() || !vk.field) return MOD_NOT_FOUND; return vk.field(d, n, out); }
BLOB1(D3DGetDebugInfo, debug_info)
BLOB1(D3DGetInputSignatureBlob, input_sig)
BLOB1(D3DGetOutputSignatureBlob, output_sig)
BLOB1(D3DGetInputAndOutputSignatureBlob, io_sig)
static WINAPI HRESULT tt_D3DStripShader(const void *d, SIZE_T n, UINT flags, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!d || !n) return E_INVALIDARG_;
    ID3DBlob_ *nopriv = nullptr;              /* D3DCOMPILER_STRIP_PRIVATE_DATA: drop the PRIV chunk ourselves */
    std::vector<chunk> cs;
    if ((flags & STRIP_PRIVATE_DATA) && parse_dxbc(d, n, cs)) {
        bool had = std::erase_if(cs, [](const chunk &c) { return c.tag == TAG_PRIV; });
        HRESULT hr = had ? build_dxbc(cs, &nopriv) : new_blob(d, rd32((const unsigned char *)d + 24), &nopriv);
        if (hr != S_OK) return hr;
        if (!(flags & ~STRIP_PRIVATE_DATA)) { *out = nopriv; return S_OK; }
        d = nopriv->GetBufferPointer();
        n = nopriv->GetBufferSize();
    }
    HRESULT hr = !load() || !vk.strip ? MOD_NOT_FOUND : vk.strip(d, n, flags & ~STRIP_PRIVATE_DATA, out);
    if (nopriv) nopriv->Release();
    return hr;
}
static WINAPI HRESULT tt_D3DDisassemble(const void *d, SIZE_T n, UINT flags, const char *comments, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!d || !n) return E_INVALIDARG_;
    if (!load() || !vk.disassemble) return MOD_NOT_FOUND;
    return vk.disassemble(d, n, flags, comments, out);
}
static WINAPI HRESULT tt_D3DReadFileToBlob(const WCHAR *file, ID3DBlob_ **out)
{
    if (!file || !out) return E_INVALIDARG_;
    *out = nullptr;
    std::vector<char> data;
    DWORD e = 0;
    if (!read_file((const char16_t *)file, data, &e)) return hr_from_win32(e);
    HRESULT hr = tt_D3DCreateBlob(data.size(), out);
    if (hr == S_OK && !data.empty()) memcpy((*out)->GetBufferPointer(), data.data(), data.size());
    return hr;
}
static WINAPI HRESULT tt_D3DWriteBlobToFile(ID3DBlob_ *blob, const WCHAR *file, BOOL overwrite)
{
    if (!blob || !file) return E_INVALIDARG_;
    auto cf = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW");
    auto wf = k32<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("WriteFile");
    auto ch = k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle");
    auto gle = k32<DWORD (WINAPI *)(void)>("GetLastError");
    HANDLE h = cf(file, 0x40000000 /* GENERIC_WRITE */, 0, nullptr, overwrite ? 2 /* CREATE_ALWAYS */ : 1 /* CREATE_NEW */, 0x80, nullptr);
    if (h == INVALID_HANDLE_VALUE) return hr_from_win32(gle());
    DWORD done = 0, n = (DWORD)blob->GetBufferSize();
    BOOL ok = !n || wf(h, blob->GetBufferPointer(), n, &done, nullptr);
    DWORD e = ok ? 0 : gle();
    ch(h);
    return ok && done == n ? S_OK : hr_from_win32(e ? e : 29 /* ERROR_WRITE_FAULT */);
}

#define D3DC_VERSION(v) \
    TT_EXPORTS("d3dcompiler_" #v, d3dc_##v, { "D3DCompile", (void *)tt_D3DCompile_v<v> }, { "D3DCompile2", (void *)tt_D3DCompile2_v<v> }, \
               { "D3DPreprocess", (void *)tt_D3DPreprocess_v<v> }, { "D3DReflect", (void *)tt_D3DReflect_v<v> })
D3DC_VERSION(46) D3DC_VERSION(47)
TT_EXPORTS("d3dcompiler", d3dc_common,
    TT_X(D3DCompileFromFile), TT_X(D3DCreateBlob), TT_X(D3DGetBlobPart), TT_X(D3DGetDebugInfo), TT_X(D3DGetInputSignatureBlob),
    TT_X(D3DGetOutputSignatureBlob), TT_X(D3DGetInputAndOutputSignatureBlob), TT_X(D3DStripShader), TT_X(D3DDisassemble), TT_X(D3DSetBlobPart),
    TT_X(D3DReadFileToBlob), TT_X(D3DWriteBlobToFile))

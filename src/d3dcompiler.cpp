/*
 * d3dcompiler_33 ... d3dcompiler_47 on vkd3d-shader's HLSL compiler (libvkd3d-utils, the same
 * compiler Wine uses), without wined3d: Wine's own d3dcompiler_47.dll imports wined3d.dll, which
 * Titania does not use (Direct3D goes through DXVK and VKD3D-Proton).
 *
 * vkd3d-utils' entry points and COM objects (ID3DBlob, ID3D11/12ShaderReflection) use the Windows
 * calling convention on x86-64 and i386, so its results go to the application unchanged. Titania
 * adds what a Linux library cannot know:
 *   - D3D_COMPILE_STANDARD_FILE_INCLUDE resolves #include through Titania's file system (Windows
 *     paths, drive letters, case-insensitive names), relative to the including file like Windows;
 *   - D3DCompileFromFile, D3DReadFileToBlob, D3DWriteBlobToFile on Windows paths;
 *   - per-DLL compiler versions (d3dcompiler_43 behaves like 43, _47 like 47).
 * These DLLs are fallback builtins: a d3dcompiler_NN.dll shipped with the program still wins.
 * Without libvkd3d-utils.so.1 the functions fail with HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND).
 */
#include "titania.h"
#include "com.h"
#include <dlfcn.h>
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
    if (!load()) return MOD_NOT_FOUND;
    return vk.create_blob(n, out);
}
static WINAPI HRESULT tt_D3DGetBlobPart(const void *d, SIZE_T n, int part, UINT flags, ID3DBlob_ **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!d || !n) return E_FAIL_;
    if (!load() || !vk.blob_part) return MOD_NOT_FOUND;
    return vk.blob_part(d, n, part, flags, out);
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
    if (!load() || !vk.strip) return MOD_NOT_FOUND;
    return vk.strip(d, n, flags, out);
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
D3DC_VERSION(33) D3DC_VERSION(34) D3DC_VERSION(35) D3DC_VERSION(36) D3DC_VERSION(37) D3DC_VERSION(38) D3DC_VERSION(39)
D3DC_VERSION(40) D3DC_VERSION(41) D3DC_VERSION(42) D3DC_VERSION(43) D3DC_VERSION(46) D3DC_VERSION(47)
TT_EXPORTS("d3dcompiler", d3dc_common,
    TT_X(D3DCompileFromFile), TT_X(D3DCreateBlob), TT_X(D3DGetBlobPart), TT_X(D3DGetDebugInfo), TT_X(D3DGetInputSignatureBlob),
    TT_X(D3DGetOutputSignatureBlob), TT_X(D3DGetInputAndOutputSignatureBlob), TT_X(D3DStripShader), TT_X(D3DDisassemble),
    TT_X(D3DReadFileToBlob), TT_X(D3DWriteBlobToFile))

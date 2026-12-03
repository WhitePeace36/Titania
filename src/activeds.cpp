/*
 * activeds.dll: the Active Directory Service Interfaces' helper functions (an OS component, no redistributable).
 *
 * Programs and installer custom actions import it for ADsGetObject/ADsOpenObject (WiX's util custom action DLL, which
 * the .NET 10 runtime packages run: without the DLL their custom action cannot load and the install fails, review N3).
 * The path's provider ("LDAP:", "WinNT:") is looked up under HKLM\Software\Microsoft\ADs\Providers\<name> (default
 * value: the namespace's ProgID) and opened through its IADsOpenDSObject, as Windows does; no provider is registered
 * in a Titania prefix (there is no directory service), so a path names an unknown provider: E_ADS_BAD_PATHNAME. The
 * memory, string, error, variant-array and enumerator helpers are complete.
 */
#include "titania.h"
#include "com.h"

namespace {

constexpr HRESULT E_ADS_BAD_PATHNAME = (HRESULT)0x80005000;
constexpr HRESULT E_ADS_BAD_PARAMETER = (HRESULT)0x80005008;
constexpr DWORD ADS_SECURE_AUTHENTICATION = 1;

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

typedef WCHAR *BSTR_;
struct VARIANT_ { USHORT vt, r1, r2, r3; union { LONG lVal; ULONG ulVal; BSTR_ bstrVal; void *parray; void *byref; struct { void *a, *b; } rec; }; };
static_assert(sizeof(VARIANT_) == (TT_64 ? 24 : 16));

TT_GUID(IID_IEnumVARIANT, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IADsOpenDSObject, 0xddf2891e, 0x0f9c, 0x11d0, 0x8a, 0xd4, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03);

/* the interfaces' slots this file calls (IUnknown 0-2, IDispatch 3-6) */
typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
typedef ULONG (WINAPI *rel_t)(void *);
void **vtbl(void *o) { return *(void ***)o; }
HRESULT com_qi(void *o, const GUID &iid, void **out) { return ((qi_t)vtbl(o)[0])(o, &iid, out); }
ULONG com_release(void *o) { return ((rel_t)vtbl(o)[2])(o); }

/* the last ADSI error of this thread (ADsSetLastError / ADsGetLastError): allocated by the first ADsSetLastError of a
 * thread (static TLS is scarce), kept for the thread's life */
struct LastError { DWORD err; WCHAR text[256], provider[64]; };
__thread LastError *last_error;

void copy_trunc(WCHAR *dst, size_t n, const WCHAR *src)
{
    size_t i = 0;
    for (; src && src[i] && i + 1 < n; i++) dst[i] = src[i];
    if (n) dst[i] = 0;
}

} // namespace

/* AllocADsMem: zeroed LocalAlloc memory (FreeADsMem, or LocalFree) */
static WINAPI void *tt_AllocADsMem(DWORD cb) { return tt_local_alloc(cb, true); }
static WINAPI BOOL tt_FreeADsMem(void *p)
{
    return !api<void *(WINAPI *)(void *)>("kernel32", "LocalFree")(p);
}
/* ReallocADsMem: a new block of cbNew bytes with the first min(cbOld, cbNew) of the old one; the old block is freed
 * on success only */
static WINAPI void *tt_ReallocADsMem(void *old, DWORD cb_old, DWORD cb_new)
{
    void *n = tt_AllocADsMem(cb_new);
    if (!n) return nullptr;
    if (old) { memcpy(n, old, cb_old < cb_new ? cb_old : cb_new); tt_FreeADsMem(old); }
    return n;
}
static WINAPI WCHAR *tt_AllocADsStr(const WCHAR *s)
{
    if (!s) return nullptr;
    size_t n = (tt_wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *r = (WCHAR *)tt_AllocADsMem((DWORD)n);
    if (r) memcpy(r, s, n);
    return r;
}
static WINAPI BOOL tt_FreeADsStr(WCHAR *s) { return tt_FreeADsMem(s); }
/* *pp becomes a copy of s (NULL: none), the old string is freed; FALSE (nothing changed) when the copy fails */
static WINAPI BOOL tt_ReallocADsStr(WCHAR **pp, const WCHAR *s)
{
    if (!pp) return FALSE;
    WCHAR *n = tt_AllocADsStr(s);
    if (s && !n) return FALSE;
    if (*pp) tt_FreeADsStr(*pp);
    *pp = n;
    return TRUE;
}

static WINAPI void tt_ADsSetLastError(DWORD err, const WCHAR *text, const WCHAR *provider)
{
    if (!last_error && !(last_error = (LastError *)calloc(1, sizeof(LastError)))) return;
    last_error->err = err;
    copy_trunc(last_error->text, 256, text);
    copy_trunc(last_error->provider, 64, provider);
}
static WINAPI HRESULT tt_ADsGetLastError(DWORD *err, WCHAR *text, DWORD text_len, WCHAR *provider, DWORD provider_len)
{
    if (!err || (text_len && !text) || (provider_len && !provider)) return E_ADS_BAD_PARAMETER;
    static const WCHAR none[1] = { 0 };
    *err = last_error ? last_error->err : 0;
    if (text) copy_trunc(text, text_len, last_error ? last_error->text : none);
    if (provider) copy_trunc(provider, provider_len, last_error ? last_error->provider : none);
    return S_OK;
}

/* "\xx" per byte (lowercase hex), the form of binary values in LDAP search filters; FreeADsMem frees it */
static WINAPI HRESULT tt_ADsEncodeBinaryData(const BYTE *src, DWORD len, WCHAR **out)
{
    if (!out || (len && !src)) return E_ADS_BAD_PARAMETER;
    if (len > 0x10000000) return E_OUTOFMEMORY;
    WCHAR *r = (WCHAR *)tt_AllocADsMem((len * 3 + 1) * sizeof(WCHAR));
    if (!r) return E_OUTOFMEMORY;
    static const char hex[] = "0123456789abcdef";
    for (DWORD i = 0; i < len; i++) { r[i * 3] = '\\'; r[i * 3 + 1] = (WCHAR)hex[src[i] >> 4]; r[i * 3 + 2] = (WCHAR)hex[src[i] & 15]; }
    r[len * 3] = 0;
    *out = r;
    return S_OK;
}

/* a VT_ARRAY | VT_VARIANT of `count` items made by `item` */
template <class F> static HRESULT var_array(DWORD count, VARIANT_ *var, F item)
{
    if (!var) return E_ADS_BAD_PARAMETER;
    auto create = api<void *(WINAPI *)(USHORT, LONG, ULONG)>("oleaut32", "SafeArrayCreateVector");
    auto put = api<HRESULT (WINAPI *)(void *, LONG *, void *)>("oleaut32", "SafeArrayPutElement");
    auto destroy = api<HRESULT (WINAPI *)(void *)>("oleaut32", "SafeArrayDestroy");
    auto vclear = api<HRESULT (WINAPI *)(VARIANT_ *)>("oleaut32", "VariantClear");
    void *sa = create(VT_VARIANT, 0, count);
    if (!sa) return E_OUTOFMEMORY;
    for (LONG i = 0; i < (LONG)count; i++) {
        VARIANT_ v = {};
        HRESULT hr = item(i, v);
        if (hr == S_OK) hr = put(sa, &i, &v);   /* a copy */
        vclear(&v);
        if (hr != S_OK) { destroy(sa); return hr; }
    }
    memset(var, 0, sizeof *var);
    var->vt = VT_ARRAY | VT_VARIANT;
    var->parray = sa;
    return S_OK;
}
static WINAPI HRESULT tt_ADsBuildVarArrayStr(WCHAR **strs, DWORD count, VARIANT_ *var)
{
    if (count && !strs) return E_ADS_BAD_PARAMETER;
    auto alloc = api<BSTR_ (WINAPI *)(const WCHAR *)>("oleaut32", "SysAllocString");
    return var_array(count, var, [&](LONG i, VARIANT_ &v) {
        v.vt = VT_BSTR;
        v.bstrVal = alloc(strs[i]);
        return v.bstrVal || !strs[i] ? S_OK : E_OUTOFMEMORY;
    });
}
static WINAPI HRESULT tt_ADsBuildVarArrayInt(DWORD *vals, DWORD count, VARIANT_ *var)
{
    if (count && !vals) return E_ADS_BAD_PARAMETER;
    return var_array(count, var, [&](LONG i, VARIANT_ &v) { v.vt = VT_I4; v.ulVal = vals[i]; return S_OK; });
}

/* IADsContainer::get__NewEnum (slot 8) and its IEnumVARIANT */
static WINAPI HRESULT tt_ADsBuildEnumerator(void *container, void **out)
{
    if (!container || !out) return E_ADS_BAD_PARAMETER;
    *out = nullptr;
    void *unk = nullptr;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, void **))vtbl(container)[8])(container, &unk);
    if (hr != S_OK) return hr;
    if (!unk) return E_FAIL;
    hr = com_qi(unk, IID_IEnumVARIANT, out);
    com_release(unk);
    return hr;
}
static WINAPI HRESULT tt_ADsFreeEnumerator(void *e)
{
    if (!e) return E_ADS_BAD_PARAMETER;
    com_release(e);
    return S_OK;
}
/* IEnumVARIANT::Next (slot 3) */
static WINAPI HRESULT tt_ADsEnumerateNext(void *e, ULONG n, VARIANT_ *vars, ULONG *fetched)
{
    if (!e || (n && !vars)) return E_ADS_BAD_PARAMETER;
    return ((HRESULT (WINAPI *)(void *, ULONG, VARIANT_ *, ULONG *))vtbl(e)[3])(e, n, vars, fetched);
}

/* the provider of `path` ("LDAP://..." -> HKLM\Software\Microsoft\ADs\Providers\LDAP) opens it */
static WINAPI HRESULT tt_ADsOpenObject(const WCHAR *path, const WCHAR *user, const WCHAR *password, DWORD flags, const GUID *iid, void **obj)
{
    if (!path || !iid || !obj) return E_INVALIDARG;
    *obj = nullptr;
    size_t colon = 0;
    while (path[colon] && path[colon] != ':') colon++;
    if (!path[colon] || !colon || colon > 64) return E_ADS_BAD_PATHNAME;
    WCHAR key[128];
    copy_trunc(key, 128, (const WCHAR *)u"Software\\Microsoft\\ADs\\Providers\\");
    size_t kl = tt_wcslen(key);
    for (size_t i = 0; i < colon; i++) key[kl + i] = path[i];
    key[kl + colon] = 0;
    auto open = api<LONG (WINAPI *)(void *, const WCHAR *, DWORD, DWORD, void **)>("advapi32", "RegOpenKeyExW");
    auto query = api<LONG (WINAPI *)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    auto close = api<LONG (WINAPI *)(void *)>("advapi32", "RegCloseKey");
    void *k;
    if (open((void *)(LONG_PTR)(LONG)0x80000002 /* HKEY_LOCAL_MACHINE */, key, 0, 0x20019 /* KEY_READ */, &k)) return E_ADS_BAD_PATHNAME;
    WCHAR progid[128];
    DWORD type = 0, sz = sizeof progid - sizeof(WCHAR);
    LONG r = query(k, nullptr, nullptr, &type, (BYTE *)progid, &sz);
    close(k);
    if (r || type != 1 /* REG_SZ */) return E_ADS_BAD_PATHNAME;
    progid[sz / sizeof(WCHAR)] = 0;
    GUID clsid;
    /* a provider whose ProgID is not registered: E_FAIL, as Wine (Windows documents no value for it; review 135 F10/R3) */
    if (api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID")(progid, &clsid) != S_OK) return E_FAIL;
    void *opener = nullptr;
    HRESULT hr = api<HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance")(
        &clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IADsOpenDSObject, &opener);
    if (hr != S_OK) return hr;
    auto alloc = api<BSTR_ (WINAPI *)(const WCHAR *)>("oleaut32", "SysAllocString");
    auto sfree = api<void (WINAPI *)(BSTR_)>("oleaut32", "SysFreeString");
    BSTR_ bp = alloc(path), bu = user ? alloc(user) : nullptr, bw = password ? alloc(password) : nullptr;
    void *disp = nullptr;
    /* IADsOpenDSObject::OpenDSObject (slot 7, after IDispatch) */
    hr = ((HRESULT (WINAPI *)(void *, BSTR_, BSTR_, BSTR_, LONG, void **))vtbl(opener)[7])(opener, bp, bu, bw, (LONG)flags, &disp);
    sfree(bp); sfree(bu); sfree(bw);
    com_release(opener);
    if (hr != S_OK) return hr;
    if (!disp) return E_FAIL;
    hr = com_qi(disp, *iid, obj);
    com_release(disp);
    return hr;
}
/* the default credentials, with secure authentication first */
static WINAPI HRESULT tt_ADsGetObject(const WCHAR *path, const GUID *iid, void **obj)
{
    HRESULT hr = tt_ADsOpenObject(path, nullptr, nullptr, ADS_SECURE_AUTHENTICATION, iid, obj);
    if (hr != S_OK && hr != E_ADS_BAD_PATHNAME && hr != E_INVALIDARG) hr = tt_ADsOpenObject(path, nullptr, nullptr, 0, iid, obj);
    return hr;
}

TT_EXPORTS("activeds", activeds,
    TT_X(ADsGetObject), TT_X(ADsBuildEnumerator), TT_X(ADsFreeEnumerator), TT_X(ADsEnumerateNext), TT_X(ADsBuildVarArrayStr),
    TT_X(ADsBuildVarArrayInt), TT_X(ADsOpenObject), TT_X(ADsSetLastError), TT_X(ADsGetLastError), TT_X(AllocADsMem), TT_X(FreeADsMem),
    TT_X(ReallocADsMem), TT_X(AllocADsStr), TT_X(FreeADsStr), TT_X(ReallocADsStr), TT_X(ADsEncodeBinaryData))

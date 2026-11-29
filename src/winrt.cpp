/*
 * Windows Runtime activation for builtin runtime classes (include/winrt.h): RoGetActivationFactory and
 * RoActivateInstance find the class by name in a registry filled by TT_WINRT_CLASS. Unknown classes
 * fail with REGDB_E_CLASSNOTREG, as on a Windows without them.
 */
#include "winrt.h"

namespace {
tt_winrt_class *classes;
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define REGDB_E_CLASSNOTREG_ ((HRESULT)0x80040154)
}

void tt_winrt_register(tt_winrt_class *c) { c->next = classes; classes = c; }

HRESULT tt_hstring_create(const char16_t *s, HSTRING *out)
{
    size_t n = 0;
    while (s[n]) n++;
    return api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString")((const WCHAR *)s, (uint32_t)n, out);
}
const WCHAR *tt_hstring_buffer(HSTRING h, uint32_t *len)
{
    return api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer")(h, len);
}
void tt_hstring_delete(HSTRING h) { if (h) api<HRESULT (WINAPI *)(HSTRING)>("combase", "WindowsDeleteString")(h); }

HRESULT tt_winrt_iids(ULONG *count, GUID **out, std::initializer_list<const GUID *> iids)
{
    if (!count || !out) return E_POINTER;
    GUID *g = (GUID *)tt_heap_alloc(sizeof(GUID) * (iids.size() ? iids.size() : 1), false);
    if (!g) return E_OUTOFMEMORY;
    ULONG n = 0;
    for (const GUID *i : iids) g[n++] = *i;
    *count = n;
    *out = g;
    return S_OK;
}

static tt_winrt_class *find_class(HSTRING cls)
{
    uint32_t len = 0;
    const WCHAR *s = tt_hstring_buffer(cls, &len);
    for (tt_winrt_class *c = classes; c; c = c->next) {
        uint32_t i = 0;
        while (c->name[i] && i < len && (WCHAR)c->name[i] == s[i]) i++;
        if (i == len && !c->name[i]) return c;
    }
    return nullptr;
}

static WINAPI HRESULT tt_RoGetActivationFactory(HSTRING cls, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!cls || !iid) return E_INVALIDARG;
    tt_winrt_class *c = find_class(cls);
    if (!c) {
        if (tt_debug) { tt::U8 n(tt_hstring_buffer(cls, nullptr)); tt_log("RoGetActivationFactory(%s): not a builtin runtime class\n", n.c_str()); }
        return REGDB_E_CLASSNOTREG_;
    }
    return c->get(*iid, out);
}

static WINAPI HRESULT tt_RoActivateInstance(HSTRING cls, tt::IInspectable **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    tt::IActivationFactory *f = nullptr;
    HRESULT hr = tt_RoGetActivationFactory(cls, &IID_IActivationFactory, (void **)&f);
    if (hr != S_OK) return hr;
    hr = f->ActivateInstance(out);
    f->Release();
    return hr;
}

/* error-reporting hook: nothing reports language exceptions; the caller goes on */
static WINAPI BOOL tt_RoOriginateLanguageException(HRESULT hr, void *msg, void *err) { (void)hr; (void)msg; (void)err; return FALSE; }

TT_EXPORTS("kernel32", winrt, TT_X(RoGetActivationFactory), TT_X(RoActivateInstance), TT_X(RoOriginateLanguageException))

/*
 * Activation contexts (kernel32): CreateActCtx, Activate/Deactivate, AddRef/Release,
 * GetCurrentActCtx, QueryActCtx(W), FindActCtxSectionString/Guid, ZombifyActCtx.
 *
 * Titania has one version of each builtin DLL (comctl32 v6 behaviour included), so manifests never
 * redirect anything: section lookups report "not found" and the contexts only carry their source.
 * The per-thread activation stack and cookies behave as on Windows, which MFC checks (its
 * CActivationContext ENSUREs every call and throws CInvalidArgException on failure).
 */
#include "titania.h"
#include <sys/stat.h>
#include <libxml/parser.h>
#include <libxml/tree.h>

#define ERROR_SXS_KEY_NOT_FOUND 14007
#define ERROR_SXS_SECTION_NOT_FOUND 14001
#define ACTCTX_FLAG_RESOURCE_NAME_VALID 0x8
#define ACTCTX_FLAG_HMODULE_VALID 0x80
#define QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX 0x4
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE 0x8
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS 0x10

namespace {
struct actctx { DWORD magic; LONG refs; WCHAR *source; bool zombie; char *manifest; size_t manifest_len; };
struct act_frame { actctx *ctx; ULONG_PTR cookie; };
}
#define ACTCTX_MAGIC 0x58544341u   /* "ACTX" */
static __thread act_frame act_stack[64];
static __thread int act_depth;
static ULONG_PTR next_cookie = 0x1000;

/* a garbage handle is ERROR_INVALID_PARAMETER on Windows, never a crash (bug: it was dereferenced) */
static actctx *ctx_of(HANDLE h)
{
    actctx *c = (actctx *)h;
    if (!c || c == (actctx *)INVALID_HANDLE_VALUE) return nullptr;
    if (((uintptr_t)c & 7) || !tt_mem_readable(c, sizeof *c) || c->magic != ACTCTX_MAGIC) return nullptr;
    return c;
}
static void ctx_release(actctx *c)
{
    if (c && !__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) { c->magic = 0; free(c->source); free(c->manifest); free(c); }
}

/* ---- manifest text: an RT_MANIFEST resource of a module, or a manifest file */
static char *module_manifest(HMODULE mod, LPCWSTR name, size_t *len)
{
    typedef HANDLE (WINAPI *find_t)(HMODULE, LPCWSTR, LPCWSTR);
    typedef void *(WINAPI *load_t)(HMODULE, HANDLE);
    typedef DWORD (WINAPI *size_t_)(HMODULE, HANDLE);
    find_t find = (find_t)tt_builtin_lookup("kernel32", "FindResourceW");
    load_t load = (load_t)tt_builtin_lookup("kernel32", "LoadResource");
    size_t_ size = (size_t_)tt_builtin_lookup("kernel32", "SizeofResource");
    if (!find || !load || !size) return nullptr;
    DWORD err = tt_get_last_error();   /* a module without a manifest is no error of the caller's */
    HANDLE r = find(mod, name, (LPCWSTR)(uintptr_t)24 /* RT_MANIFEST */);
    const void *data = r ? load(mod, r) : nullptr;
    DWORD n = data ? size(mod, r) : 0;
    tt_set_last_error(err);
    if (!n) return nullptr;
    char *m = (char *)malloc(n + 1);
    memcpy(m, data, n); m[n] = 0;
    *len = n;
    return m;
}
static char *file_manifest(const WCHAR *path, LPCWSTR resname, size_t *len)
{
    tt::U8 u(path);
    char *p = tt_win_to_unix(u.c_str());
    FILE *f = p ? fopen(p, "rb") : nullptr;
    free(p);
    if (!f) return nullptr;
    char head[2] = {};
    size_t got = fread(head, 1, 2, f);
    if (got == 2 && head[0] == 'M' && head[1] == 'Z') {   /* a PE file: its manifest resource */
        fclose(f);
        typedef HMODULE (WINAPI *lle_t)(LPCWSTR, HANDLE, DWORD);
        typedef BOOL (WINAPI *free_t)(HMODULE);
        lle_t lle = (lle_t)tt_builtin_lookup("kernel32", "LoadLibraryExW");
        free_t fl = (free_t)tt_builtin_lookup("kernel32", "FreeLibrary");
        DWORD err = tt_get_last_error();
        HMODULE m = lle ? lle(path, nullptr, 0x2 /* LOAD_LIBRARY_AS_DATAFILE */) : nullptr;
        char *r = m ? module_manifest(m, resname ? resname : (LPCWSTR)(uintptr_t)1, len) : nullptr;
        if (m && fl) fl(m);
        tt_set_last_error(err);
        return r;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    char *m = n > 0 && n < (64 << 20) ? (char *)malloc((size_t)n + 1) : nullptr;
    if (m) {
        fseek(f, 0, SEEK_SET);
        if (fread(m, 1, (size_t)n, f) != (size_t)n) { free(m); m = nullptr; }
        else { m[n] = 0; *len = (size_t)n; }
    }
    fclose(f);
    return m;
}
/* the process default context: the main executable's manifest (resource 1), read once */
static char *process_manifest;
static size_t process_manifest_len;
static int process_manifest_state;   /* 0 not read, 1 reading, 2 done */
static const char *default_manifest(size_t *len)
{
    int st = __atomic_load_n(&process_manifest_state, __ATOMIC_ACQUIRE);
    if (st != 2) {
        int zero = 0;
        if (__atomic_compare_exchange_n(&process_manifest_state, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            typedef HMODULE (WINAPI *gmh_t)(LPCWSTR);
            gmh_t gmh = (gmh_t)tt_builtin_lookup("kernel32", "GetModuleHandleW");
            size_t n = 0;
            char *m = gmh ? module_manifest(gmh(nullptr), (LPCWSTR)(uintptr_t)1, &n) : nullptr;
            process_manifest = m; process_manifest_len = n;
            __atomic_store_n(&process_manifest_state, 2, __ATOMIC_RELEASE);
        } else
            while (__atomic_load_n(&process_manifest_state, __ATOMIC_ACQUIRE) != 2) sched_yield();
    }
    *len = process_manifest_len;
    return process_manifest;
}

static bool ns_is(const xmlNode *n, const char *uri) { return n->ns && n->ns->href && !strcmp((const char *)n->ns->href, uri); }
/* the assembly namespaces: asm.v1 elements may come in the v2 and v3 namespaces too (ntdll's xml_elem_cmp) */
static bool asm_ns(const xmlNode *n)
{
    return ns_is(n, "urn:schemas-microsoft-com:asm.v1") || ns_is(n, "urn:schemas-microsoft-com:asm.v2") || ns_is(n, "urn:schemas-microsoft-com:asm.v3");
}
static bool has_child_element(const xmlNode *n)
{
    for (const xmlNode *c = n->children; c; c = c->next) if (c->type == XML_ELEMENT_NODE) return true;
    return false;
}
/* <assembly><application><windowsSettings><NAME xmlns=NS>value: only the first application element
 * with content counts (Windows: a later one is never looked at). Returns malloc'd UTF-8 or NULL. */
static char *manifest_setting(const char *xml, size_t len, const char *ns, const char *name)
{
    if (!xml || !len || len > INT32_MAX) return nullptr;
    xmlDocPtr d = xmlReadMemory(xml, (int)len, nullptr, nullptr, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    if (!d) return nullptr;
    char *r = nullptr;
    xmlNode *root = xmlDocGetRootElement(d);
    xmlNode *app = nullptr;
    for (xmlNode *c = root ? root->children : nullptr; c && !app; c = c->next)
        if (c->type == XML_ELEMENT_NODE && !strcmp((const char *)c->name, "application") && asm_ns(c) && has_child_element(c)) app = c;
    for (xmlNode *ws = app ? app->children : nullptr; ws && !r; ws = ws->next) {
        if (ws->type != XML_ELEMENT_NODE || strcmp((const char *)ws->name, "windowsSettings") || !asm_ns(ws)) continue;
        for (xmlNode *e = ws->children; e; e = e->next)
            if (e->type == XML_ELEMENT_NODE && !strcmp((const char *)e->name, name) && ns_is(e, ns)) {
                xmlChar *t = xmlNodeGetContent(e);
                r = strdup(t ? (const char *)t : "");
                if (t) xmlFree(t);
                break;
            }
    }
    xmlFreeDoc(d);
    return r;
}

typedef struct { ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCWSTR lpAssemblyDirectory;
                 LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule; } ACTCTXW_;
typedef struct { ULONG cbSize; DWORD dwFlags; LPCSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCSTR lpAssemblyDirectory;
                 LPCSTR lpResourceName; LPCSTR lpApplicationName; HMODULE hModule; } ACTCTXA_;

static HANDLE create(const WCHAR *source, bool from_module, HMODULE mod, LPCWSTR resname)
{
    WCHAR path[1024] = {};
    if (from_module || !source) {
        typedef DWORD (WINAPI *gmfn_t)(HMODULE, LPWSTR, DWORD);
        gmfn_t gmfn = (gmfn_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW");
        if (gmfn) gmfn(from_module ? mod : nullptr, path, 1024);
        source = path;
    } else {
        tt::U8 u(source);
        char *p = tt_win_to_unix(u.c_str());
        struct stat st;
        bool ok = p && !stat(p, &st);
        free(p);
        if (!ok) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    }
    actctx *c = (actctx *)calloc(1, sizeof *c);
    c->magic = ACTCTX_MAGIC; c->refs = 1;
    if (from_module) c->manifest = module_manifest(mod, resname ? resname : (LPCWSTR)(uintptr_t)1, &c->manifest_len);
    else c->manifest = file_manifest(source, resname, &c->manifest_len);
    size_t n = tt_wcslen(source);
    c->source = (WCHAR *)malloc((n + 1) * 2);
    memcpy(c->source, source, (n + 1) * 2);
    return (HANDLE)c;
}
static WINAPI HANDLE tt_CreateActCtxW(const ACTCTXW_ *a)
{
    if (!a || a->cbSize < offsetof(ACTCTXW_, lpAssemblyDirectory)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = a->cbSize >= sizeof(ACTCTXW_) && (a->dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    LPCWSTR res = (a->dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && a->cbSize > offsetof(ACTCTXW_, lpResourceName) ? a->lpResourceName : nullptr;
    return create(a->lpSource, mod, mod ? a->hModule : nullptr, res);
}
static WINAPI HANDLE tt_CreateActCtxA(const ACTCTXA_ *a)
{
    if (!a || a->cbSize < offsetof(ACTCTXA_, lpAssemblyDirectory)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = a->cbSize >= sizeof(ACTCTXA_) && (a->dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    WCHAR *src = a->lpSource ? tt_u2w(a->lpSource, -1) : nullptr;
    LPCSTR resa = (a->dwFlags & ACTCTX_FLAG_RESOURCE_NAME_VALID) && a->cbSize > offsetof(ACTCTXA_, lpResourceName) ? a->lpResourceName : nullptr;
    WCHAR *res = resa && ((uintptr_t)resa >> 16) ? tt_u2w(resa, -1) : (WCHAR *)resa;
    HANDLE h = create(src, mod, mod ? a->hModule : nullptr, res);
    if (resa && ((uintptr_t)resa >> 16)) free(res);
    free(src);
    return h;
}
static WINAPI void tt_AddRefActCtx(HANDLE h) { if (actctx *c = ctx_of(h)) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); }
static WINAPI void tt_ReleaseActCtx(HANDLE h) { ctx_release(ctx_of(h)); }
static WINAPI BOOL tt_ZombifyActCtx(HANDLE h) { actctx *c = ctx_of(h); if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } c->zombie = true; return TRUE; }
static WINAPI BOOL tt_ActivateActCtx(HANDLE h, ULONG_PTR *cookie)
{
    if (!cookie) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    actctx *c = ctx_of(h);   /* NULL activates the process default (no context) */
    if (h && h != INVALID_HANDLE_VALUE && !c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (act_depth >= 64) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    ULONG_PTR k = __atomic_add_fetch(&next_cookie, 1, __ATOMIC_RELAXED);
    act_stack[act_depth++] = { c, k };
    *cookie = k;
    return TRUE;
}
static WINAPI BOOL tt_DeactivateActCtx(DWORD flags, ULONG_PTR cookie)
{
    (void)flags;   /* DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION: frames above are popped either way */
    if (!cookie) return TRUE;
    int i = act_depth - 1;
    while (i >= 0 && act_stack[i].cookie != cookie) i--;
    if (i < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    while (act_depth > i) { act_depth--; ctx_release(act_stack[act_depth].ctx); }
    return TRUE;
}
static WINAPI BOOL tt_GetCurrentActCtx(HANDLE *h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    actctx *c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
    if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
    *h = (HANDLE)c;
    return TRUE;
}
/* classes: 1 ActivationContextBasicInformation, 2 ActivationContextDetailedInformation,
 * 3 AssemblyDetailedInformationInActivationContext, 4 FileInformationInAssemblyOfAssemblyInActivationContext,
 * 5 RunlevelInformationInActivationContext, 6 CompatibilityInformationInActivationContext */
static WINAPI BOOL tt_QueryActCtxW(DWORD flags, HANDLE h, void *sub, ULONG cls, void *buf, SIZE_T size, SIZE_T *written)
{
    (void)sub;
    actctx *c = nullptr;
    if (flags & QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX) c = act_depth ? act_stack[act_depth - 1].ctx : nullptr;
    else if (!(flags & (QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE | QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS))) {
        c = ctx_of(h);
        if (h && h != INVALID_HANDLE_VALUE && !c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    SIZE_T need;
    switch (cls) {
    case 1: need = 2 * sizeof(void *); break;
    case 2: need = 9 * sizeof(DWORD) + 3 * sizeof(void *) + (TT_64 ? 4 : 0); break;
    case 5: need = 3 * sizeof(DWORD); break;
    case 6: need = sizeof(DWORD); break;
    case 3: case 4: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;   /* no assemblies */
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (written) *written = need;
    if (!buf || size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memset(buf, 0, need);
    switch (cls) {
    case 1: ((HANDLE *)buf)[0] = (HANDLE)c; if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); break;   /* the caller releases it */
    case 2: ((DWORD *)buf)[1] = 1; break;          /* ulFormatVersion; no assemblies, no paths */
    case 5: ((DWORD *)buf)[1] = 1; break;          /* ACTCTX_RUN_LEVEL_AS_INVOKER */
    case 6: break;                                 /* no compatibility elements */
    }
    return TRUE;
}
/* <windowsSettings> values (dpiAware, dpiAwareness, longPathAware, ...): NULL is the process default
 * context (the executable's manifest); the namespace defaults to the 2005 WindowsSettings one */
static WINAPI BOOL tt_QueryActCtxSettingsW(DWORD flags, HANDLE h, LPCWSTR ns, LPCWSTR name, LPWSTR buf, SIZE_T size, SIZE_T *written)
{
    static const char *const known[] = {
        "http://schemas.microsoft.com/SMI/2005/WindowsSettings", "http://schemas.microsoft.com/SMI/2011/WindowsSettings",
        "http://schemas.microsoft.com/SMI/2016/WindowsSettings", "http://schemas.microsoft.com/SMI/2017/WindowsSettings",
        "http://schemas.microsoft.com/SMI/2019/WindowsSettings", "http://schemas.microsoft.com/SMI/2020/WindowsSettings" };
    if (flags || !name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const char *nsu = known[0];
    if (ns) {
        tt::U8 n8(ns);
        nsu = nullptr;
        for (const char *k : known) if (!strcmp(n8.c_str(), k)) nsu = k;   /* case-sensitive, as XML namespaces are */
        if (!nsu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    const char *xml; size_t len = 0;
    if (!h) xml = default_manifest(&len);
    else {
        actctx *c = ctx_of(h);
        if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        xml = c->manifest; len = c->manifest_len;
    }
    tt::U8 name8(name);
    char *v = manifest_setting(xml, len, nsu, name8.c_str());
    if (!v) { tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND); return FALSE; }
    WCHAR *w = tt_u2w(v, -1);
    free(v);
    SIZE_T n = tt_wcslen(w);
    if (written) *written = n + 1;
    /* Windows accepts a buffer of exactly the string's length (the terminator is written past it) */
    if (size < n || !buf) { free(w); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, w, (n + 1) * sizeof(WCHAR));
    free(w);
    return TRUE;
}
static WINAPI BOOL tt_FindActCtxSectionStringW(DWORD flags, const void *ext, ULONG id, LPCWSTR str, void *data)
{
    (void)flags; (void)ext; (void)id; (void)str; (void)data;
    tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND);
    return FALSE;
}
static WINAPI BOOL tt_FindActCtxSectionStringA(DWORD flags, const void *ext, ULONG id, LPCSTR str, void *data)
{
    (void)flags; (void)ext; (void)id; (void)str; (void)data;
    tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND);
    return FALSE;
}
static WINAPI BOOL tt_FindActCtxSectionGuid(DWORD flags, const void *ext, ULONG id, const void *guid, void *data)
{
    (void)flags; (void)ext; (void)id; (void)guid; (void)data;
    tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND);
    return FALSE;
}

TT_EXPORTS("kernel32", actctx,
    TT_X(CreateActCtxW), TT_X(CreateActCtxA), TT_X(AddRefActCtx), TT_X(ReleaseActCtx), TT_X(ZombifyActCtx), TT_X(ActivateActCtx),
    TT_X(DeactivateActCtx), TT_X(GetCurrentActCtx), TT_X(QueryActCtxW), TT_X(QueryActCtxSettingsW), TT_X(FindActCtxSectionStringW),
    TT_X(FindActCtxSectionStringA), TT_X(FindActCtxSectionGuid))

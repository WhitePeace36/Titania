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

#define ERROR_SXS_KEY_NOT_FOUND 14007
#define ERROR_SXS_SECTION_NOT_FOUND 14001
#define ACTCTX_FLAG_HMODULE_VALID 0x80
#define QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX 0x4
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE 0x8
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS 0x10

namespace {
struct actctx { DWORD magic; LONG refs; WCHAR *source; bool zombie; };
struct act_frame { actctx *ctx; ULONG_PTR cookie; };
}
#define ACTCTX_MAGIC 0x58544341u   /* "ACTX" */
static __thread act_frame act_stack[64];
static __thread int act_depth;
static ULONG_PTR next_cookie = 0x1000;

static actctx *ctx_of(HANDLE h) { actctx *c = (actctx *)h; return c && c != (actctx *)INVALID_HANDLE_VALUE && c->magic == ACTCTX_MAGIC ? c : nullptr; }
static void ctx_release(actctx *c)
{
    if (c && !__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) { c->magic = 0; free(c->source); free(c); }
}

typedef struct { ULONG cbSize; DWORD dwFlags; LPCWSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCWSTR lpAssemblyDirectory;
                 LPCWSTR lpResourceName; LPCWSTR lpApplicationName; HMODULE hModule; } ACTCTXW_;
typedef struct { ULONG cbSize; DWORD dwFlags; LPCSTR lpSource; USHORT wProcessorArchitecture; WORD wLangId; LPCSTR lpAssemblyDirectory;
                 LPCSTR lpResourceName; LPCSTR lpApplicationName; HMODULE hModule; } ACTCTXA_;

static HANDLE create(const WCHAR *source, bool from_module, HMODULE mod)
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
    size_t n = tt_wcslen(source);
    c->source = (WCHAR *)malloc((n + 1) * 2);
    memcpy(c->source, source, (n + 1) * 2);
    return (HANDLE)c;
}
static WINAPI HANDLE tt_CreateActCtxW(const ACTCTXW_ *a)
{
    if (!a || a->cbSize < offsetof(ACTCTXW_, lpAssemblyDirectory)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = a->cbSize >= sizeof(ACTCTXW_) && (a->dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    return create(a->lpSource, mod, mod ? a->hModule : nullptr);
}
static WINAPI HANDLE tt_CreateActCtxA(const ACTCTXA_ *a)
{
    if (!a || a->cbSize < offsetof(ACTCTXA_, lpAssemblyDirectory)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool mod = a->cbSize >= sizeof(ACTCTXA_) && (a->dwFlags & ACTCTX_FLAG_HMODULE_VALID);
    WCHAR *src = a->lpSource ? tt_u2w(a->lpSource, -1) : nullptr;
    HANDLE h = create(src, mod, mod ? a->hModule : nullptr);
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
static WINAPI BOOL tt_QueryActCtxSettingsW(DWORD flags, HANDLE h, LPCWSTR ns, LPCWSTR name, LPWSTR buf, SIZE_T size, SIZE_T *written)
{
    (void)flags; (void)h; (void)ns; (void)name; (void)buf; (void)size;
    if (written) *written = 0;
    tt_set_last_error(ERROR_SXS_KEY_NOT_FOUND);
    return FALSE;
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

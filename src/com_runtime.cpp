/*
 * COM activation and the object-binding runtime (ole32/combase):
 *
 *  - CoRegisterClassObject / CoRevokeClassObject / CoResumeClassObjects / CoSuspendClassObjects:
 *    class objects a program publishes. Registrations belong to the apartment that made them and
 *    die with it (CoUninitialize), as on Windows.
 *  - CoGetClassObject / CoCreateInstance(Ex): registered class objects first, then Titania's builtin
 *    classes, then in-process servers from the registry (HKCU, then HKLM Software\Classes\CLSID\
 *    {clsid}\InprocServer32, honouring TreatAs), loaded with LoadLibraryExW and asked through
 *    DllGetClassObject. Aggregation is passed through to the server's factory.
 *    CoFreeUnusedLibraries(Ex) unloads servers whose DllCanUnloadNow agrees.
 *  - CoLockObjectExternal, CreateBindCtx (IBindCtx with bound objects, bind options and the object
 *    parameter table) and GetRunningObjectTable (a process-wide running object table).
 *
 * Out-of-process servers (CLSCTX_LOCAL_SERVER): class objects registered for it are published to
 * the other processes of the prefix, and activation of a LocalServer32 class asks the process that
 * published it or starts the server (src/orpc.cpp).
 */
#include "sxs_com.h"
#include "titania.h"
#include <new>
#include "com.h"
#include "orpc.h"
#include "com_server.h"
#include <pthread.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

long tt_com_apartment(void);                                                       /* misc.cpp */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

#define CO_E_NOTINITIALIZED       ((HRESULT)0x800401F0)
#define CO_E_ERRORINDLL           ((HRESULT)0x800401F9)
#define CO_E_OBJISREG             ((HRESULT)0x800401FC)
#define CO_E_SERVER_EXEC_FAILURE  ((HRESULT)0x80080005)
#define RPC_E_WRONG_THREAD        ((HRESULT)0x8001010E)
#define MK_E_UNAVAILABLE          ((HRESULT)0x800401E3)
#define MK_S_MONIKERALREADYREGISTERED ((HRESULT)0x000401E7)
#define E_UNEXPECTED              ((HRESULT)0x8000FFFF)
enum : DWORD { CLSCTX_INPROC_SERVER = 1, CLSCTX_INPROC_HANDLER = 2, CLSCTX_LOCAL_SERVER = 4, CLSCTX_REMOTE_SERVER = 0x10 };
enum : DWORD { REGCLS_SINGLEUSE = 0, REGCLS_MULTIPLEUSE = 1, REGCLS_MULTI_SEPARATE = 2, REGCLS_SUSPENDED = 4 };
typedef HANDLE HKEY;
static int wcs_cmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (int)*a - (int)*b; }
static HRESULT hresult_from_win32(DWORD e) { return e ? (HRESULT)((e & 0xFFFF) | 0x80070000u) : S_OK; }

namespace {
TT_GUID(IID_IBindCtx, 0x0000000e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRunningObjectTable, 0x00000010, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumMoniker, 0x00000102, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumString, 0x00000101, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
}

#include "com_moniker.h"
using namespace ttcom;

/* ------------------------------------------------------------------ registered class objects */

namespace {
struct reg_class { GUID clsid; tt::IUnknown *obj; DWORD ctx, flags, cookie; long apt; bool used; int in_use = 0; bool revoked = false; };
pthread_mutex_t classes_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<reg_class> classes;
DWORD next_cookie;
bool local_suspended;                                       /* CoSuspendClassObjects */

static bool com_av_filter(const EXCEPTION_RECORD *rec, void *) { return rec && rec->ExceptionCode == 0xC0000005u; }
static void com_release_thunk(void *arg)
{
    if (!tt_mem_readable(arg, sizeof(void *))) return;
    void *vtbl = nullptr;
    memcpy(&vtbl, arg, sizeof(void *));
    if (!vtbl || !tt_mem_readable(vtbl, sizeof(void *) * 3)) return;
    static_cast<tt::IUnknown *>(arg)->Release();
}
static void com_disconnect_obj_thunk(void *arg)
{
    typedef HRESULT (WINAPI *disc_t)(tt::IUnknown *, DWORD);
    if (auto disc = (disc_t)tt_builtin_lookup("ole32", "CoDisconnectObject"))
        disc(static_cast<tt::IUnknown *>(arg), 0);
}
struct ComStubVtbl {
    void *qi, *addref, *release, *connect;
    void (WINAPI *disconnect)(void *);
};
struct ComStubObj { const ComStubVtbl *lpVtbl; };
static void com_stub_disconnect_thunk(void *arg)
{
    auto *s = static_cast<ComStubObj *>(arg);
    if (!s || !tt_mem_readable(s, sizeof(*s))) return;
    const ComStubVtbl *vtbl = s->lpVtbl;
    if (!vtbl || !tt_mem_readable(vtbl, sizeof(ComStubVtbl)) || !vtbl->disconnect) return;
    vtbl->disconnect(s);
}
}
extern "C" void tt_com_safe_release(void *unk)
{
    if (!unk) return;
    DWORD code = 0;
    tt_seh_guard(com_release_thunk, unk, com_av_filter, nullptr, &code);
}
extern "C" void tt_com_safe_disconnect(void *stub)
{
    if (!stub) return;
    DWORD code = 0;
    tt_seh_guard(com_stub_disconnect_thunk, stub, com_av_filter, nullptr, &code);
}
extern "C" void tt_com_safe_disconnect_object(void *unk)
{
    if (!unk) return;
    DWORD code = 0;
    tt_seh_guard(com_disconnect_obj_thunk, unk, com_av_filter, nullptr, &code);
}
namespace {
void disconnect_and_release(tt::IUnknown *o)
{
    /* Windows disconnects the class object (CoDisconnectObject: a custom marshaler gets
     * IMarshal::DisconnectObject) before its registration reference goes */
    tt_com_safe_disconnect_object(o);
    tt_com_safe_release(o);
}
/* unpin a reg_class by cookie after unlocked AddRef(); classes_lock must NOT be held */
void unpin_class(DWORD cookie)
{
    tt::IUnknown *drop = nullptr;
    pthread_mutex_lock(&classes_lock);
    for (size_t i = 0; i < classes.size(); i++) {
        if (classes[i].cookie != cookie) continue;
        if (--classes[i].in_use == 0 && classes[i].revoked) {
            drop = classes[i].obj;
            classes.erase(classes.begin() + (long)i);
        }
        break;
    }
    pthread_mutex_unlock(&classes_lock);
    if (drop) disconnect_and_release(drop);
}
/* whether another live local-server registration of clsid remains; classes_lock held */
bool local_registered_locked(const GUID &clsid)
{
    for (reg_class &c : classes)
        if (!c.revoked && c.clsid == clsid && (c.ctx & CLSCTX_LOCAL_SERVER) && !(c.flags & REGCLS_SUSPENDED) && !c.used) return true;
    return false;
}
/* a registered class object visible to apartment `apt` for `ctx`, referenced outside classes_lock */
tt::IUnknown *find_registered(const GUID &clsid, DWORD ctx, long apt)
{
    tt::IUnknown *obj = nullptr;
    DWORD cookie = 0;
    bool unpublish = false;
    pthread_mutex_lock(&classes_lock);
    for (reg_class &c : classes) {
        if (c.revoked || !(c.clsid == clsid) || !(c.ctx & ctx) || (c.flags & REGCLS_SUSPENDED) || c.used) continue;
        bool local = (c.ctx & ctx & CLSCTX_LOCAL_SERVER) && !local_suspended;
        if (c.apt != apt && !local) continue;               /* in-process activation stays in the apartment */
        if ((c.flags & (REGCLS_MULTIPLEUSE | REGCLS_MULTI_SEPARATE)) == REGCLS_SINGLEUSE) {
            c.used = true;
            if ((c.ctx & CLSCTX_LOCAL_SERVER) && !local_registered_locked(clsid)) unpublish = true;
        }
        c.in_use++;
        obj = c.obj;
        cookie = c.cookie;
        break;
    }
    pthread_mutex_unlock(&classes_lock);
    if (unpublish) orpc::publish_class(clsid, false);
    if (!obj) return nullptr;
    obj->AddRef();
    unpin_class(cookie);
    return obj;
}
}

/* a class object for another process's CLSCTX_LOCAL_SERVER activation (src/orpc.cpp): the registering
 * apartment in *apt; a REGCLS_SINGLEUSE registration serves once and is unpublished */
tt::IUnknown *tt_com_remote_class(const GUID &clsid, const GUID &iid, long *apt, HRESULT *hr)
{
    (void)iid;
    pthread_mutex_lock(&classes_lock);
    tt::IUnknown *obj = nullptr;
    DWORD cookie = 0;
    bool unpublish = false;
    if (!local_suspended)
        for (reg_class &c : classes) {
            if (c.revoked || !(c.clsid == clsid) || !(c.ctx & CLSCTX_LOCAL_SERVER) || (c.flags & REGCLS_SUSPENDED) || c.used) continue;
            if ((c.flags & (REGCLS_MULTIPLEUSE | REGCLS_MULTI_SEPARATE)) == REGCLS_SINGLEUSE) c.used = true;
            c.in_use++;
            obj = c.obj; cookie = c.cookie; *apt = c.apt;
            unpublish = !local_registered_locked(clsid);
            break;
        }
    pthread_mutex_unlock(&classes_lock);
    if (obj) {
        obj->AddRef();
        unpin_class(cookie);
    }
    if (unpublish) orpc::publish_class(clsid, false);
    if (!obj) *hr = REGDB_E_CLASSNOTREG;
    return obj;
}

void tt_winrt_apartment_ended(long apt);   /* src/winrt.cpp */
void tt_com_revoke_apartment(long apt)
{
    tt_winrt_apartment_ended(apt);
    std::vector<tt::IUnknown *> drop;
    std::vector<GUID> unpublish;
    pthread_mutex_lock(&classes_lock);
    for (size_t i = 0; i < classes.size();)
        if (!classes[i].revoked && classes[i].apt == apt) {
            classes[i].revoked = true;
            GUID g = classes[i].clsid;
            bool local = classes[i].ctx & CLSCTX_LOCAL_SERVER;
            if (classes[i].in_use == 0) {
                drop.push_back(classes[i].obj);
                classes.erase(classes.begin() + (long)i);
            } else i++;
            if (local && !local_registered_locked(g)) unpublish.push_back(g);
        } else i++;
    pthread_mutex_unlock(&classes_lock);
    for (const GUID &g : unpublish) orpc::publish_class(g, false);
    orpc::apartment_ended(apt);
    { extern void tt_marshal_revoke_apartment(long apt); tt_marshal_revoke_apartment(apt); }
    for (tt::IUnknown *o : drop) tt_com_safe_release(o);             /* outside the lock: Release may re-enter COM */
}

static WINAPI HRESULT tt_CoRegisterClassObject(const GUID *clsid, tt::IUnknown *obj, DWORD ctx, DWORD flags, DWORD *cookie)
{
    if (!cookie || !obj || !clsid) return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;
    *cookie = 0;
    if (flags & REGCLS_MULTIPLEUSE) ctx |= CLSCTX_INPROC_SERVER;   /* MULTIPLEUSE implies in-process use */
    obj->AddRef();
    pthread_mutex_lock(&classes_lock);
    for (reg_class &c : classes)
        if (!c.revoked && c.clsid == *clsid && c.apt == apt && (c.ctx & ctx)) { pthread_mutex_unlock(&classes_lock); obj->Release(); return CO_E_OBJISREG; }
    DWORD k = ++next_cookie;
    if (!k) k = ++next_cookie;
    classes.push_back({ *clsid, obj, ctx, flags, k, apt, false, 0, false });
    bool publish = (ctx & CLSCTX_LOCAL_SERVER) && !(flags & REGCLS_SUSPENDED) && !local_suspended;
    pthread_mutex_unlock(&classes_lock);
    if (ctx & CLSCTX_LOCAL_SERVER) orpc::prepare_apartment();   /* activations from other processes run in this apartment */
    if (publish) orpc::publish_class(*clsid, true);
    *cookie = k;
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeClassObject(DWORD cookie)
{
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;
    pthread_mutex_lock(&classes_lock);
    for (size_t i = 0; i < classes.size(); i++) {
        if (classes[i].cookie != cookie || classes[i].revoked) continue;
        if (classes[i].apt != apt) { pthread_mutex_unlock(&classes_lock); return RPC_E_WRONG_THREAD; }
        classes[i].revoked = true;
        tt::IUnknown *o = nullptr;
        GUID g = classes[i].clsid;
        bool local = classes[i].ctx & CLSCTX_LOCAL_SERVER;
        if (classes[i].in_use == 0) {
            o = classes[i].obj;
            classes.erase(classes.begin() + (long)i);
        }
        bool unpublish = local && !local_registered_locked(g);
        pthread_mutex_unlock(&classes_lock);
        if (unpublish) orpc::publish_class(g, false);
        if (o) disconnect_and_release(o);
        return S_OK;
    }
    pthread_mutex_unlock(&classes_lock);
    return S_OK;
}
static WINAPI HRESULT tt_CoResumeClassObjects(void)
{
    std::vector<GUID> pub;
    pthread_mutex_lock(&classes_lock);
    for (reg_class &c : classes) {
        if (c.revoked) continue;
        c.flags &= ~REGCLS_SUSPENDED;
        if ((c.ctx & CLSCTX_LOCAL_SERVER) && !c.used) pub.push_back(c.clsid);
    }
    local_suspended = false;
    pthread_mutex_unlock(&classes_lock);
    for (const GUID &g : pub) orpc::publish_class(g, true);
    return S_OK;
}
/* also what CoReleaseServerProcess does when the count reaches zero: new activations start a new server */
static WINAPI HRESULT tt_CoSuspendClassObjects(void)
{
    std::vector<GUID> pub;
    pthread_mutex_lock(&classes_lock);
    local_suspended = true;
    for (reg_class &c : classes) if (!c.revoked && (c.ctx & CLSCTX_LOCAL_SERVER)) pub.push_back(c.clsid);
    pthread_mutex_unlock(&classes_lock);
    for (const GUID &g : pub) orpc::publish_class(g, false);
    return S_OK;
}

/* ------------------------------------------------------------------ in-process servers from the registry */

namespace {
struct server_dll { HMODULE mod; bool probing = false; bool used = false; };
pthread_mutex_t servers_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<server_dll> servers;

void guid_key(const GUID &g, WCHAR *out, const char *prefix, const char *suffix)
{
    char b[160];
    snprintf(b, sizeof b, "%s{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}%s", prefix, g.d1, g.d2, g.d3,
             g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7], suffix);
    for (int i = 0;; i++) { out[i] = (WCHAR)(unsigned char)b[i]; if (!b[i]) break; }
}
typedef LONG (WINAPI *reggetvalue_t)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
/* the default value of HKCR\CLSID\{clsid}\<sub>: the merged view, per-user registrations first (src/registry.cpp) */
bool class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    static reggetvalue_t rgv;
    if (!rgv) rgv = api<reggetvalue_t>("advapi32", "RegGetValueW");
    WCHAR key[160];
    guid_key(clsid, key, "CLSID\\", sub);
    DWORD n = bytes;
    return !rgv((HKEY)(ULONG_PTR)0x80000000 /* HKCR */, key, nullptr, 0x2 /* RRF_RT_REG_SZ: REG_EXPAND_SZ comes back expanded */, nullptr, out, &n) && out[0];
}
}
bool tt_com_class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes) { return class_value(clsid, sub, out, bytes); }
namespace {
bool parse_guid(const WCHAR *s, GUID *g)
{
    typedef HRESULT (WINAPI *clsidfromstring_t)(const WCHAR *, GUID *);
    return !api<clsidfromstring_t>("ole32", "CLSIDFromString")(s, g);
}
/* follows TreatAs (bounded: a cycle in the registry must not hang activation) */
GUID treat_as(const GUID &clsid)
{
    GUID cur = clsid;
    for (int i = 0; i < 8; i++) {
        WCHAR v[64]; GUID next;
        if (!class_value(cur, "\\TreatAs", v, sizeof v) || !parse_guid(v, &next) || next == cur) break;
        cur = next;
    }
    return cur;
}
HRESULT server_class_object(WCHAR *path, const GUID &clsid, const GUID &iid, void **out);
/* classes every Windows registers for its own system DLLs, served by Titania's builtin DLL or the native one that takes
 * its place (DirectDraw: d7vk, src/proton.cpp), so activation goes through the DLL search like Windows' registry path:
 * CLSID_DirectDraw, CLSID_DirectDraw7, CLSID_DirectDrawClipper; the CLR hosting classes of mscoree.dll (CorRuntimeHost,
 * CLRRuntimeHost and its old {...db01}, CorMetaDataDispenser(Runtime)), whose DllGetClassObject is the installed
 * framework's mscoreei.dll (src/mscoree.cpp; without the framework, loading mscoree.dll installs it or fails) */
const char16_t *system_class_server(const GUID &c)
{
    static const GUID dd = { 0xd7b70ee0, 0x4340, 0x11cf, { 0xb0, 0x63, 0x00, 0x20, 0xaf, 0xc2, 0xcd, 0x35 } },
                      dd7 = { 0x3c305196, 0x50db, 0x11d3, { 0x9c, 0xfe, 0x00, 0xc0, 0x4f, 0xd9, 0x30, 0xc5 } },
                      clip = { 0x593817a0, 0x7db3, 0x11cf, { 0xa2, 0xde, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56 } },
                      d3drm = { 0x4516ec41, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } },
                      clr[] = { { 0xcb2f6723, 0xab3a, 0x11d2, { 0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e } },
                                { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02 } },
                                { 0x90f1a06e, 0x7712, 0x4762, { 0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x01 } },
                                { 0xe5cb7a31, 0x7512, 0x11d2, { 0x89, 0xce, 0x00, 0x80, 0xc7, 0x92, 0xe5, 0xd8 } },
                                { 0x1ec2de53, 0x75cc, 0x11d2, { 0x97, 0x75, 0x00, 0xa0, 0xc9, 0xb4, 0xd5, 0x0c } } };
    if (c == dd || c == dd7 || c == clip) return u"C:\\windows\\system32\\ddraw.dll";
    if (c == d3drm) return u"C:\\windows\\system32\\d3drm.dll";
    for (const GUID &g : clr)
        if (c == g) return u"C:\\windows\\system32\\mscoree.dll";
    return nullptr;
}
struct DefaultHandlerFactory final : tt::Com<DefaultHandlerFactory, IClassFactory> {
    GUID clsid_;
    explicit DefaultHandlerFactory(const GUID &c) : clsid_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        typedef HRESULT (WINAPI *f_t)(const GUID *, tt::IUnknown *, const GUID *, void **);
        f_t f = api<f_t>("ole32", "OleCreateDefaultHandler");
        return f ? f(&clsid_, outer, &iid, out) : (HRESULT)0x80040111;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
static bool is_ole32_dll_path(const WCHAR *p)
{
    if (!p) return false;
    while (*p == '"') p++;
    const WCHAR *base = p;
    for (const WCHAR *q = p; *q && *q != '"'; q++) if (*q == '\\' || *q == '/') base = q + 1;
    static const char k1[] = "ole32.dll", k2[] = "ole32";
    auto eq = [](const WCHAR *w, const char *a) {
        for (; *a; w++, a++) {
            WCHAR c = *w;
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (WCHAR)(unsigned char)*a) return false;
        }
        return *w == 0 || *w == '"';
    };
    return eq(base, k1) || eq(base, k2);
}
HRESULT inproc_from_registry(const GUID &clsid, DWORD ctx, const GUID &iid, void **out)
{
    WCHAR path[1024];
    bool from_handler = false;
    bool found = ((ctx & CLSCTX_INPROC_SERVER) && class_value(clsid, "\\InprocServer32", path, sizeof path));
    if (!found && (ctx & CLSCTX_INPROC_HANDLER) && class_value(clsid, "\\InprocHandler32", path, sizeof path)) {
        found = true;
        from_handler = true;
    }
    if (!found && (ctx & CLSCTX_INPROC_SERVER)) {
        if (const char16_t *sys = system_class_server(clsid)) {
            size_t i = 0;
            for (; sys[i] && i + 1 < sizeof path / sizeof *path; i++) path[i] = (WCHAR)sys[i];
            path[i] = 0;
            found = true;
        }
    }
    if (!found) {
        if (ctx & CLSCTX_LOCAL_SERVER) {
            HRESULT hr = orpc::local_class_object(clsid, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
        TT_TRACE("COM: {%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x} is not registered (context %#x)\n", clsid.d1, clsid.d2, clsid.d3,
                 clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7], (unsigned)ctx);
        return REGDB_E_CLASSNOTREG;
    }
    HRESULT hr = server_class_object(path, clsid, iid, out);
    if (hr == (HRESULT)0x80040111 && from_handler && is_ole32_dll_path(path)) {
        DefaultHandlerFactory *f = new (std::nothrow) DefaultHandlerFactory(clsid);
        if (!f) return E_OUTOFMEMORY;
        hr = f->QueryInterface(iid, out);
        f->Release();
    }
    return hr;
}
HRESULT server_class_object(WCHAR *path, const GUID &clsid, const GUID &iid, void **out)
{
    WCHAR *p = path;                                        /* "quoted path" */
    if (*p == '"') { p++; for (WCHAR *q = p; *q; q++) if (*q == '"') { *q = 0; break; } }
    typedef HMODULE (WINAPI *loadlib_t)(const WCHAR *, HANDLE, DWORD);
    typedef void *(WINAPI *getproc_t)(HMODULE, const char *);
    typedef DWORD (WINAPI *gle_t)(void);
    HMODULE m = api<loadlib_t>("kernel32", "LoadLibraryExW")(p, nullptr, 0x8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
    if (!m) { DWORD e = api<gle_t>("kernel32", "GetLastError")(); return hresult_from_win32(e ? e : 126); }
    typedef HRESULT (WINAPI *dgco_t)(const GUID &, const GUID &, void **);
    dgco_t dgco = (dgco_t)api<getproc_t>("kernel32", "GetProcAddress")(m, "DllGetClassObject");
    if (!dgco) { api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(m); return CO_E_ERRORINDLL; }
    /* Hold our LoadLibraryExW ref across dgco() so a concurrent CoFreeUnusedLibrariesEx cannot
     * unload the DLL mid-call; register/deduplicate in servers only after dgco() returns. */
    HRESULT hr = dgco(clsid, iid, out);
    bool dup = false;
    pthread_mutex_lock(&servers_lock);
    for (server_dll &s : servers) if (s.mod == m) { s.used = true; dup = true; break; }
    if (!dup) servers.push_back({ m, false, true });
    pthread_mutex_unlock(&servers_lock);
    if (dup) api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(m);   /* one reference per server is enough */
    return hr;
}
}

TT_GUID(CLSID_InProcFreeMarshaler, 0x0000033a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* the class's server in an activation context's manifest; out of line: std::string */
static __attribute__((noinline)) HRESULT sxs_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    tt_sxs_class c;
    if (clsid == CLSID_InProcFreeMarshaler || !tt_sxs_com_class(clsid, &c)) return REGDB_E_CLASSNOTREG;
    char *win = c.file[0] == '/' ? tt_unix_to_win(c.file.c_str()) : nullptr;
    WCHAR path[1024];
    int n = tt_utf8_to_utf16(win ? win : c.file.c_str(), -1, path, 1024);
    TT_TRACE("COM: the activation context's server: %s\n", win ? win : c.file.c_str());
    free(win);
    return n > 0 ? server_class_object(path, clsid, iid, out) : REGDB_E_CLASSNOTREG;
}

HRESULT tt_co_get_class_object(const GUID &clsid_in, DWORD ctx, const GUID &iid, void **out)
{
    *out = nullptr;
    if (ctx & CLSCTX_INPROC_SERVER) {   /* registration-free COM: the activation context before everything registered */
        HRESULT hr = sxs_class_object(clsid_in, iid, out);
        if (hr != REGDB_E_CLASSNOTREG) return hr;
    }
    long apt = tt_com_apartment();
    tt::IUnknown *reg = find_registered(clsid_in, ctx, apt);
    if (reg) { HRESULT hr = reg->QueryInterface(iid, out); reg->Release(); return hr; }
    if (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) {
        /* a class of a Microsoft redistributable (src/redist.cpp: XAudio2 2.0-2.7, MSXML 4.0; Titania has no builtin of
         * them): its installed server; not registered: the redistributable is installed while the caller waits, then
         * the registry has it */
        char lname[40];
        snprintf(lname, sizeof lname, "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", clsid_in.d1, clsid_in.d2, clsid_in.d3,
                 clsid_in.d4[0], clsid_in.d4[1], clsid_in.d4[2], clsid_in.d4[3], clsid_in.d4[4], clsid_in.d4[5], clsid_in.d4[6], clsid_in.d4[7]);
        if (tt_redist_class(lname, REDIST_CLASS_QUERY)) {
            HRESULT hr = inproc_from_registry(clsid_in, ctx, iid, out);
            if (hr >= 0) return hr;
            *out = nullptr;
            if (hr == REGDB_E_CLASSNOTREG && tt_redist_class(lname, REDIST_CLASS_MISSING) == 2) {   /* installed now: its server */
                hr = inproc_from_registry(clsid_in, ctx, iid, out);
                if (hr >= 0) return hr;
                *out = nullptr;
            }
            /* its registered server did not load: that error, as Windows (review 120 R2: on to the generic path) */
            if (hr != REGDB_E_CLASSNOTREG) { TT_TRACE("COM: the registered server of %s did not load (%#x)\n", lname, (unsigned)hr); return hr; }
        } else {   /* every other class: Titania's builtin first */
            HRESULT hr = tt_com_builtin_class_object(clsid_in, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
    }
    if (!(ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER | CLSCTX_LOCAL_SERVER))) return REGDB_E_CLASSNOTREG;
    GUID clsid = treat_as(clsid_in);
    if (!(clsid == clsid_in)) {                             /* the emulating class may be builtin or registered */
        HRESULT hr = tt_com_builtin_class_object(clsid, iid, out);
        if (hr != REGDB_E_CLASSNOTREG) return hr;
    }
    return inproc_from_registry(clsid, ctx, iid, out);
}

static WINAPI HRESULT tt_CoGetClassObject(const GUID *clsid, DWORD ctx, void *server, const GUID *iid, void **out)
{
    (void)server;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    return tt_co_get_class_object(*clsid, ctx, *iid, out);
}
namespace tt_co {
struct IGlobalOptions : tt::IUnknown {
    virtual HRESULT WINAPI Set(DWORD property, ULONG_PTR value) = 0;
    virtual HRESULT WINAPI Query(DWORD property, ULONG_PTR *value) = 0;
};
}
namespace {
TT_GUID(CLSID_GlobalOptions, 0x0000034b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IGlobalOptions, 0x0000015b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* process-wide COM settings: COMGLB_EXCEPTION_HANDLING (1) .. COMGLB_PROPERTIES_RESERVED3 (6); kept for the program to
 * read back (Titania passes a callee's exception on like COMGLB_EXCEPTION_HANDLE, whatever was set) */
ULONG_PTR global_options[6];
class GlobalOptions final : public tt::Com<GlobalOptions, tt_co::IGlobalOptions> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IGlobalOptions }); }
    HRESULT WINAPI Set(DWORD p, ULONG_PTR v) override { if (!p || p > 6) return E_INVALIDARG; __atomic_store_n(&global_options[p - 1], v, __ATOMIC_RELAXED); return S_OK; }
    HRESULT WINAPI Query(DWORD p, ULONG_PTR *v) override
    {
        if (!p || p > 6 || !v) return E_INVALIDARG;
        *v = __atomic_load_n(&global_options[p - 1], __ATOMIC_RELAXED);
        return S_OK;
    }
};
HRESULT create_global_options(const GUID &iid, void **out)
{
    GlobalOptions *o = new GlobalOptions;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
TT_COM_CLASS(GlobalOptions, CLSID_GlobalOptions, create_global_options)
}
/* a builtin DLL's DllGetClassObject: needs no apartment, unlike CoGetClassObject */
HRESULT tt_dll_get_class_object(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    return tt_co_get_class_object(*clsid, CLSCTX_INPROC_SERVER, *iid, out);
}
static HRESULT create_instance(const GUID &clsid, tt::IUnknown *outer, DWORD ctx, const GUID &iid, void **out)
{
    IClassFactory *cf = nullptr;
    HRESULT hr = tt_co_get_class_object(clsid, ctx, IID_IClassFactory, (void **)&cf);
    if (hr) return hr;
    hr = cf->CreateInstance(outer, iid, out);
    cf->Release();
    if (hr && out) *out = nullptr;
    return hr;
}
static WINAPI HRESULT tt_CoCreateInstance(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED;
    /* Forward (outer, iid) to IClassFactory::CreateInstance: non-aggregatable classes return
     * CLASS_E_NOAGGREGATION, while aggregatable classes (DirectShow, EVR, DMOs) return E_NOINTERFACE
     * when outer != NULL && iid != IID_IUnknown. */
    return create_instance(*clsid, outer, ctx, *iid, out);
}
/* the runtime's own in-process objects (MFT activation), also on a thread without an apartment */
HRESULT tt_co_create_inproc(const GUID &clsid, const GUID &iid, void **out)
{
    *out = nullptr;
    return create_instance(clsid, nullptr, CLSCTX_INPROC_SERVER, iid, out);
}
struct MULTI_QI { const GUID *iid; void *itf; HRESULT hr; };
static WINAPI HRESULT tt_CoCreateInstanceEx(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, void *server, DWORD n, MULTI_QI *r)
{
    (void)server;
    if (!n || !r || !clsid) return E_INVALIDARG;
    for (DWORD i = 0; i < n; i++) { r[i].itf = nullptr; r[i].hr = E_NOINTERFACE; }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = tt_com_apartment() < 0 ? CO_E_NOTINITIALIZED : create_instance(*clsid, outer, ctx, IID_IUnknown, (void **)&obj);
    if (hr) { for (DWORD i = 0; i < n; i++) r[i].hr = hr; return hr; }
    DWORD got = 0;
    for (DWORD i = 0; i < n; i++) {
        r[i].hr = obj->QueryInterface(*r[i].iid, &r[i].itf);
        if (!r[i].hr) got++;
    }
    obj->Release();
    return got == n ? S_OK : got ? (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}
static WINAPI void tt_CoFreeUnusedLibrariesEx(DWORD delay, DWORD reserved)
{
    (void)delay; (void)reserved;
    typedef HRESULT (WINAPI *dcun_t)(void);
    std::vector<HMODULE> cand, ok_unload, unload;
    /* Snapshot non-probing servers and mark them probing so no concurrent call frees them while we call DllCanUnloadNow unlocked. */
    pthread_mutex_lock(&servers_lock);
    for (server_dll &s : servers) {
        if (!s.probing) { s.probing = true; s.used = false; cand.push_back(s.mod); }
    }
    pthread_mutex_unlock(&servers_lock);
    if (cand.empty()) return;
    auto gpa = api<void *(WINAPI *)(HMODULE, const char *)>("kernel32", "GetProcAddress");
    for (HMODULE m : cand) {
        dcun_t can = (dcun_t)gpa(m, "DllCanUnloadNow");
        if (can && can() == S_OK) ok_unload.push_back(m);
    }
    pthread_mutex_lock(&servers_lock);
    for (HMODULE m : cand) {
        bool want = false;
        for (HMODULE u : ok_unload) if (u == m) { want = true; break; }
        for (size_t i = 0; i < servers.size(); i++) {
            if (servers[i].mod != m) continue;
            if (want && !servers[i].used) { unload.push_back(m); servers.erase(servers.begin() + (long)i); }
            else servers[i].probing = false;
            break;
        }
    }
    pthread_mutex_unlock(&servers_lock);
    auto fl = api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary");
    for (HMODULE m : unload) fl(m);
}
static WINAPI void tt_CoFreeUnusedLibraries(void) { tt_CoFreeUnusedLibrariesEx(0xFFFFFFFF, 0); }
static WINAPI void tt_CoFreeAllLibraries(void) { tt_CoFreeUnusedLibrariesEx(0, 0); }
/* external references keep a server object alive; within one process they are plain references */
static WINAPI HRESULT tt_CoLockObjectExternal(tt::IUnknown *obj, BOOL lock, BOOL last_unlock_releases)
{
    (void)last_unlock_releases;
    if (!obj) return E_INVALIDARG;
    if (lock) obj->AddRef(); else obj->Release();
    return S_OK;
}

/* ------------------------------------------------------------------ running object table */

/* The table is machine-wide on Windows (rpcss): here every registration is also published to the other
 * processes of the prefix as com/rot/<hash of the display name>-<pid>-<cookie> holding the display name
 * and an object reference, and lookups that miss locally look there. Entries are compared by moniker
 * (IsEqual) within the process and by display name across processes. RegisterActiveObject /
 * GetActiveObject use the name "!{CLSID}" (Windows' item moniker) without a moniker object. */
namespace {
struct rot_entry { DWORD cookie; tt::IUnknown *obj; IMoniker *name; FILETIME changed; WCHAR *display; std::string file; orpc::ObjRef ref; int in_use = 0; bool revoked = false; };
pthread_mutex_t rot_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<rot_entry> rot;
DWORD rot_next;

void rot_unpublish(rot_entry &e);
void rot_destroy_unlocked(rot_entry &e)
{
    rot_unpublish(e);
    tt_com_safe_release(e.obj);
    if (e.name) tt_com_safe_release(e.name);
    tt_heap_free(e.display);
}
/* Release in_use pins taken on cookies; destroys any entries that were revoked while pinned, outside rot_lock. */
void rot_unpin(const std::vector<DWORD> &cookies)
{
    if (cookies.empty()) return;
    std::vector<rot_entry> dead;
    pthread_mutex_lock(&rot_lock);
    for (DWORD ck : cookies) {
        for (size_t i = 0; i < rot.size(); i++) {
            if (rot[i].cookie != ck) continue;
            if (--rot[i].in_use == 0 && rot[i].revoked) {
                dead.push_back(std::move(rot[i]));
                rot.erase(rot.begin() + (long)i);
            }
            break;
        }
    }
    pthread_mutex_unlock(&rot_lock);
    for (rot_entry &e : dead) rot_destroy_unlocked(e);
}

void now_filetime(FILETIME *t)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ULONGLONG v = (ULONGLONG)ts.tv_sec * 10000000ull + (ULONGLONG)ts.tv_nsec / 100 + 116444736000000000ull;
    t->dwLowDateTime = (DWORD)v; t->dwHighDateTime = (DWORD)(v >> 32);
}

class MonikerEnum final : public tt::Com<MonikerEnum, IEnumMoniker> {
    std::vector<IMoniker *> items_; size_t pos_ = 0;
public:
    explicit MonikerEnum(std::vector<IMoniker *> v, size_t pos = 0) : items_(static_cast<std::vector<IMoniker *> &&>(v)), pos_(pos) { for (IMoniker *m : items_) m->AddRef(); }
    ~MonikerEnum() { for (IMoniker *m : items_) m->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumMoniker }); }
    HRESULT WINAPI Next(ULONG n, IMoniker **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        ULONG k = 0;
        while (k < n && pos_ < items_.size()) { out[k] = items_[pos_++]; out[k]->AddRef(); k++; }
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items_.size() - pos_; if (n > left) { pos_ = items_.size(); return S_FALSE; } pos_ += n; return S_OK; }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = new (std::nothrow) MonikerEnum(items_, pos_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

/* a moniker's display name (CoTaskMem, or null when it has none) */
WCHAR *display_of(IMoniker *m)
{
    typedef HRESULT (WINAPI *cbc_t)(DWORD, IBindCtx **);
    IBindCtx *bc = nullptr;
    if (api<cbc_t>("ole32", "CreateBindCtx")(0, &bc) < 0 || !bc) return nullptr;
    WCHAR *n = nullptr;
    if (m->GetDisplayName(bc, nullptr, &n) < 0) n = nullptr;
    bc->Release();
    return n;
}
/* Finds a live registered entry equal to `name` or with display name `display` without calling
 * guest IMoniker::IsEqual under rot_lock. Returns the entry's cookie (0 if not found). */
DWORD rot_find_cookie(IMoniker *name, const WCHAR *display)
{
    std::vector<std::pair<DWORD, IMoniker *>> cand;
    std::vector<DWORD> pinned;
    pthread_mutex_lock(&rot_lock);
    for (rot_entry &e : rot) {
        if (e.revoked) continue;
        if (name && e.name == name) { DWORD ck = e.cookie; pthread_mutex_unlock(&rot_lock); return ck; }
        if (display && e.display && !wcs_cmp(e.display, display)) { DWORD ck = e.cookie; pthread_mutex_unlock(&rot_lock); return ck; }
    }
    if (name) {
        for (rot_entry &e : rot) {
            if (e.revoked || !e.name) continue;
            e.in_use++;
            cand.push_back({ e.cookie, e.name });
            pinned.push_back(e.cookie);
        }
    }
    pthread_mutex_unlock(&rot_lock);
    DWORD hit = 0;
    for (auto &[ck, m] : cand) {
        if (m->IsEqual(name) == S_OK) { hit = ck; break; }
    }
    rot_unpin(pinned);
    return hit;
}
/* Pin and AddRef the object of entry `cookie` (or matching name/display) outside rot_lock. */
bool rot_lookup_obj(IMoniker *name, const WCHAR *display, tt::IUnknown **out)
{
    DWORD ck = rot_find_cookie(name, display);
    if (!ck) return false;
    tt::IUnknown *obj = nullptr;
    pthread_mutex_lock(&rot_lock);
    for (rot_entry &e : rot) {
        if (e.cookie == ck && !e.revoked) { e.in_use++; obj = e.obj; break; }
    }
    pthread_mutex_unlock(&rot_lock);
    if (!obj) return false;
    obj->AddRef();
    rot_unpin({ ck });
    *out = obj;
    return true;
}
uint64_t name_hash(const WCHAR *d)
{
    uint64_t h = 1469598103934665603ull;
    for (; d && *d; d++) { WCHAR c = *d >= 'a' && *d <= 'z' ? *d - 32 : *d; h = (h ^ c) * 1099511628211ull; }
    return h;
}
/* "": out-of-process COM is off (no private directory) */
std::string rot_dir(void)
{
    const char *c = orpc::com_directory();
    if (!c) return std::string();
    std::string d = std::string(c) + "/rot";
    mkdir(d.c_str(), 0700);
    return d;
}
/* publishes entry e for the other processes */
void rot_publish(rot_entry &e)
{
    if (!e.display) return;
    std::string dir = rot_dir();
    if (dir.empty()) return;
    if (orpc::export_itf(e.obj, IID_IUnknown, 0, &e.ref) < 0) return;
    e.ref.flags = orpc::REF_TABLE;
    char n[96]; snprintf(n, sizeof n, "/%016llx-%u-%u", (unsigned long long)name_hash(e.display), (unsigned)getpid(), (unsigned)e.cookie);
    std::string f = dir + n, tmp = f + ".tmp";
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);   /* never through a symlink (review 103 F6) */
    FILE *o = fd >= 0 ? fdopen(fd, "wb") : nullptr;
    if (!o) { if (fd >= 0) close(fd); orpc::drop_ref(e.ref); return; }
    uint32_t len = (uint32_t)tt_wcslen(e.display);
    bool ok = fwrite(&e.ref, sizeof e.ref, 1, o) == 1 && fwrite(&len, 4, 1, o) == 1 && fwrite(e.display, 2, len, o) == len;
    if (fclose(o) || !ok || rename(tmp.c_str(), f.c_str())) { unlink(tmp.c_str()); orpc::drop_ref(e.ref); return; }
    e.file = f;
}
void rot_unpublish(rot_entry &e)
{
    if (e.file.empty()) return;
    unlink(e.file.c_str());
    orpc::drop_ref(e.ref);
}
/* another process's registration of display: its object (referenced), or null */
tt::IUnknown *rot_remote(const WCHAR *display, bool probe_only, bool *found)
{
    *found = false;
    if (!display) return nullptr;
    char pre[24]; snprintf(pre, sizeof pre, "%016llx-", (unsigned long long)name_hash(display));
    std::string dir = rot_dir();
    if (dir.empty()) return nullptr;
    DIR *d = opendir(dir.c_str());
    if (!d) return nullptr;
    tt::IUnknown *res = nullptr;
    while (struct dirent *de = readdir(d)) {
        if (strncmp(de->d_name, pre, 17) || strstr(de->d_name, ".tmp")) continue;
        unsigned pid = (unsigned)strtoul(de->d_name + 17, nullptr, 10);
        if (pid == (unsigned)getpid()) continue;
        std::string f = dir + "/" + de->d_name;
        if (kill((pid_t)pid, 0) && errno == ESRCH) { unlink(f.c_str()); continue; }   /* a dead process's entry */
        FILE *in = fopen(f.c_str(), "rbe");
        if (!in) continue;
        orpc::ObjRef ref; uint32_t len = 0;
        std::vector<WCHAR> name;
        bool ok = fread(&ref, sizeof ref, 1, in) == 1 && fread(&len, 4, 1, in) == 1 && len < 4096;
        if (ok) { name.resize(len + 1); ok = fread(name.data(), 2, len, in) == len; name[len] = 0; }
        fclose(in);
        if (!ok || wcs_cmp(name.data(), display)) continue;
        if (probe_only) { *found = true; break; }
        void *obj = nullptr;
        if (orpc::import_itf(ref, IID_IUnknown, &obj) >= 0 && obj) { res = (tt::IUnknown *)obj; *found = true; break; }
    }
    closedir(d);
    return res;
}
HRESULT rot_register(DWORD flags, tt::IUnknown *obj, IMoniker *name, WCHAR *display, DWORD *cookie)
{
    (void)flags;                                        /* ROTFLAGS_REGISTRATIONKEEPSALIVE: references are kept either way */
    bool dup = rot_find_cookie(name, display) != 0;
    obj->AddRef(); if (name) name->AddRef();
    rot_entry copy;
    DWORD k;
    pthread_mutex_lock(&rot_lock);
    k = ++rot_next; if (!k) k = ++rot_next;
    rot_entry e = { k, obj, name, {}, display, {}, {}, 1 /* pinned during rot_publish */, false };
    now_filetime(&e.changed);
    rot.push_back(e);
    copy = e;
    pthread_mutex_unlock(&rot_lock);
    if (!dup) {
        bool other = false;
        rot_remote(display, true, &other);
        dup = other;
    }
    /* published outside the lock (exporting may start the COM server thread); in_use == 1 keeps copy.obj/display alive */
    rot_publish(copy);
    bool drop_pub = false;
    std::vector<rot_entry> dead;
    pthread_mutex_lock(&rot_lock);
    for (size_t i = 0; i < rot.size(); i++) {
        if (rot[i].cookie != k) continue;
        if (!rot[i].revoked) { rot[i].file = copy.file; rot[i].ref = copy.ref; }
        else drop_pub = true;
        if (--rot[i].in_use == 0 && rot[i].revoked) {
            dead.push_back(std::move(rot[i]));
            rot.erase(rot.begin() + (long)i);
        }
        break;
    }
    pthread_mutex_unlock(&rot_lock);
    if (drop_pub) rot_unpublish(copy);
    for (rot_entry &d : dead) rot_destroy_unlocked(d);
    *cookie = k;
    return dup ? MK_S_MONIKERALREADYREGISTERED : S_OK;
}
HRESULT rot_revoke(DWORD cookie)
{
    rot_entry dead;
    bool destroy_now = false;
    pthread_mutex_lock(&rot_lock);
    for (size_t i = 0; i < rot.size(); i++) {
        if (rot[i].cookie != cookie || rot[i].revoked) continue;
        rot[i].revoked = true;
        if (rot[i].in_use == 0) {
            dead = std::move(rot[i]);
            rot.erase(rot.begin() + (long)i);
            destroy_now = true;
        }
        pthread_mutex_unlock(&rot_lock);
        if (destroy_now) rot_destroy_unlocked(dead);
        return S_OK;
    }
    pthread_mutex_unlock(&rot_lock);
    return E_INVALIDARG;
}
HRESULT rot_get(IMoniker *name, const WCHAR *display, tt::IUnknown **out)
{
    if (rot_lookup_obj(name, display, out)) return S_OK;
    bool found;
    *out = rot_remote(display, false, &found);
    return *out ? S_OK : MK_E_UNAVAILABLE;
}

class RunningObjectTable final : public IRunningObjectTable {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IRunningObjectTable) { *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }            /* process-wide singleton */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI Register(DWORD flags, tt::IUnknown *obj, IMoniker *name, DWORD *cookie) override
    {
        if (!obj || !name || !cookie || (flags & ~3u /* ROTFLAGS_REGISTRATIONKEEPSALIVE | ALLOWANYCLIENT */)) return E_INVALIDARG;
        return rot_register(flags, obj, name, display_of(name), cookie);
    }
    HRESULT WINAPI Revoke(DWORD cookie) override { return rot_revoke(cookie); }
    HRESULT WINAPI IsRunning(IMoniker *name) override
    {
        if (!name) return E_INVALIDARG;
        if (rot_find_cookie(name, nullptr) != 0) return S_OK;
        WCHAR *d = display_of(name);
        bool found;
        rot_remote(d, true, &found);
        tt_heap_free(d);
        return found ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetObject(IMoniker *name, tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!name) return E_INVALIDARG;
        if (rot_lookup_obj(name, nullptr, out)) return S_OK;
        WCHAR *d = display_of(name);
        HRESULT hr = rot_get(nullptr, d, out);
        tt_heap_free(d);
        return hr;
    }
    HRESULT WINAPI NoteChangeTime(DWORD cookie, FILETIME *t) override
    {
        if (!t) return E_INVALIDARG;
        pthread_mutex_lock(&rot_lock);
        for (rot_entry &e : rot) if (e.cookie == cookie && !e.revoked) { e.changed = *t; pthread_mutex_unlock(&rot_lock); return S_OK; }
        pthread_mutex_unlock(&rot_lock);
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetTimeOfLastChange(IMoniker *name, FILETIME *t) override
    {
        if (!name || !t) return E_INVALIDARG;
        DWORD ck = rot_find_cookie(name, nullptr);
        if (!ck) return MK_E_UNAVAILABLE;
        bool ok = false;
        pthread_mutex_lock(&rot_lock);
        for (rot_entry &e : rot) if (e.cookie == ck && !e.revoked) { *t = e.changed; ok = true; break; }
        pthread_mutex_unlock(&rot_lock);
        return ok ? S_OK : MK_E_UNAVAILABLE;
    }
    HRESULT WINAPI EnumRunning(IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        std::vector<IMoniker *> names;
        std::vector<DWORD> pinned;
        pthread_mutex_lock(&rot_lock);
        for (rot_entry &e : rot) if (!e.revoked && e.name) { e.in_use++; names.push_back(e.name); pinned.push_back(e.cookie); }
        pthread_mutex_unlock(&rot_lock);
        *out = new (std::nothrow) MonikerEnum(names);       /* AddRefs each name outside rot_lock while entries are pinned */
        rot_unpin(pinned);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};
RunningObjectTable the_rot;

/* "!{CLSID}": the name RegisterActiveObject registers under */
WCHAR *active_name(const GUID &clsid)
{
    char b[48]; WCHAR *w = (WCHAR *)tt_heap_alloc(48 * sizeof(WCHAR), false);
    snprintf(b, sizeof b, "!{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", clsid.d1, clsid.d2, clsid.d3,
             clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    for (int i = 0;; i++) { w[i] = (WCHAR)b[i]; if (!b[i]) break; }
    return w;
}
}

static WINAPI HRESULT tt_GetRunningObjectTable(DWORD reserved, IRunningObjectTable **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (reserved) return E_UNEXPECTED;
    *out = &the_rot;
    return S_OK;
}

/* oleaut32's active objects: the running object table under "!{CLSID}" (in this file for the table's internals) */
static WINAPI HRESULT tt_RegisterActiveObject(tt::IUnknown *obj, const GUID *clsid, DWORD flags, DWORD *reg)
{
    if (!obj || !clsid || !reg) return E_INVALIDARG;
    *reg = 0;
    tt::IUnknown *u = nullptr;   /* the object's identity is registered, as Windows does */
    if (obj->QueryInterface(IID_IUnknown, (void **)&u) < 0 || !u) return E_NOINTERFACE;
    HRESULT hr = rot_register(flags & 1 /* ACTIVEOBJECT_WEAK */ ? 0 : 1, u, nullptr, active_name(*clsid), reg);
    u->Release();
    return hr == MK_S_MONIKERALREADYREGISTERED ? S_OK : hr;
}
static WINAPI HRESULT tt_RevokeActiveObject(DWORD reg, void *reserved)
{
    (void)reserved;
    return rot_revoke(reg);
}
static WINAPI HRESULT tt_GetActiveObject(const GUID *clsid, void *reserved, tt::IUnknown **out)
{
    (void)reserved;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!clsid) return E_INVALIDARG;
    WCHAR *n = active_name(*clsid);
    HRESULT hr = rot_get(nullptr, n, out);
    tt_heap_free(n);
    return hr;
}

/* ------------------------------------------------------------------ bind contexts */

namespace {
class StringEnum final : public tt::Com<StringEnum, IEnumString> {
    std::vector<WCHAR *> items_; size_t pos_ = 0;
public:
    StringEnum(const std::vector<WCHAR *> &v, size_t pos) : pos_(pos) { for (WCHAR *s : v) items_.push_back(tt_co_wcsdup(s)); }
    ~StringEnum() { for (WCHAR *s : items_) tt_heap_free(s); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumString }); }
    HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        ULONG k = 0;
        while (k < n && pos_ < items_.size()) out[k++] = tt_co_wcsdup(items_[pos_++]);
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override { size_t left = items_.size() - pos_; if (n > left) { pos_ = items_.size(); return S_FALSE; } pos_ += n; return S_OK; }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumString **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = new (std::nothrow) StringEnum(items_, pos_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
};

class BindCtx final : public tt::Com<BindCtx, IBindCtx> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IUnknown *> bound_;
    struct param { WCHAR *key; tt::IUnknown *obj; uint64_t id; int in_use = 0; bool revoked = false; };
    std::vector<param> params_;
    uint64_t next_param_id_ = 1;
    BIND_OPTS3 opts_ = {};
    long find_param(const WCHAR *k) { for (size_t i = 0; i < params_.size(); i++) if (!params_[i].revoked && !wcs_cmp(params_[i].key, k)) return (long)i; return -1; }
public:
    BindCtx()
    {
        opts_.cbStruct = sizeof opts_;
        opts_.grfMode = 2;                                  /* STGM_READWRITE */
        opts_.dwClassContext = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER | CLSCTX_REMOTE_SERVER;   /* CLSCTX_SERVER */
        opts_.locale = api<DWORD (WINAPI *)(void)>("kernel32", "GetThreadLocale")();
    }
    ~BindCtx()
    {
        ReleaseBoundObjects();
        for (param &p : params_) { tt_heap_free(p.key); p.obj->Release(); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IBindCtx }); }
    HRESULT WINAPI RegisterObjectBound(tt::IUnknown *obj) override
    {
        if (!obj) return E_INVALIDARG;
        obj->AddRef();
        pthread_mutex_lock(&lock_); bound_.push_back(obj); pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI RevokeObjectBound(tt::IUnknown *obj) override
    {
        if (!obj) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < bound_.size(); i++)
            if (bound_[i] == obj) { bound_.erase(bound_.begin() + (long)i); pthread_mutex_unlock(&lock_); obj->Release(); return S_OK; }
        pthread_mutex_unlock(&lock_);
        return MK_E_NOTBOUND;
    }
    HRESULT WINAPI ReleaseBoundObjects() override
    {
        pthread_mutex_lock(&lock_);
        std::vector<tt::IUnknown *> v; v.swap(bound_);
        pthread_mutex_unlock(&lock_);
        for (tt::IUnknown *o : v) o->Release();
        return S_OK;
    }
    HRESULT WINAPI SetBindOptions(BIND_OPTS3 *o) override
    {
        if (!o) return E_POINTER;
        if (o->cbStruct > sizeof opts_) return E_INVALIDARG;
        memcpy(&opts_, o, o->cbStruct);
        opts_.cbStruct = sizeof opts_;
        return S_OK;
    }
    HRESULT WINAPI GetBindOptions(BIND_OPTS3 *o) override
    {
        if (!o) return E_POINTER;
        DWORD n = o->cbStruct < sizeof opts_ ? o->cbStruct : (DWORD)sizeof opts_;
        if (n < 4) return E_INVALIDARG;
        memcpy(o, &opts_, n);
        o->cbStruct = n;
        return S_OK;
    }
    HRESULT WINAPI GetRunningObjectTable(IRunningObjectTable **out) override { return tt_GetRunningObjectTable(0, out); }
    HRESULT WINAPI RegisterObjectParam(WCHAR *key, tt::IUnknown *obj) override
    {
        if (!key || !obj) return E_INVALIDARG;
        obj->AddRef();
        pthread_mutex_lock(&lock_);
        long i = find_param(key);
        tt::IUnknown *old = nullptr;
        if (i >= 0) {
            if (params_[(size_t)i].in_use == 0) {
                old = params_[(size_t)i].obj;
                params_[(size_t)i].obj = obj;
            } else {
                params_[(size_t)i].revoked = true;
                params_.push_back({ tt_co_wcsdup(key), obj, next_param_id_++, 0, false });
            }
        } else {
            params_.push_back({ tt_co_wcsdup(key), obj, next_param_id_++, 0, false });
        }
        pthread_mutex_unlock(&lock_);
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI GetObjectParam(WCHAR *key, tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!key) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        long i = find_param(key);
        if (i < 0) { pthread_mutex_unlock(&lock_); return E_FAIL; }
        tt::IUnknown *obj = params_[(size_t)i].obj;
        uint64_t id = params_[(size_t)i].id;
        params_[(size_t)i].in_use++;
        pthread_mutex_unlock(&lock_);
        obj->AddRef();
        WCHAR *drop_key = nullptr;
        tt::IUnknown *drop_obj = nullptr;
        pthread_mutex_lock(&lock_);
        for (size_t j = 0; j < params_.size(); j++) {
            if (params_[j].id != id) continue;
            if (--params_[j].in_use == 0 && params_[j].revoked) {
                drop_key = params_[j].key;
                drop_obj = params_[j].obj;
                params_.erase(params_.begin() + (long)j);
            }
            break;
        }
        pthread_mutex_unlock(&lock_);
        if (drop_key) tt_heap_free(drop_key);
        if (drop_obj) drop_obj->Release();
        *out = obj;
        return S_OK;
    }
    HRESULT WINAPI EnumObjectParam(IEnumString **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        std::vector<WCHAR *> keys;
        pthread_mutex_lock(&lock_);
        for (param &p : params_) if (!p.revoked) keys.push_back(p.key);
        *out = new (std::nothrow) StringEnum(keys, 0);
        pthread_mutex_unlock(&lock_);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI RevokeObjectParam(WCHAR *key) override
    {
        if (!key) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        long i = find_param(key);
        if (i < 0) { pthread_mutex_unlock(&lock_); return E_FAIL; }
        WCHAR *drop_key = nullptr;
        tt::IUnknown *drop_obj = nullptr;
        params_[(size_t)i].revoked = true;
        if (params_[(size_t)i].in_use == 0) {
            drop_key = params_[(size_t)i].key;
            drop_obj = params_[(size_t)i].obj;
            params_.erase(params_.begin() + i);
        }
        pthread_mutex_unlock(&lock_);
        if (drop_key) tt_heap_free(drop_key);
        if (drop_obj) drop_obj->Release();
        return S_OK;
    }
private:
    static constexpr HRESULT MK_E_NOTBOUND = (HRESULT)0x800401E9;
};
}

static WINAPI HRESULT tt_CreateBindCtx(DWORD reserved, IBindCtx **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (reserved & ~1u) return E_INVALIDARG;   /* Windows 26100 takes 1 (oracle), not 0xdeadbeef (Wine's moniker tests) */
    *out = new (std::nothrow) BindCtx();
    return *out ? S_OK : E_OUTOFMEMORY;
}

TT_EXPORTS("oleaut32", com_active, TT_X(RegisterActiveObject), TT_X(RevokeActiveObject), TT_X(GetActiveObject))
TT_EXPORTS("ole32", com_runtime,
    TT_X(CoRegisterClassObject), TT_X(CoRevokeClassObject), TT_X(CoResumeClassObjects), TT_X(CoSuspendClassObjects),
    TT_X(CoGetClassObject), TT_X(CoCreateInstance), TT_X(CoCreateInstanceEx), TT_X(CoFreeUnusedLibraries),
    TT_X(CoFreeUnusedLibrariesEx), TT_X(CoFreeAllLibraries), TT_X(CoLockObjectExternal), TT_X(GetRunningObjectTable),
    TT_X(CreateBindCtx))

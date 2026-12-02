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
#include "titania.h"
#include "com.h"
#include "orpc.h"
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
struct FILETIME { DWORD dwLowDateTime, dwHighDateTime; };
static int wcs_cmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (int)*a - (int)*b; }
static HRESULT hresult_from_win32(DWORD e) { return e ? (HRESULT)((e & 0xFFFF) | 0x80070000u) : S_OK; }

namespace {
TT_GUID(IID_IBindCtx, 0x0000000e, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRunningObjectTable, 0x00000010, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumMoniker, 0x00000102, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumString, 0x00000101, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
}

/* interfaces Titania calls on objects from programs: named namespace (see CLAUDE.md) */
namespace ttcom {
struct IClassFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
struct IMoniker;
struct IBindCtx;
struct IEnumMoniker : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, IMoniker **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumMoniker **out) = 0;
};
struct IMoniker : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;                                     /* IPersist */
    virtual HRESULT WINAPI IsDirty() = 0;                                              /* IPersistStream */
    virtual HRESULT WINAPI Load(void *) = 0;
    virtual HRESULT WINAPI Save(void *, BOOL) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *) = 0;
    virtual HRESULT WINAPI BindToObject(IBindCtx *, IMoniker *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(IBindCtx *, IMoniker *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **) = 0;
    virtual HRESULT WINAPI ComposeWith(IMoniker *, BOOL, IMoniker **) = 0;
    virtual HRESULT WINAPI Enum(BOOL, IEnumMoniker **) = 0;
    virtual HRESULT WINAPI IsEqual(IMoniker *other) = 0;
    virtual HRESULT WINAPI Hash(DWORD *) = 0;
    virtual HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) = 0;
    virtual HRESULT WINAPI Inverse(IMoniker **) = 0;
    virtual HRESULT WINAPI CommonPrefixWith(IMoniker *, IMoniker **) = 0;
    virtual HRESULT WINAPI RelativePathTo(IMoniker *, IMoniker **) = 0;
    virtual HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **) = 0;
    /* ParseDisplayName, IsSystemMoniker follow; Titania does not call them */
};
struct BIND_OPTS3 {
    DWORD cbStruct, grfFlags, grfMode, dwTickCountDeadline;                             /* BIND_OPTS */
    DWORD dwTrackFlags, dwClassContext; DWORD locale; void *pServerInfo;               /* BIND_OPTS2 */
    HWND hwnd;                                                                         /* BIND_OPTS3 */
};
struct IRunningObjectTable : tt::IUnknown {
    virtual HRESULT WINAPI Register(DWORD flags, tt::IUnknown *obj, IMoniker *name, DWORD *cookie) = 0;
    virtual HRESULT WINAPI Revoke(DWORD cookie) = 0;
    virtual HRESULT WINAPI IsRunning(IMoniker *name) = 0;
    virtual HRESULT WINAPI GetObject(IMoniker *name, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI NoteChangeTime(DWORD cookie, FILETIME *t) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(IMoniker *name, FILETIME *t) = 0;
    virtual HRESULT WINAPI EnumRunning(IEnumMoniker **out) = 0;
};
struct IEnumString : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString **out) = 0;
};
struct IBindCtx : tt::IUnknown {
    virtual HRESULT WINAPI RegisterObjectBound(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI RevokeObjectBound(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI ReleaseBoundObjects() = 0;
    virtual HRESULT WINAPI SetBindOptions(BIND_OPTS3 *opts) = 0;
    virtual HRESULT WINAPI GetBindOptions(BIND_OPTS3 *opts) = 0;
    virtual HRESULT WINAPI GetRunningObjectTable(IRunningObjectTable **out) = 0;
    virtual HRESULT WINAPI RegisterObjectParam(WCHAR *key, tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI GetObjectParam(WCHAR *key, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI EnumObjectParam(IEnumString **out) = 0;
    virtual HRESULT WINAPI RevokeObjectParam(WCHAR *key) = 0;
};
}
using namespace ttcom;

/* ------------------------------------------------------------------ registered class objects */

namespace {
struct reg_class { GUID clsid; tt::IUnknown *obj; DWORD ctx, flags, cookie; long apt; bool used; };
pthread_mutex_t classes_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<reg_class> classes;
DWORD next_cookie;
bool local_suspended;                                       /* CoSuspendClassObjects */

/* a registered class object visible to apartment `apt` for `ctx`, referenced; classes_lock held */
tt::IUnknown *find_registered_locked(const GUID &clsid, DWORD ctx, long apt)
{
    for (reg_class &c : classes) {
        if (!(c.clsid == clsid) || !(c.ctx & ctx) || (c.flags & REGCLS_SUSPENDED) || c.used) continue;
        bool local = (c.ctx & ctx & CLSCTX_LOCAL_SERVER) && !local_suspended;
        if (c.apt != apt && !local) continue;               /* in-process activation stays in the apartment */
        if (local && c.flags == REGCLS_SINGLEUSE && !(c.ctx & ctx & CLSCTX_INPROC_SERVER)) c.used = true;
        c.obj->AddRef();
        return c.obj;
    }
    return nullptr;
}
/* whether another live local-server registration of clsid remains; classes_lock held */
bool local_registered_locked(const GUID &clsid)
{
    for (reg_class &c : classes)
        if (c.clsid == clsid && (c.ctx & CLSCTX_LOCAL_SERVER) && !(c.flags & REGCLS_SUSPENDED) && !c.used) return true;
    return false;
}
}

/* a class object for another process's CLSCTX_LOCAL_SERVER activation (src/orpc.cpp): the registering
 * apartment in *apt; a REGCLS_SINGLEUSE registration serves once and is unpublished */
tt::IUnknown *tt_com_remote_class(const GUID &clsid, const GUID &iid, long *apt, HRESULT *hr)
{
    (void)iid;
    pthread_mutex_lock(&classes_lock);
    tt::IUnknown *obj = nullptr;
    bool unpublish = false;
    if (!local_suspended)
        for (reg_class &c : classes) {
            if (!(c.clsid == clsid) || !(c.ctx & CLSCTX_LOCAL_SERVER) || (c.flags & REGCLS_SUSPENDED) || c.used) continue;
            if (c.flags == REGCLS_SINGLEUSE) c.used = true;
            obj = c.obj; obj->AddRef(); *apt = c.apt;
            unpublish = !local_registered_locked(clsid);
            break;
        }
    pthread_mutex_unlock(&classes_lock);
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
        if (classes[i].apt == apt) {
            drop.push_back(classes[i].obj);
            GUID g = classes[i].clsid;
            bool local = classes[i].ctx & CLSCTX_LOCAL_SERVER;
            classes.erase(classes.begin() + (long)i);
            if (local && !local_registered_locked(g)) unpublish.push_back(g);
        } else i++;
    pthread_mutex_unlock(&classes_lock);
    for (const GUID &g : unpublish) orpc::publish_class(g, false);
    orpc::apartment_ended(apt);
    for (tt::IUnknown *o : drop) o->Release();             /* outside the lock: Release may re-enter COM */
}

static WINAPI HRESULT tt_CoRegisterClassObject(const GUID *clsid, tt::IUnknown *obj, DWORD ctx, DWORD flags, DWORD *cookie)
{
    if (!cookie || !obj || !clsid) return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;
    *cookie = 0;
    if (flags & REGCLS_MULTIPLEUSE) ctx |= CLSCTX_INPROC_SERVER;   /* MULTIPLEUSE implies in-process use */
    pthread_mutex_lock(&classes_lock);
    for (reg_class &c : classes)
        if (c.clsid == *clsid && c.apt == apt && (c.ctx & ctx)) { pthread_mutex_unlock(&classes_lock); return CO_E_OBJISREG; }
    DWORD k = ++next_cookie;
    if (!k) k = ++next_cookie;
    obj->AddRef();
    classes.push_back({ *clsid, obj, ctx, flags, k, apt, false });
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
        if (classes[i].cookie != cookie) continue;
        if (classes[i].apt != apt) { pthread_mutex_unlock(&classes_lock); return RPC_E_WRONG_THREAD; }
        tt::IUnknown *o = classes[i].obj;
        GUID g = classes[i].clsid;
        bool local = classes[i].ctx & CLSCTX_LOCAL_SERVER;
        classes.erase(classes.begin() + (long)i);
        bool unpublish = local && !local_registered_locked(g);
        pthread_mutex_unlock(&classes_lock);
        if (unpublish) orpc::publish_class(g, false);
        o->Release();
        return S_OK;
    }
    pthread_mutex_unlock(&classes_lock);
    return E_INVALIDARG;
}
static WINAPI HRESULT tt_CoResumeClassObjects(void)
{
    std::vector<GUID> pub;
    pthread_mutex_lock(&classes_lock);
    for (reg_class &c : classes) {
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
    for (reg_class &c : classes) if (c.ctx & CLSCTX_LOCAL_SERVER) pub.push_back(c.clsid);
    pthread_mutex_unlock(&classes_lock);
    for (const GUID &g : pub) orpc::publish_class(g, false);
    return S_OK;
}

/* ------------------------------------------------------------------ in-process servers from the registry */

namespace {
struct server_dll { HMODULE mod; };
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
/* the default value of Software\Classes\CLSID\{clsid}\<sub>, per-user registrations first */
bool class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes)
{
    static reggetvalue_t rgv;
    if (!rgv) rgv = api<reggetvalue_t>("advapi32", "RegGetValueW");
    WCHAR key[160];
    guid_key(clsid, key, "Software\\Classes\\CLSID\\", sub);
    const HKEY roots[2] = { (HKEY)(ULONG_PTR)0x80000001 /* HKCU */, (HKEY)(ULONG_PTR)0x80000002 /* HKLM */ };
    for (HKEY r : roots) {
        DWORD n = bytes;
        if (!rgv(r, key, nullptr, 0x2 /* RRF_RT_REG_SZ: REG_EXPAND_SZ comes back expanded */, nullptr, out, &n) && out[0]) return true;
    }
    return false;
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
HRESULT inproc_from_registry(const GUID &clsid, DWORD ctx, const GUID &iid, void **out)
{
    WCHAR path[1024];
    bool found = ((ctx & CLSCTX_INPROC_SERVER) && class_value(clsid, "\\InprocServer32", path, sizeof path)) ||
                 ((ctx & CLSCTX_INPROC_HANDLER) && class_value(clsid, "\\InprocHandler32", path, sizeof path));
    if (!found) {
        if (ctx & CLSCTX_LOCAL_SERVER) {
            HRESULT hr = orpc::local_class_object(clsid, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) return hr;
        }
        TT_TRACE("COM: {%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x} is not registered (context %#x)\n", clsid.d1, clsid.d2, clsid.d3,
                 clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3], clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7], (unsigned)ctx);
        return REGDB_E_CLASSNOTREG;
    }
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
    pthread_mutex_lock(&servers_lock);
    bool known = false;
    for (server_dll &s : servers) known |= s.mod == m;
    if (!known) servers.push_back({ m });
    else api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(m);   /* one reference per server is enough */
    pthread_mutex_unlock(&servers_lock);
    return dgco(clsid, iid, out);
}
}

HRESULT tt_co_get_class_object(const GUID &clsid_in, DWORD ctx, const GUID &iid, void **out)
{
    *out = nullptr;
    long apt = tt_com_apartment();
    pthread_mutex_lock(&classes_lock);
    tt::IUnknown *reg = classes.empty() ? nullptr : find_registered_locked(clsid_in, ctx, apt);
    pthread_mutex_unlock(&classes_lock);
    if (reg) { HRESULT hr = reg->QueryInterface(iid, out); reg->Release(); return hr; }
    if (ctx & (CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER)) {
        /* a class of a Microsoft redistributable (src/redist.cpp: MSXML 4.0): its installed server, as on
         * Windows, before Titania's builtin of the class, which stays the fallback (also when the registered
         * DLL does not load); not registered: the redistributable is installed in the background. The builtin,
         * once it served the process, keeps serving it (tt_redist_class). */
        char lname[40];
        snprintf(lname, sizeof lname, "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", clsid_in.d1, clsid_in.d2, clsid_in.d3,
                 clsid_in.d4[0], clsid_in.d4[1], clsid_in.d4[2], clsid_in.d4[3], clsid_in.d4[4], clsid_in.d4[5], clsid_in.d4[6], clsid_in.d4[7]);
        if (tt_redist_class(lname, REDIST_CLASS_QUERY, 0)) {
            HRESULT hr = inproc_from_registry(clsid_in, ctx, iid, out);
            if (hr >= 0) return hr;
            *out = nullptr;
            HRESULT hb = tt_com_builtin_class_object(clsid_in, iid, out);
            bool builtin = hb != REGDB_E_CLASSNOTREG;
            if (hr == REGDB_E_CLASSNOTREG) tt_redist_class(lname, REDIST_CLASS_MISSING, builtin);
            else {
                TT_TRACE("COM: the registered server of %s did not load (%#x)\n", lname, (unsigned)hr);
                if (builtin) tt_redist_class(lname, REDIST_CLASS_BUILTIN, 1);
            }
            if (builtin) return hb;
        } else {
            HRESULT hr = tt_com_builtin_class_object(clsid_in, iid, out);
            if (hr != REGDB_E_CLASSNOTREG) {
                if (hr >= 0) tt_redist_class(lname, REDIST_CLASS_BUILTIN, 1);   /* an entry's class: the builtin from now on */
                return hr;
            }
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
    return tt_co_get_class_object(*clsid, ctx, *iid, out);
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
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (outer && !(*iid == IID_IUnknown)) return CLASS_E_NOAGGREGATION;   /* an aggregate hands out its IUnknown */
    return create_instance(*clsid, outer, ctx, *iid, out);
}
struct MULTI_QI { const GUID *iid; void *itf; HRESULT hr; };
static WINAPI HRESULT tt_CoCreateInstanceEx(const GUID *clsid, tt::IUnknown *outer, DWORD ctx, void *server, DWORD n, MULTI_QI *r)
{
    (void)server;
    if (!n || !r || !clsid) return E_INVALIDARG;
    for (DWORD i = 0; i < n; i++) { r[i].itf = nullptr; r[i].hr = E_NOINTERFACE; }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = create_instance(*clsid, outer, ctx, IID_IUnknown, (void **)&obj);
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
    std::vector<HMODULE> unload;
    pthread_mutex_lock(&servers_lock);
    for (size_t i = 0; i < servers.size();) {
        dcun_t can = (dcun_t)api<void *(WINAPI *)(HMODULE, const char *)>("kernel32", "GetProcAddress")(servers[i].mod, "DllCanUnloadNow");
        if (can && can() == S_OK) { unload.push_back(servers[i].mod); servers.erase(servers.begin() + (long)i); } else i++;
    }
    pthread_mutex_unlock(&servers_lock);
    for (HMODULE m : unload) api<BOOL (WINAPI *)(HMODULE)>("kernel32", "FreeLibrary")(m);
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
struct rot_entry { DWORD cookie; tt::IUnknown *obj; IMoniker *name; FILETIME changed; WCHAR *display; std::string file; orpc::ObjRef ref; };
pthread_mutex_t rot_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<rot_entry> rot;
DWORD rot_next;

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
    HRESULT WINAPI Clone(IEnumMoniker **out) override { if (!out) return E_INVALIDARG; *out = new MonikerEnum(items_, pos_); return S_OK; }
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
/* finds a registered name equal to `name` (or with display name `display`); rot_lock held. IsEqual runs on
 * program code: the entry stays referenced while it is compared. */
long rot_find_locked(IMoniker *name, const WCHAR *display)
{
    for (size_t i = 0; i < rot.size(); i++) {
        if (name && rot[i].name && (rot[i].name == name || rot[i].name->IsEqual(name) == S_OK)) return (long)i;
        if (display && rot[i].display && !wcs_cmp(rot[i].display, display)) return (long)i;
    }
    return -1;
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
    pthread_mutex_lock(&rot_lock);
    bool dup = rot_find_locked(name, display) >= 0;
    DWORD k = ++rot_next; if (!k) k = ++rot_next;
    obj->AddRef(); if (name) name->AddRef();
    rot_entry e = { k, obj, name, {}, display, {}, {} };
    now_filetime(&e.changed);
    rot.push_back(e);
    pthread_mutex_unlock(&rot_lock);
    if (!dup) {
        bool other = false;
        rot_remote(display, true, &other);
        dup = other;
    }
    /* published outside the lock (exporting may start the COM server thread) */
    pthread_mutex_lock(&rot_lock);
    for (rot_entry &x : rot) if (x.cookie == k) { rot_entry copy = x; pthread_mutex_unlock(&rot_lock); rot_publish(copy);
        pthread_mutex_lock(&rot_lock); for (rot_entry &y : rot) if (y.cookie == k) { y.file = copy.file; y.ref = copy.ref; } break; }
    pthread_mutex_unlock(&rot_lock);
    *cookie = k;
    return dup ? MK_S_MONIKERALREADYREGISTERED : S_OK;
}
HRESULT rot_revoke(DWORD cookie)
{
    pthread_mutex_lock(&rot_lock);
    for (size_t i = 0; i < rot.size(); i++)
        if (rot[i].cookie == cookie) {
            rot_entry e = rot[i];
            rot.erase(rot.begin() + (long)i);
            pthread_mutex_unlock(&rot_lock);
            rot_unpublish(e);
            e.obj->Release(); if (e.name) e.name->Release();
            tt_heap_free(e.display);
            return S_OK;
        }
    pthread_mutex_unlock(&rot_lock);
    return E_INVALIDARG;
}
HRESULT rot_get(IMoniker *name, const WCHAR *display, tt::IUnknown **out)
{
    pthread_mutex_lock(&rot_lock);
    long i = rot_find_locked(name, display);
    if (i >= 0) { *out = rot[(size_t)i].obj; (*out)->AddRef(); }
    pthread_mutex_unlock(&rot_lock);
    if (i >= 0) return S_OK;
    bool found;
    *out = rot_remote(display, false, &found);
    return *out ? S_OK : MK_E_UNAVAILABLE;
}

class RunningObjectTable final : public IRunningObjectTable {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IRunningObjectTable) { *out = this; return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }            /* process-wide singleton */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI Register(DWORD flags, tt::IUnknown *obj, IMoniker *name, DWORD *cookie) override
    {
        if (!obj || !name || !cookie) return E_INVALIDARG;
        return rot_register(flags, obj, name, display_of(name), cookie);
    }
    HRESULT WINAPI Revoke(DWORD cookie) override { return rot_revoke(cookie); }
    HRESULT WINAPI IsRunning(IMoniker *name) override
    {
        if (!name) return E_INVALIDARG;
        pthread_mutex_lock(&rot_lock);
        long i = rot_find_locked(name, nullptr);
        pthread_mutex_unlock(&rot_lock);
        if (i >= 0) return S_OK;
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
        pthread_mutex_lock(&rot_lock);
        long i = rot_find_locked(name, nullptr);
        if (i >= 0) { *out = rot[(size_t)i].obj; (*out)->AddRef(); }
        pthread_mutex_unlock(&rot_lock);
        if (i >= 0) return S_OK;
        WCHAR *d = display_of(name);
        HRESULT hr = rot_get(nullptr, d, out);
        tt_heap_free(d);
        return hr;
    }
    HRESULT WINAPI NoteChangeTime(DWORD cookie, FILETIME *t) override
    {
        if (!t) return E_INVALIDARG;
        pthread_mutex_lock(&rot_lock);
        for (rot_entry &e : rot) if (e.cookie == cookie) { e.changed = *t; pthread_mutex_unlock(&rot_lock); return S_OK; }
        pthread_mutex_unlock(&rot_lock);
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetTimeOfLastChange(IMoniker *name, FILETIME *t) override
    {
        if (!name || !t) return E_INVALIDARG;
        pthread_mutex_lock(&rot_lock);
        long i = rot_find_locked(name, nullptr);
        if (i >= 0) *t = rot[(size_t)i].changed;
        pthread_mutex_unlock(&rot_lock);
        return i >= 0 ? S_OK : MK_E_UNAVAILABLE;
    }
    HRESULT WINAPI EnumRunning(IEnumMoniker **out) override
    {
        if (!out) return E_INVALIDARG;
        std::vector<IMoniker *> names;
        pthread_mutex_lock(&rot_lock);
        for (rot_entry &e : rot) if (e.name) names.push_back(e.name);
        *out = new MonikerEnum(names);                      /* references the names before the lock drops */
        pthread_mutex_unlock(&rot_lock);
        return S_OK;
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
    HRESULT WINAPI Clone(IEnumString **out) override { if (!out) return E_INVALIDARG; *out = new StringEnum(items_, pos_); return S_OK; }
};

class BindCtx final : public tt::Com<BindCtx, IBindCtx> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::IUnknown *> bound_;
    struct param { WCHAR *key; tt::IUnknown *obj; };
    std::vector<param> params_;
    BIND_OPTS3 opts_ = {};
    long find_param(const WCHAR *k) { for (size_t i = 0; i < params_.size(); i++) if (!wcs_cmp(params_[i].key, k)) return (long)i; return -1; }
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
        if (i >= 0) { old = params_[(size_t)i].obj; params_[(size_t)i].obj = obj; }
        else params_.push_back({ tt_co_wcsdup(key), obj });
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
        if (i >= 0) { *out = params_[(size_t)i].obj; (*out)->AddRef(); }
        pthread_mutex_unlock(&lock_);
        return i >= 0 ? S_OK : E_FAIL;
    }
    HRESULT WINAPI EnumObjectParam(IEnumString **out) override
    {
        if (!out) return E_POINTER;
        std::vector<WCHAR *> keys;
        pthread_mutex_lock(&lock_);
        for (param &p : params_) keys.push_back(p.key);
        *out = new StringEnum(keys, 0);
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI RevokeObjectParam(WCHAR *key) override
    {
        if (!key) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        long i = find_param(key);
        if (i < 0) { pthread_mutex_unlock(&lock_); return E_FAIL; }
        param p = params_[(size_t)i];
        params_.erase(params_.begin() + i);
        pthread_mutex_unlock(&lock_);
        tt_heap_free(p.key); p.obj->Release();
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
    if (reserved) return E_INVALIDARG;
    *out = new BindCtx();
    return S_OK;
}

TT_EXPORTS("oleaut32", com_active, TT_X(RegisterActiveObject), TT_X(RevokeActiveObject), TT_X(GetActiveObject))
TT_EXPORTS("ole32", com_runtime,
    TT_X(CoRegisterClassObject), TT_X(CoRevokeClassObject), TT_X(CoResumeClassObjects), TT_X(CoSuspendClassObjects),
    TT_X(CoGetClassObject), TT_X(CoCreateInstance), TT_X(CoCreateInstanceEx), TT_X(CoFreeUnusedLibraries),
    TT_X(CoFreeUnusedLibrariesEx), TT_X(CoFreeAllLibraries), TT_X(CoLockObjectExternal), TT_X(GetRunningObjectTable),
    TT_X(CreateBindCtx))

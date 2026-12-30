/*
 * Builtin Windows Script Host executables: wscript.exe (GUI) and cscript.exe (CUI).
 * Runs JScript and VBScript files via Titania's IActiveScript engines with full WScript/WSH host object.
 * COM interfaces are placed in named namespace cli_wsh (never anonymous namespace: GCC IPA devirtualization).
 */
#include "cli_internal.h"
#include "com.h"
#include "oaidl.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <atomic>
#include <new>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_set>

namespace cli_wsh {

using cli::ws;
using cli::W;
using cli::ieq;
using cli::istarts;
using cli::upper;
using cli::num;
using cli::out;
using cli::err;

CLI_API(ole32, CoInitializeEx, HRESULT, (void *, DWORD))
CLI_API(ole32, CoUninitialize, void, (void))
CLI_API(ole32, CoCreateInstance, HRESULT, (const GUID *, IUnknown *, DWORD, const GUID *, void **))
CLI_API(ole32, CLSIDFromProgID, HRESULT, (const WCHAR *, GUID *))
CLI_API(oleaut32, VariantChangeType, HRESULT, (VARIANT *, const VARIANT *, USHORT, VARTYPE))
CLI_API(kernel32, Sleep, void, (DWORD))
CLI_API(kernel32, ExitProcess, void, (UINT))
CLI_API(kernel32, CreateThread, HANDLE, (void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *))
CLI_API(kernel32, CreateEventW, HANDLE, (void *, BOOL, BOOL, const WCHAR *))
CLI_API(kernel32, SetEvent, BOOL, (HANDLE))
CLI_API(kernel32, GetTickCount64, uint64_t, (void))

static const GUID IID_IDispatch_         = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID CLSID_VBScript_        = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID CLSID_JScript_         = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID IID_IActiveScript_     = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID IID_IActiveScriptSite_ = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID IID_IActiveScriptErr_  = { 0xEAE1BA61, 0xA4ED, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#if TT_64
static const GUID IID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID IID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

struct WshActiveScriptSite : IUnknown {
    virtual HRESULT WINAPI GetLCID(LCID *) = 0;
    virtual HRESULT WINAPI GetItemInfo(const WCHAR *, DWORD, IUnknown **, ITypeInfo **) = 0;
    virtual HRESULT WINAPI GetDocVersionString(BSTR *) = 0;
    virtual HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) = 0;
    virtual HRESULT WINAPI OnStateChange(LONG) = 0;
    virtual HRESULT WINAPI OnScriptError(IUnknown *) = 0;
    virtual HRESULT WINAPI OnEnterScript() = 0;
    virtual HRESULT WINAPI OnLeaveScript() = 0;
};

struct WshActiveScript : IUnknown {
    virtual HRESULT WINAPI SetScriptSite(WshActiveScriptSite *) = 0;
    virtual HRESULT WINAPI GetScriptSite(const GUID &, void **) = 0;
    virtual HRESULT WINAPI SetScriptState(LONG) = 0;
    virtual HRESULT WINAPI GetScriptState(LONG *) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI AddNamedItem(const WCHAR *, DWORD) = 0;
    virtual HRESULT WINAPI AddTypeLib(const GUID &, DWORD, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI GetScriptDispatch(const WCHAR *, IDispatch **) = 0;
    virtual HRESULT WINAPI GetCurrentScriptThreadID(DWORD *) = 0;
    virtual HRESULT WINAPI GetScriptThreadID(DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI GetScriptThreadState(DWORD, LONG *) = 0;
    virtual HRESULT WINAPI InterruptScriptThread(DWORD, const EXCEPINFO *, DWORD) = 0;
    virtual HRESULT WINAPI Clone(WshActiveScript **) = 0;
};

struct WshActiveScriptParse : IUnknown {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI AddScriptlet(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                        const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *) = 0;
    virtual HRESULT WINAPI ParseScriptText(const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *,
                                           DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *) = 0;
};

struct WshActiveScriptError : IUnknown {
    virtual HRESULT WINAPI GetExceptionInfo(EXCEPINFO *) = 0;
    virtual HRESULT WINAPI GetSourcePosition(DWORD *, ULONG *, LONG *) = 0;
    virtual HRESULT WINAPI GetSourceLineText(BSTR *) = 0;
};

static bool read_guest_bstr(const WCHAR *s, ws &out_s)
{
    return tt_peek_guest_wstr(s, out_s, true);
}

struct WshDispEntry { const char16_t *name; DISPID id; };

static HRESULT wsh_get_type_info_count(UINT *pct)
{
    if (!pct) return E_POINTER;
    UINT z = 0;
    return tt_probe_poke_copy(pct, &z, sizeof z) ? S_OK : E_POINTER;
}

static HRESULT wsh_get_type_info(ITypeInfo **pp)
{
    if (pp && !tt_probe_out_ptr(reinterpret_cast<void **>(pp))) return E_POINTER;
    return E_NOTIMPL;
}

static HRESULT wsh_get_ids(const WshDispEntry *map, size_t map_n, WCHAR **names, UINT cNames, DISPID *ids)
{
    if (!names || !ids || !cNames) return E_INVALIDARG;
    if (!tt_probe_read_array(names, cNames, sizeof(*names)) ||
        !tt_probe_write_array(ids, cNames, sizeof(*ids)))
        return E_POINTER;
    WCHAR *first = nullptr;
    if (!tt_probe_peek_copy(&first, names, sizeof(first))) return E_POINTER;
    if (!first) return E_INVALIDARG;
    for (UINT i = 0; i < cNames; i++) {
        DISPID unk = -1;
        if (!tt_probe_poke_copy(ids + i, &unk, sizeof(unk))) return E_POINTER;
    }
    ws n;
    bool oom = false;
    if (!tt_peek_guest_wstr(first, n, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    for (size_t i = 0; i < map_n; i++) {
        if (ieq(n, map[i].name)) {
            if (!tt_probe_poke_copy(ids, &map[i].id, sizeof(DISPID))) return E_POINTER;
            return cNames == 1 ? S_OK : DISP_E_UNKNOWNNAME;
        }
    }
    return DISP_E_UNKNOWNNAME;
}

static bool unwrap_wsh_var(const VARIANT *src, VARIANT &out)
{
    tt_VariantInit(&out);
    VARIANT cur;
    if (!src || !tt_probe_peek_copy(&cur, src, sizeof(VARIANT))) return false;
    const void *seen_sbo[16];
    size_t seen_n = 0;
    seen_sbo[seen_n++] = src;
    std::unordered_set<const void *> seen_heap;
    while (cur.vt == (VT_VARIANT | VT_BYREF)) {
        const void *next = cur.pvarVal;
        if (!next) return false;
        if (seen_heap.empty()) {
            for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == next) return false;
            if (seen_n < 16) {
                seen_sbo[seen_n++] = next;
            } else {
                for (size_t i = 0; i < seen_n; i++) {
                    if (!tt::try_hash_insert_probe(seen_heap)) return false;
                    seen_heap.insert(seen_sbo[i]);
                }
                if (!tt::try_hash_insert_probe(seen_heap)) return false;
                seen_heap.insert(next);
            }
        } else {
            if (seen_heap.find(next) != seen_heap.end()) return false;
            if (!tt::try_hash_insert_probe(seen_heap)) return false;
            seen_heap.insert(next);
        }
        VARIANT inner;
        if (!tt_probe_peek_copy(&inner, next, sizeof(VARIANT))) return false;
        cur = inner;
    }
    if (!(cur.vt & VT_BYREF)) {
        out = cur;
        return true;
    }
    if (!cur.byref) return false;
    VARTYPE base = (VARTYPE)(cur.vt & ~VT_BYREF);
    if (base & VT_ARRAY) {
        SAFEARRAY *psa = nullptr;
        if (!tt_probe_peek_copy(&psa, cur.byref, sizeof(psa))) return false;
        out.vt = base;
        out.parray = psa;
        return true;
    }
    switch (base) {
    case VT_I1: case VT_UI1:
        if (!tt_probe_peek_copy(&out.bVal, cur.byref, 1)) return false;
        out.vt = base; return true;
    case VT_I2: case VT_UI2: case VT_BOOL:
        if (!tt_probe_peek_copy(&out.iVal, cur.byref, 2)) return false;
        out.vt = base; return true;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        if (!tt_probe_peek_copy(&out.lVal, cur.byref, 4)) return false;
        out.vt = base; return true;
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY:
        if (!tt_probe_peek_copy(&out.llVal, cur.byref, 8)) return false;
        out.vt = base; return true;
    case VT_DECIMAL:
        if (!tt_probe_peek_copy(&out.decVal, cur.byref, sizeof(DECIMAL_))) return false;
        out.vt = VT_DECIMAL; return true;
    case VT_BSTR:
        if (!tt_probe_peek_copy(&out.bstrVal, cur.byref, sizeof(BSTR))) return false;
        out.vt = VT_BSTR; return true;
    case VT_UNKNOWN: case VT_DISPATCH:
        if (!tt_probe_peek_copy(&out.punkVal, cur.byref, sizeof(void *))) return false;
        out.vt = base; return true;
    default:
        return false;
    }
}

static HRESULT wsh_validate_invoke(DISPPARAMS *dp_in, DISPPARAMS &dp_snap, VARIANT *res)
{
    if (res && !tt_probe_write_obj(res)) return E_POINTER;
    dp_snap = {};
    if (dp_in) {
        if (!tt_probe_peek_copy(&dp_snap, dp_in, sizeof(DISPPARAMS))) return E_POINTER;
        if (dp_snap.cNamedArgs > dp_snap.cArgs) return E_INVALIDARG;
        if (dp_snap.cArgs > 0 && !tt_probe_read_array(dp_snap.rgvarg, dp_snap.cArgs, sizeof(VARIANT)))
            return E_POINTER;
        if (dp_snap.cNamedArgs > 0 && !tt_probe_read_array(dp_snap.rgdispidNamedArgs, dp_snap.cNamedArgs, sizeof(DISPID)))
            return E_POINTER;
    }
    return S_OK;
}

static bool var_to_ws(const VARIANT *pv, ws &out_s)
{
    VARIANT v;
    if (!unwrap_wsh_var(pv, v)) return false;
    if (v.vt == VT_BSTR) return read_guest_bstr(v.bstrVal, out_s);
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) { out_s.clear(); return true; }
    VARIANT tmp; tt_VariantInit(&tmp);
    if (VariantChangeType_() && VariantChangeType_()(&tmp, &v, 0, VT_BSTR) >= 0) {
        bool ok = read_guest_bstr(tmp.bstrVal, out_s);
        tt_VariantClear(&tmp);
        return ok;
    }
    return false;
}

static bool var_to_i4(const VARIANT *pv, LONG &out_v)
{
    VARIANT v;
    if (!unwrap_wsh_var(pv, v)) return false;
    if (v.vt == VT_I4) { out_v = v.lVal; return true; }
    if (v.vt == VT_I2) { out_v = v.iVal; return true; }
    if (v.vt == VT_BSTR && v.bstrVal) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(v.bstrVal, SIZE_MAX, &n)) return false;
    }
    VARIANT tmp; tt_VariantInit(&tmp);
    if (VariantChangeType_() && VariantChangeType_()(&tmp, &v, 0, VT_I4) >= 0) {
        out_v = tmp.lVal;
        tt_VariantClear(&tmp);
        return true;
    }
    return false;
}

static bool var_to_bool(const VARIANT *pv, bool &out_b)
{
    VARIANT v;
    if (!unwrap_wsh_var(pv, v)) return false;
    if (v.vt == VT_BOOL) { out_b = (v.boolVal != 0); return true; }
    if (v.vt == VT_BSTR && v.bstrVal) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(v.bstrVal, SIZE_MAX, &n)) return false;
    }
    VARIANT tmp; tt_VariantInit(&tmp);
    if (VariantChangeType_() && VariantChangeType_()(&tmp, &v, 0, VT_BOOL) >= 0) {
        out_b = (tmp.boolVal != 0);
        tt_VariantClear(&tmp);
        return true;
    }
    return false;
}

/* TextStream for WScript.StdIn / StdOut / StdErr */
struct WshTextStream : IDispatch {
    std::atomic<LONG> refs{1};
    HANDLE h;
    bool is_in;
    bool eof = false;
    WshTextStream(HANDLE handle, bool input) : h(handle), is_in(input) {}
    virtual ~WshTextStream() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == IID_IDispatch_) { *ppv = static_cast<IDispatch *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { return wsh_get_type_info_count(pct); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **pp) override { return wsh_get_type_info(pp); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override {
        static constexpr WshDispEntry map[] = {
            { u"Write", 1 }, { u"WriteLine", 2 }, { u"WriteBlankLines", 3 },
            { u"ReadLine", 4 }, { u"ReadAll", 5 }, { u"AtEndOfStream", 6 }, { u"Close", 7 },
        };
        return wsh_get_ids(map, sizeof(map) / sizeof(map[0]), names, cNames, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override {
        DISPPARAMS snap;
        HRESULT vhr = wsh_validate_invoke(dp, snap, res);
        if (vhr < 0) return vhr;
        UINT argc = snap.cArgs;
        constexpr HRESULT E_BADFILEMODE = (HRESULT)0x800A0036u;
        auto bytes_to_bstr = [](const std::string &raw) -> BSTR {
            if (raw.empty() || raw.size() > (size_t)0x7FFFFFFF) return tt_SysAllocStringLen(nullptr, 0);
            UINT cp = cli::GetConsoleCP_()();
            int n = cli::MultiByteToWideChar_()(cp, 0, raw.data(), (int)raw.size(), nullptr, 0);
            if (n <= 0) return tt_SysAllocStringLen(nullptr, 0);
            BSTR b = tt_alloc_bstr(nullptr, (size_t)n);
            if (b) cli::MultiByteToWideChar_()(cp, 0, raw.data(), (int)raw.size(), b, n);
            return b;
        };
        switch (id) {
        case 1: case 2: {
            if (is_in) return E_BADFILEMODE;
            ws s;
            if (argc >= 1 && !var_to_ws(&snap.rgvarg[0], s)) return DISP_E_TYPEMISMATCH;
            if (id == 2) s += u"\n";
            cli::write_to(h, s);
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        }
        case 3: {
            if (is_in) return E_BADFILEMODE;
            LONG n = 1;
            if (argc >= 1 && !var_to_i4(&snap.rgvarg[0], n)) return DISP_E_TYPEMISMATCH;
            for (LONG i = 0; i < n; i++) cli::write_to(h, u"\n");
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        }
        case 4: {
            if (!is_in) return E_BADFILEMODE;
            std::string line;
            char c = 0; DWORD nr = 0;
            while (cli::ReadFile_()(h, &c, 1, &nr, nullptr) && nr == 1) {
                if (c == '\n') break;
                if (c != '\r') line.push_back(c);
            }
            if (nr == 0) eof = true;
            if (res) { res->vt = VT_BSTR; res->bstrVal = bytes_to_bstr(line); }
            return S_OK;
        }
        case 5: {
            if (!is_in) return E_BADFILEMODE;
            std::string all;
            char buf[1024]; DWORD nr = 0;
            while (cli::ReadFile_()(h, buf, sizeof buf, &nr, nullptr) && nr > 0) all.append(buf, nr);
            eof = true;
            if (res) { res->vt = VT_BSTR; res->bstrVal = bytes_to_bstr(all); }
            return S_OK;
        }
        case 6:
            if (!is_in) return E_BADFILEMODE;
            if (res) { res->vt = VT_BOOL; res->boolVal = eof ? (VARIANT_BOOL)-1 : 0; }
            return S_OK;
        case 7:
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
};

/* WScript.Arguments */
struct WshArguments : IDispatch {
    std::atomic<LONG> refs{1};
    std::vector<ws> items;
    explicit WshArguments(std::vector<ws> v) : items(std::move(v)) {}
    virtual ~WshArguments() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == IID_IDispatch_) { *ppv = static_cast<IDispatch *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { return wsh_get_type_info_count(pct); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **pp) override { return wsh_get_type_info(pp); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override {
        static constexpr WshDispEntry map[] = {
            { u"Item", 0 }, { u"Count", 1 }, { u"length", 2 },
        };
        return wsh_get_ids(map, sizeof(map) / sizeof(map[0]), names, cNames, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override {
        DISPPARAMS snap;
        HRESULT vhr = wsh_validate_invoke(dp, snap, res);
        if (vhr < 0) return vhr;
        UINT argc = snap.cArgs;
        if (id == 0) { /* Item(i) / DISPID_VALUE */
            if (argc < 1) return (HRESULT)0x8002000Eu /* DISP_E_BADPARAMCOUNT */;
            LONG idx = -1;
            if (!var_to_i4(&snap.rgvarg[0], idx)) return DISP_E_TYPEMISMATCH;
            if (idx < 0 || (size_t)idx >= items.size()) return (HRESULT)0x8002000Bu /* DISP_E_BADINDEX */;
            if (res) { res->vt = VT_BSTR; res->bstrVal = tt_SysAllocString(W(items[(size_t)idx])); }
            return S_OK;
        }
        if (id == 1 || id == 2) { /* Count / length */
            if (res) { res->vt = VT_I4; res->lVal = (LONG)items.size(); }
            return S_OK;
        }
        return DISP_E_MEMBERNOTFOUND;
    }
};

/* WScript / WSH global host object */
struct WshHostObj : IDispatch {
    std::atomic<LONG> refs{1};
    bool is_cscript;
    bool interactive;
    std::atomic<LONG> timeout_sec;
    ws full_name, host_path, script_name, script_full;
    WshArguments *arguments;
    bool quitted = false;
    int quit_code = 0;
    /* //T:n and WScript.Timeout: a thread that is there once there is a limit, counted from the start of the script */
    WshActiveScript *engine = nullptr;
    uint64_t started = 0;
    HANDLE watch = nullptr, watch_wake = nullptr, exceeded = nullptr;
    std::atomic<bool> script_over{false}, timed_out{false};

    WshHostObj(bool csc, bool inter, LONG tmo, ws fn, ws hp, ws sn, ws sf, std::vector<ws> sargs)
        : is_cscript(csc), interactive(inter), timeout_sec(tmo),
          full_name(std::move(fn)), host_path(std::move(hp)),
          script_name(std::move(sn)), script_full(std::move(sf)),
          arguments(new (std::nothrow) WshArguments(std::move(sargs))) {}
    virtual ~WshHostObj() { if (arguments) arguments->Release(); }

    static DWORD WINAPI watch_main(void *self)
    {
        auto *h = static_cast<WshHostObj *>(self);
        while (!h->script_over) {
            const uint64_t ran = GetTickCount64_()() - h->started, limit = (uint64_t)h->timeout_sec * 1000;
            if (!limit) { cli::WaitForSingleObject_()(h->watch_wake, 0xFFFFFFFFu); continue; }
            if (ran < limit) { cli::WaitForSingleObject_()(h->watch_wake, (DWORD)std::min<uint64_t>(limit - ran, 0x7FFFFFFF)); continue; }
            h->timed_out = true;
            /* the engine first: a Sleep that ends finds the script stopped (bug: its next statements ran). Test hook: a pause in between */
            h->engine->InterruptScriptThread((DWORD)-2 /* SCRIPTTHREADID_BASE */, nullptr, 0);
            if (const char *t = getenv("TITANIA_TEST_HOOKS"); t && !strcmp(t, "1") && getenv("TITANIA_TEST_SCRIPT_GAP")) cli::WaitForSingleObject_()(h->watch_wake, 100);
            SetEvent_()(h->exceeded);   /* WScript.Sleep ends */
            cli::WaitForSingleObject_()(h->watch_wake, 100);   /* (again, should the engine still have been at its text) */
        }
        return 0;
    }
    void limit_time()   /* on the script's thread, after a change of timeout_sec */
    {
        if (watch) { SetEvent_()(watch_wake); return; }
        if (!timeout_sec || !engine) return;
        if (!watch_wake) watch_wake = CreateEventW_()(nullptr, FALSE, FALSE, nullptr);
        if (!exceeded) exceeded = CreateEventW_()(nullptr, TRUE, FALSE, nullptr);
        if (watch_wake && exceeded) watch = CreateThread_()(nullptr, 0, watch_main, this, 0, nullptr);
    }
    void end_of_script()
    {
        script_over = true;
        if (watch) { SetEvent_()(watch_wake); cli::WaitForSingleObject_()(watch, 0xFFFFFFFFu); }
        for (HANDLE *h : { &watch, &watch_wake, &exceeded }) if (*h) { cli::CloseHandle_()(*h); *h = nullptr; }
        engine = nullptr;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == IID_IDispatch_) { *ppv = static_cast<IDispatch *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { return wsh_get_type_info_count(pct); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **pp) override { return wsh_get_type_info(pp); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override {
        static constexpr WshDispEntry map[] = {
            { u"Name", 1 }, { u"Application", 2 }, { u"FullName", 3 }, { u"Path", 4 },
            { u"Interactive", 5 }, { u"Arguments", 6 }, { u"ScriptFullName", 7 },
            { u"ScriptName", 8 }, { u"Version", 9 }, { u"BuildVersion", 10 },
            { u"Timeout", 11 }, { u"Echo", 12 }, { u"Quit", 13 }, { u"Sleep", 14 },
            { u"CreateObject", 15 }, { u"StdIn", 16 }, { u"StdOut", 17 }, { u"StdErr", 18 },
        };
        return wsh_get_ids(map, sizeof(map) / sizeof(map[0]), names, cNames, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override {
        DISPPARAMS snap;
        HRESULT vhr = wsh_validate_invoke(dp, snap, res);
        if (vhr < 0) return vhr;
        bool is_put = (flags & (4u /* DISPATCH_PROPERTYPUT */ | 8u /* DISPATCH_PROPERTYPUTREF */)) != 0;
        UINT argc = snap.cArgs;
        auto set_bstr = [&](const ws &s) {
            if (res) { res->vt = VT_BSTR; res->bstrVal = tt_SysAllocString(W(s)); }
        };
        switch (id) {
        case 1: set_bstr(u"Windows Script Host"); return S_OK;
        case 2: /* Application */
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = this; AddRef(); }
            return S_OK;
        case 3: set_bstr(full_name); return S_OK;
        case 4: set_bstr(host_path); return S_OK;
        case 5: /* Interactive */
            if (is_put) {
                if (argc < 1) return (HRESULT)0x8002000Eu;
                bool b = false;
                if (!var_to_bool(&snap.rgvarg[0], b)) return DISP_E_TYPEMISMATCH;
                interactive = b;
                return S_OK;
            }
            if (res) { res->vt = VT_BOOL; res->boolVal = interactive ? (VARIANT_BOOL)-1 : 0; }
            return S_OK;
        case 6: /* Arguments */
            if (!arguments) return E_OUTOFMEMORY;
            if (argc) return arguments->Invoke(0 /* DISPID_VALUE */, GUID{}, 0, flags, &snap, res, nullptr, nullptr);   /* Arguments(i) */
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = arguments; arguments->AddRef(); }
            return S_OK;
        case 7: set_bstr(script_full); return S_OK;
        case 8: set_bstr(script_name); return S_OK;
        case 9: set_bstr(u"5.812"); return S_OK;
        case 10: /* BuildVersion */
            if (res) { res->vt = VT_I4; res->lVal = 16384; }
            return S_OK;
        case 11: /* Timeout */
            if (is_put) {
                if (argc < 1) return (HRESULT)0x8002000Eu;
                LONG v = 0;
                if (!var_to_i4(&snap.rgvarg[0], v)) return DISP_E_TYPEMISMATCH;
                if (v < 0) return (HRESULT)0x800A0005u /* CTL_E_ILLEGALFUNCTIONCALL (VBScript Err 5) */;
                timeout_sec = v;
                limit_time();
                return S_OK;
            }
            if (res) { res->vt = VT_I4; res->lVal = timeout_sec; }
            return S_OK;
        case 12: { /* Echo(...) */
            ws msg;
            for (UINT i = argc; i > 0; i--) {
                ws part;
                if (!var_to_ws(&snap.rgvarg[i - 1], part)) return DISP_E_TYPEMISMATCH;
                if (i < argc) msg += u" ";
                msg += part;
            }
            if (is_cscript) {
                out(msg + u"\n");
            }
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        }
        case 13: { /* Quit([code]) */
            LONG code = 0;
            if (argc >= 1 && !var_to_i4(&snap.rgvarg[0], code)) return DISP_E_TYPEMISMATCH;
            quit_code = (int)code;
            quitted = true;
            ExitProcess_()((UINT)code);
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        }
        case 14: { /* Sleep(ms) */
            if (argc < 1) return (HRESULT)0x8002000Eu;
            LONG ms = 0;
            if (!var_to_i4(&snap.rgvarg[0], ms)) return DISP_E_TYPEMISMATCH;
            if (ms < 0) return E_INVALIDARG;
            if (ms > 0 && exceeded) cli::WaitForSingleObject_()(exceeded, (DWORD)ms);
            else if (ms > 0) Sleep_()((DWORD)ms);
            if (res) res->vt = VT_EMPTY;
            return S_OK;
        }
        case 15: { /* CreateObject(progid [, prefix]) */
            if (argc < 1) return (HRESULT)0x8002000Eu;
            ws progid;
            if (!var_to_ws(&snap.rgvarg[argc - 1], progid) || progid.empty()) return E_INVALIDARG;
            GUID clsid = {};
            HRESULT hr = CLSIDFromProgID_() ? CLSIDFromProgID_()(W(progid), &clsid) : E_FAIL;
            if (hr < 0) return hr;
            IDispatch *disp = nullptr;
            hr = CoCreateInstance_() ? CoCreateInstance_()(&clsid, nullptr, 5 /* CLSCTX_SERVER */, &IID_IDispatch_, (void **)&disp) : E_FAIL;
            if (hr < 0 || !disp) return hr < 0 ? hr : E_FAIL;
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = disp; }
            else disp->Release();
            return S_OK;
        }
        case 16: case 17: case 18: { /* StdIn / StdOut / StdErr */
            if (!is_cscript) return E_FAIL;
            DWORD sh = (id == 16) ? (DWORD)-10 : (id == 17) ? (DWORD)-11 : (DWORD)-12;
            auto *ts = new (std::nothrow) WshTextStream(cli::GetStdHandle_()(sh), id == 16);
            if (!ts) return E_OUTOFMEMORY;
            if (res) { res->vt = VT_DISPATCH; res->pdispVal = ts; }
            else ts->Release();
            return S_OK;
        }
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }
};

struct WshSite : WshActiveScriptSite {
    std::atomic<LONG> refs{1};
    WshHostObj *host;
    bool is_cscript;
    WshSite(WshHostObj *h, bool csc) : host(h), is_cscript(csc) { if (host) host->AddRef(); }
    virtual ~WshSite() { if (host) host->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == IID_IActiveScriptSite_) { *ppv = static_cast<WshActiveScriptSite *>(this); AddRef(); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetLCID(LCID *plcid) override {
        if (!plcid) return E_POINTER;
        LCID l = 0x0409;
        return tt_probe_poke_copy(plcid, &l, sizeof l) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetItemInfo(const WCHAR *name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti) override {
        if (ppti && !tt_probe_out_ptr(reinterpret_cast<void **>(ppti))) return E_POINTER;
        if (ppunk && !tt_probe_out_ptr(reinterpret_cast<void **>(ppunk))) return E_POINTER;
        if (!name) return E_INVALIDARG;
        ws nm;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, nm, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (ieq(nm, u"WScript") || ieq(nm, u"WSH")) {
            if ((mask & 1 /* SCRIPTINFO_IUNKNOWN */) && ppunk && host) {
                IUnknown *unk = static_cast<IDispatch *>(host);
                host->AddRef();
                if (!tt_probe_poke_copy(ppunk, &unk, sizeof unk)) {
                    host->Release();
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */;
    }
    HRESULT WINAPI GetDocVersionString(BSTR *pbstr) override {
        if (pbstr && !tt_probe_out_ptr(reinterpret_cast<void **>(pbstr))) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) override { return S_OK; }
    HRESULT WINAPI OnStateChange(LONG) override { return S_OK; }
    HRESULT WINAPI OnScriptError(IUnknown *punk) override {
        if (host && (host->quitted || host->timed_out)) return S_OK;   /* (the end of the time has a message of its own) */
        ULONG line = 0; LONG col = 0;
        ws src, desc;
        if (punk && tt_probe_com_iface(punk, 3, true)) {
            tt::CallRefs refs;
            WshActiveScriptError *se = nullptr;
            HRESULT qhr;
            {
                GUID iid_err = IID_IActiveScriptErr_;
                asm volatile("" : "+m"(iid_err));
                tt::AppCall app;
                qhr = punk->QueryInterface(iid_err, (void **)&se);
            }
            if (qhr >= 0 && se) {
                refs.hold(se, [](void *p) { tt::com_release_safe(static_cast<WshActiveScriptError *>(p)); });
                if (tt_probe_com_iface(se, 6, true)) {
                    DWORD ctx = 0;
                    { tt::AppCall app; se->GetSourcePosition(&ctx, &line, &col); }
                    EXCEPINFO ei = {};
                    HRESULT ehr;
                    { tt::AppCall app; ehr = se->GetExceptionInfo(&ei); }
                    if (ehr >= 0) {
                        if (ei.bstrSource) refs.hold(ei.bstrSource, [](void *p) { tt_SysFreeString((BSTR)p); });
                        if (ei.bstrDescription) refs.hold(ei.bstrDescription, [](void *p) { tt_SysFreeString((BSTR)p); });
                        if (ei.bstrHelpFile) refs.hold(ei.bstrHelpFile, [](void *p) { tt_SysFreeString((BSTR)p); });
                        if (ei.bstrSource) { tt_peek_guest_wstr(ei.bstrSource, src, true); refs.undo(ei.bstrSource); }
                        if (ei.bstrDescription) { tt_peek_guest_wstr(ei.bstrDescription, desc, true); refs.undo(ei.bstrDescription); }
                        if (ei.bstrHelpFile) refs.undo(ei.bstrHelpFile);
                    }
                }
                refs.undo(se);
            }
        }
        if (src.empty()) src = u"Windows Script Host";
        if (desc.empty()) desc = u"Script error";
        ws msg = (host ? host->script_full : ws()) + u"(" + num((unsigned long long)line + 1) + u", " +
                 num((unsigned long long)(col < 0 ? 0 : col) + 1) + u") " + src + u": " + desc + u"\n";
        if (is_cscript) err(msg);
        return S_OK;
    }
    HRESULT WINAPI OnEnterScript() override { return S_OK; }
    HRESULT WINAPI OnLeaveScript() override { return S_OK; }
};

static bool read_script_file(const ws &path, ws &code)
{
    HANDLE h = cli::CreateFileW_()(W(path), 0x80000000u, 3, nullptr, 3, 0x80u, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) return false;
    std::string raw;
    char buf[2048];
    for (;;) {
        DWORD nr = 0;
        if (!cli::ReadFile_()(h, buf, sizeof buf, &nr, nullptr) || !nr) break;
        raw.append(buf, nr);
    }
    cli::CloseHandle_()(h);

    code.clear();
    if (raw.empty()) return true;
    /* UTF-16LE with BOM */
    if (raw.size() >= 2 && (uint8_t)raw[0] == 0xFF && (uint8_t)raw[1] == 0xFE) {
        size_t n = (raw.size() - 2) / 2;
        code.resize(n);
        for (size_t i = 0; i < n; i++)
            code[i] = (char16_t)((uint8_t)raw[2 + i * 2] | ((uint16_t)(uint8_t)raw[3 + i * 2] << 8));
    } else if (raw.size() >= 3 && (uint8_t)raw[0] == 0xEF && (uint8_t)raw[1] == 0xBB && (uint8_t)raw[2] == 0xBF) {
        /* UTF-8 with BOM */
        if (raw.size() - 3 > (size_t)0x7FFFFFFF) return false;
        int n = cli::MultiByteToWideChar_()(65001, 0, raw.data() + 3, (int)(raw.size() - 3), nullptr, 0);
        if (n > 0) {
            code.resize((size_t)n);
            cli::MultiByteToWideChar_()(65001, 0, raw.data() + 3, (int)(raw.size() - 3), (WCHAR *)&code[0], n);
        }
    } else if (raw.size() >= 2 && (raw.size() % 2) == 0 && raw[0] != 0 && raw[1] == 0) {
        /* UTF-16LE without BOM (matches Windows WSH IsTextUnicode detection) */
        size_t n = raw.size() / 2;
        code.resize(n);
        for (size_t i = 0; i < n; i++)
            code[i] = (char16_t)((uint8_t)raw[i * 2] | ((uint16_t)(uint8_t)raw[i * 2 + 1] << 8));
    } else {
        if (raw.size() > (size_t)0x7FFFFFFF) return false;
        int n = cli::MultiByteToWideChar_()(0 /* CP_ACP */, 0, raw.data(), (int)raw.size(), nullptr, 0);
        if (n > 0) {
            code.resize((size_t)n);
            cli::MultiByteToWideChar_()(0, 0, raw.data(), (int)raw.size(), (WCHAR *)&code[0], n);
        }
    }
    while (!code.empty() && code.back() == u'\0') code.pop_back();
    return true;
}

static void print_cscript_banner()
{
    out(u"Microsoft (R) Windows Script Host Version 5.812\n"
        u"Copyright (C) Microsoft Corporation. All rights reserved.\n\n");
}

static void print_usage(bool is_cscript)
{
    if (is_cscript) print_cscript_banner();
    out(u"Usage: " + ws(is_cscript ? u"CScript" : u"WScript") + u" scriptname.extension [option...] [arguments...]\n\n"
        u"Options:\n"
        u" //B         Batch mode: Suppresses script errors and prompts from displaying\n"
        u" //E:engine  Use engine for executing script\n"
        u" //I         Interactive mode (default, opposite of //B)\n"
        u" //Logo      Display logo (default)\n"
        u" //Nologo    Prevent logo display\n"
        u" //T:nn      Time out in seconds\n");
}

static int wsh_main(bool is_cscript)
{
    int argc = 0;
    WCHAR **argv = cli::CommandLineToArgvW_()(cli::GetCommandLineW_()(), &argc);
    if (!argv) return 1;
    std::vector<ws> raw_args;
    for (int i = 1; i < argc; i++) raw_args.emplace_back((const char16_t *)argv[i]);
    cli::LocalFree_()(argv);

    if (raw_args.empty()) {
        if (is_cscript) print_usage(true);
        return 0;
    }

    bool interactive = true, show_logo = is_cscript, show_help = false;
    LONG timeout_sec = 0;
    ws engine_opt, script_arg, bad_opt;
    std::vector<ws> script_args;

    /* Pass 1: parse host options (//...) anywhere on the command line, plus script filename & script args */
    for (const ws &a : raw_args) {
        if (a.size() >= 2 && a[0] == u'/' && a[1] == u'/') {
            ws opt = a.substr(2);
            ws uopt = upper(opt);
            if (uopt == u"B") interactive = false;
            else if (uopt == u"I") interactive = true;
            else if (uopt == u"NOLOGO") show_logo = false;
            else if (uopt == u"LOGO") show_logo = true;
            else if (uopt == u"?") show_help = true;
            else if (uopt == u"X" || uopt == u"D" || uopt == u"U" || uopt == u"S") {}
            else if (istarts(uopt, u"T:")) {
                std::string ts = cli::to_u8(opt.substr(2));
                char *end = nullptr;
                long long v = ts.empty() ? -1 : strtoll(ts.c_str(), &end, 10);
                if (ts.empty() || !end || *end != '\0' || ts[0] < '0' || ts[0] > '9' || v < 0 || v > 0x7FFFFFFFll) {
                    bad_opt = a;
                    break;
                }
                timeout_sec = (LONG)v;
            } else if (istarts(uopt, u"E:")) {
                engine_opt = upper(opt.substr(2));
            } else if (istarts(uopt, u"H:") || istarts(uopt, u"JOB:")) {
                /* accepted */
            } else {
                bad_opt = a;
                break;
            }
            continue;
        }
        if (script_arg.empty()) {
            if (!a.empty() && a[0] == u'/') {
                if (a == u"/?") { show_help = true; continue; }
                bad_opt = a;
                break;
            }
            script_arg = a;
        } else {
            script_args.push_back(a);
        }
    }

    if (show_help) {
        print_usage(is_cscript);
        return 0;
    }
    if (!bad_opt.empty()) {
        if (is_cscript && show_logo) print_cscript_banner();
        if (is_cscript) out(u"Input Error: Unknown option \"" + bad_opt + u"\" specified.\n");
        return 1;
    }
    if (script_arg.empty()) {
        if (is_cscript && show_logo) print_cscript_banner();
        if (is_cscript) out(u"Input Error: There is no script file specified.\n");
        return 1;
    }

    if (is_cscript && show_logo) print_cscript_banner();

    ws script_full = script_arg, script_name = script_arg;
    {
        WCHAR path_buf[1024] = {};
        WCHAR *file_part = nullptr;
        DWORD fl = cli::GetFullPathNameW_()(W(script_arg), 1024, path_buf, &file_part);
        if (fl && fl < 1024) {
            script_full.assign((const char16_t *)path_buf, fl);
            if (file_part) script_name.assign((const char16_t *)file_part);
        } else if (fl >= 1024) {
            ws dyn;
            for (int tries = 0; tries < 4; tries++) {
                if (!tt::try_str_reset_resize(dyn, fl)) break;
                file_part = nullptr;
                DWORD fl2 = cli::GetFullPathNameW_()(W(script_arg), fl, (WCHAR *)&dyn[0], &file_part);
                if (!fl2) break;
                if (fl2 < fl) {
                    if (file_part) script_name.assign((const char16_t *)file_part);
                    dyn.resize(fl2);
                    script_full = std::move(dyn);
                    break;
                }
                fl = fl2;
            }
        }
    }

    ws code;
    if (!read_script_file(script_full, code)) {
        if (is_cscript) out(u"Input Error: Can not find script file \"" + script_full + u"\".\n");
        return 1;
    }

    /* Select scripting engine CLSID */
    GUID clsid = {};
    bool have_clsid = false;
    if (!engine_opt.empty()) {
        if (engine_opt == u"JSCRIPT") { clsid = CLSID_JScript_; have_clsid = true; }
        else if (engine_opt == u"VBSCRIPT") { clsid = CLSID_VBScript_; have_clsid = true; }
        else if (CLSIDFromProgID_() && CLSIDFromProgID_()(W(engine_opt), &clsid) >= 0) have_clsid = true;
    } else {
        size_t dot = script_name.find_last_of(u'.');
        ws ext = (dot == ws::npos) ? ws() : upper(script_name.substr(dot));
        if (ext == u".JS" || ext == u".JSE") { clsid = CLSID_JScript_; have_clsid = true; }
        else if (ext == u".VBS" || ext == u".VBE") { clsid = CLSID_VBScript_; have_clsid = true; }
    }
    if (!have_clsid) {
        if (is_cscript) out(u"Input Error: There is no script engine for file extension.\n");
        return 1;
    }

    ws full_name;
    {
        std::vector<WCHAR> exe_buf;
        DWORD cap = 1024;
        for (;;) {
            if (!tt::try_vec_grow(exe_buf, cap)) break;
            exe_buf.resize(cap);
            DWORD el = cli::GetModuleFileNameW_()(nullptr, exe_buf.data(), cap);
            if (!el) break;
            if (el < cap) { full_name.assign((const char16_t *)exe_buf.data(), el); break; }
            if (cap > UINT32_MAX / 2u) break;
            cap *= 2u;
        }
    }
    if (full_name.empty()) full_name = is_cscript ? u"C:\\Windows\\System32\\cscript.exe" : u"C:\\Windows\\System32\\wscript.exe";
    size_t sl = full_name.find_last_of(u"\\/");
    ws host_path = (sl == ws::npos) ? ws() : full_name.substr(0, sl);

    if (CoInitializeEx_()) CoInitializeEx_()(nullptr, 2 /* COINIT_APARTMENTTHREADED */);

    int exit_code = 0;
    WshActiveScript *as = nullptr;
    HRESULT hr = CoCreateInstance_() ? CoCreateInstance_()(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IActiveScript_, (void **)&as) : E_FAIL;
    if (hr >= 0 && as) {
        WshActiveScriptParse *asp = nullptr;
        {
            GUID iid_parse = IID_IActiveScriptParse_;
            asm volatile("" : "+m"(iid_parse));
            hr = as->QueryInterface(iid_parse, (void **)&asp);
        }
        if (hr >= 0 && asp) {
            auto *host = new (std::nothrow) WshHostObj(is_cscript, interactive, timeout_sec,
                                                       full_name, host_path, script_name, script_full,
                                                       std::move(script_args));
            auto *site = (host && host->arguments) ? new (std::nothrow) WshSite(host, is_cscript) : nullptr;
            if (host && host->arguments && site) {
                hr = as->SetScriptSite(site);
                if (hr >= 0) hr = asp->InitNew();
                if (hr >= 0) hr = as->AddNamedItem((const WCHAR *)u"WScript", 2 /* SCRIPTITEM_ISVISIBLE */);
                if (hr >= 0) hr = as->AddNamedItem((const WCHAR *)u"WSH", 2 /* SCRIPTITEM_ISVISIBLE */);
                if (hr >= 0) {
                    host->engine = as;
                    host->started = GetTickCount64_()();
                    host->limit_time();
                    EXCEPINFO ei = {};
                    hr = asp->ParseScriptText(W(code), nullptr, nullptr, nullptr, 0, 0, 0, nullptr, &ei);
                    if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                    if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                    if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                }
                if (hr >= 0 && !host->quitted) {
                    hr = as->SetScriptState(2 /* SCRIPTSTATE_CONNECTED */);
                }
                host->end_of_script();
                if (host->timed_out && is_cscript)
                    err(u"Script execution time was exceeded on script \"" + script_full + u"\".\nScript execution was terminated.\n");
                if (host->quitted) exit_code = host->quit_code;
                else if (hr < 0) exit_code = 1;
                as->Close();
            } else {
                as->Close();
                exit_code = 1;
            }
            if (site) site->Release();
            if (host) host->Release();
            asp->Release();
        } else {
            as->Close();
            exit_code = 1;
        }
        as->Release();
    } else {
        if (is_cscript) out(u"Input Error: Failed to initialize script engine.\n");
        exit_code = 1;
    }

    if (CoUninitialize_()) CoUninitialize_()();
    return exit_code;
}

} // namespace cli_wsh

int tt_wscript_main(void) { return cli_wsh::wsh_main(false); }
int tt_cscript_main(void) { return cli_wsh::wsh_main(true); }

/*
 * ole32: the OLE document helpers MFC's OLE container/server classes use.
 *
 *  - Registry: OleRegGetUserType, OleRegGetMiscStatus, OleRegEnumVerbs, CoTreatAsClass /
 *    CoGetTreatAsClass, OleGetAutoConvert / OleSetAutoConvert (HKCR\CLSID\{...}).
 *  - Storage helpers on any IStorage/IStream the program gives: ReadClassStg / WriteClassStg,
 *    ReadFmtUserTypeStg / WriteFmtUserTypeStg (the "\1CompObj" stream, MS-OLEDS layout),
 *    SetConvertStg / GetConvertStg (the "\1Ole" stream), OleLoadFromStream.
 *  - Advise holders: CreateDataAdviseHolder, CreateOleAdviseHolder.
 *  - In-place menus and accelerators: OleCreateMenuDescriptor / OleDestroyMenuDescriptor /
 *    OleSetMenuDescriptor (the frame window is subclassed: commands from the object's menu groups go
 *    to the object's window), IsAccelerator, OleTranslateAccelerator.
 *  - IRunnableObject helpers: OleRun, OleIsRunning, OleSetContainedObject, OleNoteObjectVisible;
 *    OleQueryCreateFromData / OleQueryLinkFromData; IsEqualGUID, StringFromIID.
 */
#include "sxs_com.h"
#include "user.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/guid.h"
#include "util/com_alloc.h"
#include "util/k32_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/reg_list.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "com.h"
#include <vector>
#include <string>
#include <string.h>

#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define FN(dll, name, ...) using name##_t = __VA_ARGS__; static void *name##_slot_ = nullptr; name##_t const name##_ = (name##_t)tt_cached_builtin(&name##_slot_, "" dll, #name)

#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154)
#define REGDB_E_KEYMISSING ((HRESULT)0x80040152)
#define REGDB_E_READREGDB ((HRESULT)0x80040150)
#define REGDB_E_WRITEREGDB ((HRESULT)0x80040151)
#define OLEOBJ_E_NOVERBS ((HRESULT)0x80040180)
#define OLE_E_NOCONNECTION ((HRESULT)0x80040004)
#define OLE_E_ADVF ((HRESULT)0x80040001)
#define OLE_S_STATIC ((HRESULT)0x00040003)
#define STG_E_FILENOTFOUND_ ((HRESULT)0x80030002)
#define E_OUTOFMEMORY_ ((HRESULT)0x8007000E)
#define E_INVALIDARG_ ((HRESULT)0x80070057)
#define E_POINTER_ ((HRESULT)0x80004003)

/* interfaces we call on the program's objects: outside an anonymous namespace (see CLAUDE.md) */
typedef void *HKEY;
struct FILETIME_ { DWORD lo, hi; };
#define LOWORD_(x) ((WORD)((DWORD_PTR)(x) & 0xFFFF))
#define HIWORD_(x) ((WORD)(((DWORD_PTR)(x) >> 16) & 0xFFFF))
namespace tt_oleole {
struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_ { DWORD tymed; HANDLE h; tt::IUnknown *pUnkForRelease; };
struct STATSTG_ { WCHAR *pwcsName; DWORD type; uint64_t cbSize; FILETIME_ mtime, ctime, atime; DWORD grfMode, grfLocksSupported; GUID clsid; DWORD grfStateBits, reserved; };
struct IStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *buf, ULONG n, ULONG *read) = 0;
    virtual HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *written) = 0;
    virtual HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *pos) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t n) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_ *, uint64_t, uint64_t *, uint64_t *) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_ *st, DWORD flags) = 0;
};
struct IStorage_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(const WCHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream_ **out) = 0;
    virtual HRESULT WINAPI OpenStream(const WCHAR *name, void *r1, DWORD mode, DWORD r2, IStream_ **out) = 0;
    virtual HRESULT WINAPI CreateStorage(const WCHAR *, DWORD, DWORD, DWORD, IStorage_ **) = 0;
    virtual HRESULT WINAPI OpenStorage(const WCHAR *, IStorage_ *, DWORD, WCHAR **, DWORD, IStorage_ **) = 0;
    virtual HRESULT WINAPI CopyTo(DWORD, const GUID *, WCHAR **, IStorage_ *) = 0;
    virtual HRESULT WINAPI MoveElementTo(const WCHAR *, IStorage_ *, const WCHAR *, DWORD) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI EnumElements(DWORD, void *, DWORD, void **) = 0;
    virtual HRESULT WINAPI DestroyElement(const WCHAR *) = 0;
    virtual HRESULT WINAPI RenameElement(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI SetElementTimes(const WCHAR *, const FILETIME_ *, const FILETIME_ *, const FILETIME_ *) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI SetStateBits(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_ *st, DWORD flags) = 0;
};
struct IRunnableObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetRunningClass(GUID *clsid) = 0;
    virtual HRESULT WINAPI Run(void *bindctx) = 0;
    virtual BOOL WINAPI IsRunning() = 0;
    virtual HRESULT WINAPI LockRunning(BOOL lock, BOOL last_unlock_closes) = 0;
    virtual HRESULT WINAPI SetContainedObject(BOOL contained) = 0;
};
struct IPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *s) = 0;
};
struct IAdviseSink_ : tt::IUnknown {
    virtual void WINAPI OnDataChange(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual void WINAPI OnViewChange(DWORD aspect, LONG index) = 0;
    virtual void WINAPI OnRename(void *moniker) = 0;
    virtual void WINAPI OnSave() = 0;
    virtual void WINAPI OnClose() = 0;
};
struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, FORMATETC_ *out, ULONG *fetched) = 0;
};
struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *f) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) = 0;
};
struct IOleInPlaceFrame_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) = 0;
    virtual HRESULT WINAPI GetBorder(RECT *) = 0;
    virtual HRESULT WINAPI RequestBorderSpace(const RECT *) = 0;
    virtual HRESULT WINAPI SetBorderSpace(const RECT *) = 0;
    virtual HRESULT WINAPI SetActiveObject(void *, const WCHAR *) = 0;
    virtual HRESULT WINAPI InsertMenus(HANDLE, void *) = 0;
    virtual HRESULT WINAPI SetMenu(HANDLE, HANDLE, HWND) = 0;
    virtual HRESULT WINAPI RemoveMenus(HANDLE) = 0;
    virtual HRESULT WINAPI SetStatusText(const WCHAR *) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG *msg, WORD id) = 0;
};
TT_GUID(IID_IRunnableObject_, 0x00000126, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IPersistStream_, 0x00000109, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IDataAdviseHolder_, 0x00000110, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IOleAdviseHolder_, 0x00000111, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IEnumSTATDATA_, 0x00000105, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IEnumOLEVERB_, 0x00000104, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(CLSID_StdFont_ole, 0x0BE35203, 0x8F91, 0x11CE, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
TT_GUID(CLSID_StdPicture_ole, 0x0BE35204, 0x8F91, 0x11CE, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
struct STATDATA_ { FORMATETC_ formatetc; DWORD advf; IAdviseSink_ *pAdvSink; DWORD dwConnection; };
struct OLEVERB_ { LONG lVerb; WCHAR *lpszVerbName; DWORD fuFlags, grfAttribs; };
struct IEnumSTATDATA_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATDATA_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATDATA_ **out) = 0;
};
struct IEnumOLEVERB_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, OLEVERB_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumOLEVERB_ **out) = 0;
};
struct IDataAdviseHolder_ : tt::IUnknown {
    virtual HRESULT WINAPI Advise(IDataObject_ *data, FORMATETC_ *f, DWORD advf, IAdviseSink_ *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumAdvise(IEnumSTATDATA_ **out) = 0;
    virtual HRESULT WINAPI SendOnDataChange(IDataObject_ *data, DWORD reserved, DWORD advf) = 0;
};
struct IOleAdviseHolder_ : tt::IUnknown {
    virtual HRESULT WINAPI Advise(IAdviseSink_ *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumAdvise(IEnumSTATDATA_ **out) = 0;
    virtual HRESULT WINAPI SendOnRename(void *moniker) = 0;
    virtual HRESULT WINAPI SendOnSave() = 0;
    virtual HRESULT WINAPI SendOnClose() = 0;
};
}
using namespace tt_oleole;

namespace {
const GUID CLSID_NULL_ = {};
WCHAR *co_strdup(const WCHAR *s)
{
    size_t n = (tt_wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *r = (WCHAR *)tt_CoTaskMemAlloc(n);
    if (r) memcpy(r, s, n);
    return r;
}
std::u16string u16(const char *s) { std::u16string r; for (; *s; s++) r += (char16_t)(unsigned char)*s; return r; }
std::u16string guid_str(const GUID &g)
{
    WCHAR b[40]; FN("ole32", StringFromGUID2, int (WINAPI *)(const GUID *, WCHAR *, int));
    StringFromGUID2_(&g, b, 40);
    return std::u16string((const char16_t *)b);
}
/* HKCR\CLSID\{clsid}[\sub] */
LONG open_clsid_key(const GUID &clsid, const char *sub, DWORD access, HKEY *out)
{
    std::u16string k = u"CLSID\\" + guid_str(clsid);
    if (sub) { k += u'\\'; k += u16(sub); }
    FN("advapi32", RegOpenKeyExW, LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *));
    return RegOpenKeyExW_((HKEY)(ULONG_PTR)0x80000000, (const WCHAR *)k.c_str(), 0, access, out);
}
bool key_default_w(HKEY k, const char16_t *sub, std::u16string *out)
{
    FN("advapi32", RegGetValueW, LONG (WINAPI *)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    const DWORD fl = 0x2 | 0x4 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */;
    WCHAR buf[512]; buf[0] = 0; DWORD n = sizeof buf;
    LONG rc = RegGetValueW_(k, sub ? (const WCHAR *)sub : nullptr, nullptr, fl, nullptr, buf, &n);
    if (rc == 0) { *out = (const char16_t *)buf; return true; }
    if (rc != 234 /* ERROR_MORE_DATA */) return false;
    for (;;) {
        if (n > (DWORD)(UINT32_MAX - 4u)) return false;
        size_t chars = (size_t)n / sizeof(WCHAR) + 2u;
        std::u16string tmp;
        if (!tt::try_str_reset_resize(tmp, chars)) return false;
        DWORD cap = (DWORD)(tmp.size() * sizeof(WCHAR));
        rc = RegGetValueW_(k, sub ? (const WCHAR *)sub : nullptr, nullptr, fl, nullptr, (WCHAR *)tmp.data(), &cap);
        if (rc == 0) {
            tmp.resize(tt_wcslen((const WCHAR *)tmp.data()));
            *out = std::move(tmp);
            return true;
        }
        if (rc != 234 /* ERROR_MORE_DATA */ || cap <= n) return false;
        n = cap;
    }
}
bool key_default(HKEY k, const char *sub, std::u16string *out)
{
    std::u16string s = sub ? u16(sub) : std::u16string();
    return key_default_w(k, sub ? s.c_str() : nullptr, out);
}
LONG parse_verb_id(const std::u16string &s)
{
    size_t i = 0;
    while (i < s.size() && (s[i] == u' ' || s[i] == u'\t' || s[i] == u'\r' || s[i] == u'\n' || s[i] == u'\v' || s[i] == u'\f')) i++;
    bool neg = false;
    if (i < s.size() && (s[i] == u'-' || s[i] == u'+')) { neg = (s[i] == u'-'); i++; }
    uint64_t v = 0;
    while (i < s.size() && s[i] >= u'0' && s[i] <= u'9') {
        uint64_t d = (uint64_t)(s[i] - u'0');
        v = v < (uint64_t)INT64_MAX / 10 ? v * 10 + d : (uint64_t)INT64_MAX;
        i++;
    }
    return (LONG)(neg ? -(int64_t)v : (int64_t)v);
}
void close_key(HKEY k) { FN("advapi32", RegCloseKey, LONG (WINAPI *)(HKEY)); RegCloseKey_(k); }
/* oleaut32's StdFont and StdPicture: registered on Windows (without MiscStatus, Verb, TreatAs or AutoConvertTo), built in here */
bool builtin_class(const GUID &c) { return c == CLSID_StdFont_ole || c == CLSID_StdPicture_ole; }
}

/* ------------------------------------------------------------------ registry */

static WINAPI HRESULT tt_OleRegGetUserType(const GUID *clsid, DWORD form, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    if (!tt_poke(out, (WCHAR *)nullptr)) return E_POINTER_;
    GUID c;
    if (!tt_probe_read_guid(clsid, &c)) return E_INVALIDARG_;
    HKEY k;
    if (open_clsid_key(c, nullptr, 0x20019 /* KEY_READ */, &k)) {
        if (!builtin_class(c)) return REGDB_E_CLASSNOTREG;
        WCHAR *s = co_strdup((const WCHAR *)(c == CLSID_StdFont_ole ? u"Standard Font" : u"Standard Picture"));
        if (!s) return E_OUTOFMEMORY_;
        if (!tt_poke(out, s)) { tt_CoTaskMemFree(s); return E_POINTER_; }
        return S_OK;
    }
    std::u16string v; bool ok = false;
    if (form != 1 /* USERCLASSTYPE_FULL */) { char sub[32]; snprintf(sub, sizeof sub, "AuxUserType\\%u", (unsigned)form); ok = key_default(k, sub, &v) && !v.empty(); }
    if (!ok) ok = key_default(k, nullptr, &v) && !v.empty();      /* the full name stands in for the others */
    close_key(k);
    if (!ok) return REGDB_E_READREGDB;
    WCHAR *s = co_strdup((const WCHAR *)v.c_str());
    if (!s) return E_OUTOFMEMORY_;
    if (!tt_poke(out, s)) { tt_CoTaskMemFree(s); return E_POINTER_; }
    return S_OK;
}
static WINAPI HRESULT tt_OleRegGetMiscStatus(const GUID *clsid, DWORD aspect, DWORD *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return E_INVALIDARG_;
    if (!tt_poke(status, (DWORD)0)) return E_POINTER_;
    GUID c_in;
    if (!tt_probe_read_guid(clsid, &c_in)) return E_INVALIDARG_;
    tt_sxs_class c;
    if (tt_sxs_com_class(c_in, &c)) {   /* registration-free COM: an activation context's manifest comes first */
        unsigned i = aspect == 4 /* DVASPECT_ICON */ ? 1 : aspect == 1 /* CONTENT */ ? 2 : aspect == 2 /* THUMBNAIL */ ? 3 : aspect == 8 /* DOCPRINT */ ? 4 : 0;
        return tt_poke(status, c.misc[c.misc_mask >> i & 1 ? i : 0]) ? S_OK : E_POINTER_;
    }
    HKEY k;
    if (open_clsid_key(c_in, nullptr, 0x20019, &k)) return builtin_class(c_in) ? S_OK : REGDB_E_CLASSNOTREG;
    close_key(k);
    if (open_clsid_key(c_in, "MiscStatus", 0x20019, &k)) return S_OK;      /* no MiscStatus: 0 */
    std::u16string v;
    char sub[16]; snprintf(sub, sizeof sub, "%u", (unsigned)aspect);
    HRESULT hr = S_OK;
    if ((key_default(k, sub, &v) && !v.empty()) || key_default(k, nullptr, &v)) {
        DWORD n = 0; for (char16_t c : v) { if (c < '0' || c > '9') break; n = n * 10 + (c - '0'); }
        if (!tt_poke(status, n)) hr = E_POINTER_;
    }
    close_key(k);
    return hr;
}
namespace {
class VerbEnum final : public tt::Com<VerbEnum, IEnumOLEVERB_> {
    struct verb { LONG id; std::u16string name; DWORD flags, attribs; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<const std::vector<verb>> v_;
    size_t pos_ = 0;
public:
    VerbEnum(std::shared_ptr<const std::vector<verb>> v, size_t pos = 0) : v_(std::move(v)), pos_(pos) {}
    ~VerbEnum() { pthread_mutex_destroy(&lock_); }
    static VerbEnum *from_key(HKEY k)
    {
        std::vector<std::u16string> names;
        if (tt_reg_list_keys(k, names) != 0) names.clear();
        auto pv = tt::try_make_shared<std::vector<verb>>();
        if (!pv) return nullptr;
        auto &v = *pv;
        for (std::u16string &name : names) {
            tt_reg_counted_name(&name);
            std::u16string val;
            if (!key_default_w(k, name.c_str(), &val)) continue;
            /* "&Edit,0,2": name, menu flags, attributes */
            verb e = { parse_verb_id(name), u"", 0, 0 };
            size_t c1 = val.find(u','), c2 = c1 == std::u16string::npos ? c1 : val.find(u',', c1 + 1);
            auto num = [&](size_t from) { DWORD n = 0; for (size_t j = from; j < val.size() && val[j] >= '0' && val[j] <= '9'; j++) n = n * 10 + (val[j] - '0'); return n; };
            if (c1 != std::u16string::npos) e.flags = num(c1 + 1);
            if (c2 != std::u16string::npos) e.attribs = num(c2 + 1);
            if (c1 != std::u16string::npos) val.resize(c1);
            e.name = std::move(val);
            if (!tt::try_vec_grow(v, v.size() + 1)) return nullptr;
            v.push_back(std::move(e));
        }
        for (size_t i = 1; i < v.size(); i++) for (size_t j = i; j && v[j].id < v[j - 1].id; j--) std::swap(v[j], v[j - 1]);   /* by verb number */
        return new (std::nothrow) VerbEnum(std::move(pv));
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumOLEVERB_ }); }
    HRESULT WINAPI Next(ULONG n, OLEVERB_ *out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG_;
        if (n && !tt_probe_write_array(out, n, sizeof(OLEVERB_))) return E_POINTER_;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER_;
        if (n == 0) {
            if (fetched && !tt_poke(fetched, (ULONG)0)) return E_POINTER_;
            return S_OK;
        }
        tt::SelfPin<tt::IUnknown> pin(this);
        size_t start = 0;
        {
            tt::ScopedLock l(lock_);
            start = pos_;
        }
        const auto &vec = *v_;
        size_t avail = start < vec.size() ? vec.size() - start : 0;
        size_t take = (size_t)n < avail ? (size_t)n : avail;
        if (take == 0) {
            if (fetched && !tt_poke(fetched, (ULONG)0)) return E_POINTER_;
            return S_FALSE;
        }
        struct VerbStage {
            std::vector<OLEVERB_> v;
            void drain()
            {
                while (!v.empty()) {
                    WCHAR *w = v.back().lpszVerbName;
                    v.pop_back();
                    if (w) tt_CoTaskMemFree(w);
                }
            }
            ~VerbStage() { drain(); }
        };
        auto *st = new (std::nothrow) VerbStage();
        if (!st) return E_OUTOFMEMORY_;
        tt::UnwindUndo st_u(st, [](void *p) { delete static_cast<VerbStage *>(p); });
        if (!tt::try_vec_grow(st->v, take)) { st_u.end(); delete st; return E_OUTOFMEMORY_; }
        for (size_t i = 0; i < take; i++) {
            const verb &vb = vec[start + i];
            WCHAR *nm = co_strdup((const WCHAR *)vb.name.c_str());
            if (!nm) {
                st->drain();
                st_u.end();
                delete st;
                return E_OUTOFMEMORY_;
            }
            st->v.push_back({ vb.id, nm, vb.flags, vb.attribs });
        }
        size_t copy_bytes = take * sizeof(OLEVERB_);
        ULONG k = (ULONG)take;
        ULONG prev_fetched = 0;
        bool have_prev = fetched && tt_peek_copy(&prev_fetched, fetched, sizeof prev_fetched);
        bool ok = tt_mem_writable(out, copy_bytes) && (!fetched || tt_mem_writable(fetched, sizeof *fetched));
        if (ok && fetched) ok = tt_poke(fetched, k);
        size_t done = 0;
        if (ok) {
            ok = tt_poke_copy(out, st->v.data(), copy_bytes, &done);
            if (!ok) {
                if (done) tt_poke_zero(out, done);
                if (fetched && have_prev) (void)tt_poke(fetched, prev_fetched);
            }
        }
        if (!ok) {
            st->drain();
            st_u.end();
            delete st;
            return E_POINTER_;
        }
        st->v.clear();
        st_u.end();
        delete st;
        {
            tt::ScopedLock l(lock_);
            if (pos_ == start) pos_ = start + take;
        }
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        tt::ScopedLock l(lock_);
        if (n > v_->size() - pos_) { pos_ = v_->size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(lock_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumOLEVERB_ **out) override
    {
        if (!out || !tt_poke(out, (IEnumOLEVERB_ *)nullptr)) return E_POINTER_;
        size_t pos = 0;
        {
            tt::ScopedLock l(lock_);
            pos = pos_;
        }
        VerbEnum *e = new (std::nothrow) VerbEnum(v_, pos);
        if (!e) return E_OUTOFMEMORY_;
        if (!tt_poke(out, static_cast<IEnumOLEVERB_ *>(e))) { e->Release(); return E_POINTER_; }
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_OleRegEnumVerbs(const GUID *clsid, IEnumOLEVERB_ **out)
{
    if (!clsid || !out) return E_INVALIDARG_;
    if (!tt_poke(out, (IEnumOLEVERB_ *)nullptr)) return E_POINTER_;
    GUID c;
    if (!tt_probe_read_guid(clsid, &c)) return E_POINTER_;
    HKEY k;
    if (open_clsid_key(c, nullptr, 0x20019, &k)) return builtin_class(c) ? OLEOBJ_E_NOVERBS : REGDB_E_CLASSNOTREG;
    close_key(k);
    if (open_clsid_key(c, "Verb", 0x20019, &k)) return OLEOBJ_E_NOVERBS;
    VerbEnum *e = VerbEnum::from_key(k);
    close_key(k);
    if (!e) return E_OUTOFMEMORY_;
    if (!tt_poke(out, static_cast<IEnumOLEVERB_ *>(e))) { e->Release(); return E_POINTER_; }
    return S_OK;
}
/* TreatAs / AutoConvertTo: a CLSID in a subkey's default value */
static HRESULT get_clsid_value(const GUID &clsid, const char *sub, GUID *out)
{
    HKEY k;
    if (open_clsid_key(clsid, nullptr, 0x20019, &k)) return builtin_class(clsid) ? REGDB_E_KEYMISSING : REGDB_E_CLASSNOTREG;
    std::u16string v; bool ok = key_default(k, sub, &v);
    close_key(k);
    if (!ok) return REGDB_E_KEYMISSING;
    FN("ole32", CLSIDFromString, HRESULT (WINAPI *)(const WCHAR *, GUID *));
    return CLSIDFromString_((const WCHAR *)v.c_str(), out) < 0 ? REGDB_E_READREGDB : S_OK;
}
static HRESULT set_clsid_value(const GUID &clsid, const char *sub, const GUID *val)
{
    HKEY k;
    if (open_clsid_key(clsid, nullptr, 0x20019 | 0x20006 /* KEY_READ | KEY_WRITE */, &k)) return REGDB_E_CLASSNOTREG;
    std::u16string s = u16(sub);
    HRESULT hr = S_OK;
    if (!val || tt_guid_eq(*val, CLSID_NULL_)) {
        FN("advapi32", RegDeleteKeyW, LONG (WINAPI *)(HKEY, const WCHAR *));
        RegDeleteKeyW_(k, (const WCHAR *)s.c_str());
    } else {
        std::u16string g = guid_str(*val);
        FN("advapi32", RegSetValueW, LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, const WCHAR *, DWORD));
        if (RegSetValueW_(k, (const WCHAR *)s.c_str(), 1 /* REG_SZ */, (const WCHAR *)g.c_str(), (DWORD)(g.size() * 2))) hr = REGDB_E_WRITEREGDB;
    }
    close_key(k);
    return hr;
}
static WINAPI HRESULT tt_CoGetTreatAsClass(const GUID *old, GUID *out)
{
    GUID o;
    if (!tt_probe_read_guid(old, &o) || !out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    if (!tt_poke_copy(out, &o, sizeof o)) return E_POINTER_;
    GUID g;
    if (get_clsid_value(o, "TreatAs", &g) < 0) return S_FALSE;
    if (!tt_poke_copy(out, &g, sizeof g)) return E_POINTER_;
    return S_OK;
}
/* clsidNew == CLSID_NULL (or the old one) removes TreatAs, putting AutoTreatAs back when there is one */
static WINAPI HRESULT tt_CoTreatAsClass(const GUID *old, const GUID *nw)
{
    GUID o, n;
    if (!tt_probe_read_guid(old, &o) || !tt_probe_read_guid(nw, &n)) return E_INVALIDARG_;
    if (tt_guid_eq(n, CLSID_NULL_) || tt_guid_eq(n, o)) {
        GUID a;
        if (get_clsid_value(o, "AutoTreatAs", &a) >= 0 && !tt_guid_eq(a, o)) return set_clsid_value(o, "TreatAs", &a);
        if (tt_guid_eq(n, o) && get_clsid_value(o, "TreatAs", &a) < 0) return (HRESULT)0x80040151; /* REGDB_E_WRITEREGDB */
        return set_clsid_value(o, "TreatAs", nullptr);
    }
    return set_clsid_value(o, "TreatAs", &n);
}
static WINAPI HRESULT tt_OleGetAutoConvert(const GUID *old, GUID *out)
{
    GUID o;
    if (!tt_probe_read_guid(old, &o) || !out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    GUID g;
    HRESULT hr = get_clsid_value(o, "AutoConvertTo", &g);
    const GUID &res = hr < 0 ? CLSID_NULL_ : g;
    if (!tt_poke_copy(out, &res, sizeof res)) return E_POINTER_;
    return hr;
}
static WINAPI HRESULT tt_OleSetAutoConvert(const GUID *old, const GUID *nw)
{
    GUID o, n;
    if (!tt_probe_read_guid(old, &o)) return E_INVALIDARG_;
    if (nw && !tt_probe_read_guid(nw, &n)) return E_INVALIDARG_;
    return set_clsid_value(o, "AutoConvertTo", nw ? &n : nullptr);
}

/* ------------------------------------------------------------------ storage helpers */

static WINAPI HRESULT tt_ReadClassStg(IStorage_ *stg, GUID *clsid)
{
    if (!stg || !clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_INVALIDARG_;
    if (!tt_probe_com_iface(stg, 18, true)) return E_INVALIDARG_;
    auto *st = static_cast<STATSTG_ *>(tt_heap_alloc(sizeof(STATSTG_), true));
    if (!st) return E_OUTOFMEMORY_;
    tt::UnwindUndo st_u(st, tt_heap_free);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = stg->Stat(st, 1 /* STATFLAG_NONAME */); }
    GUID res = hr >= 0 ? st->clsid : CLSID_NULL_;
    WCHAR *pwcs = hr >= 0 ? st->pwcsName : nullptr;
    st_u.end();
    tt_heap_free(st);
    if (pwcs) tt_CoTaskMemFree(pwcs);
    if (!tt_poke_copy(clsid, &res, sizeof res)) return E_POINTER_;
    return hr;
}
static WINAPI HRESULT tt_WriteClassStg(IStorage_ *stg, const GUID *clsid)
{
    if (!stg || !tt_probe_com_iface(stg, 16, true)) return E_INVALIDARG_;
    GUID g;
    if (!clsid || !tt_peek_copy(&g, clsid, sizeof(GUID))) return (HRESULT)0x80030009;   /* STG_E_INVALIDPOINTER */
    tt::AppCall app;
    return stg->SetClass(g);
}
namespace {
const WCHAR compobj_name[] = { 1, 'C', 'o', 'm', 'p', 'O', 'b', 'j', 0 };
const WCHAR ole_name[] = { 1, 'O', 'l', 'e', 0 };
constexpr DWORD UNICODE_MARKER = 0x71B239F4;
struct OleBuf {
    tt::TryBuf *p;
    tt::UnwindUndo undo;
    static void drop(void *x) { delete static_cast<tt::TryBuf *>(x); }
    __attribute__((always_inline)) OleBuf() : p(new (std::nothrow) tt::TryBuf()), undo(p, drop) {}
    __attribute__((always_inline)) ~OleBuf() { undo.end(); delete p; }
    OleBuf(const OleBuf &) = delete;
    OleBuf &operator=(const OleBuf &) = delete;
    bool ok() const { return p != nullptr; }
    const uint8_t *data() const { return reinterpret_cast<const uint8_t *>(p->data()); }
    size_t size() const { return p ? p->size() : 0; }
    bool append(const void *s, size_t n) { return p && p->append(s, n); }
};
bool put32(OleBuf &b, DWORD v)
{
    uint8_t le[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    return b.append(le, 4);
}
bool utf16_to_utf8_try(const WCHAR *s, size_t len, tt::TryBuf &out)
{
    size_t i = 0;
    char tmp[512 * 3 + 4];
    while (i < len) {
        size_t chunk = std::min<size_t>(len - i, 512);
        if (chunk < len - i && s[i + chunk - 1] >= 0xD800 && s[i + chunk - 1] <= 0xDBFF)
            chunk++;
        int n = tt_utf16_to_utf8(s + i, (int)chunk, tmp, (int)sizeof(tmp));
        if (n > 0 && !out.append(tmp, (size_t)n)) return false;
        i += chunk;
    }
    return true;
}
bool utf8_to_utf16_try(const char *s, size_t len, tt::TryBuf &out)
{
    size_t i = 0;
    WCHAR tmp[1020 + 4];
    while (i < len) {
        size_t chunk = std::min<size_t>(len - i, 1020);
        if (i + chunk < len) {
            size_t back = 0;
            while (back < 3 && chunk > 1 && (((uint8_t)s[i + chunk] & 0xC0) == 0x80)) { chunk--; back++; }
        }
        int n = tt_utf8_to_utf16(s + i, (int)chunk, tmp, (int)(sizeof(tmp) / sizeof(tmp[0])));
        if (n > 0 && !out.append(tmp, (size_t)n * sizeof(WCHAR))) return false;
        i += chunk;
    }
    return true;
}
bool put_ansi_from_wide(OleBuf &b, const WCHAR *s, size_t len)
{
    if (!len) return put32(b, 0);
    tt::TryBuf utf8;
    if (!utf16_to_utf8_try(s, len, utf8) || utf8.size() >= UINT32_MAX) return false;
    uint8_t nul = 0;
    return put32(b, (DWORD)utf8.size() + 1) && b.append(utf8.data(), utf8.size()) && b.append(&nul, 1);
}
bool put_wide_span(OleBuf &b, const WCHAR *s, size_t len)
{
    if (!len) return put32(b, 0);
    size_t bytes = 0;
    if (len >= UINT32_MAX || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    WCHAR nul = 0;
    return put32(b, (DWORD)len + 1) && b.append(s, bytes) && b.append(&nul, sizeof(nul));
}
/* the clipboard format as MS-OLEDS writes it: 0 none, 0xFFFFFFFE + id for a standard format, the name for a registered one */
bool put_format(OleBuf &b, UINT cf, bool wide)
{
    if (!cf) return put32(b, 0);
    if (cf < 0xC000) return put32(b, 0xFFFFFFFE) && put32(b, cf);
    WCHAR name[256] = {};
    FN("user32", GetClipboardFormatNameW, int (WINAPI *)(UINT, WCHAR *, int));
    int n = GetClipboardFormatNameW_(cf, name, 256);
    if (n <= 0) return put32(b, 0);
    return wide ? put_wide_span(b, name, (size_t)n) : put_ansi_from_wide(b, name, (size_t)n);
}
void copy_stg_name(WCHAR (&dst)[16], const WCHAR *src)
{
    size_t i = 0;
    while (i + 1 < 16 && src[i]) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
struct reader {
    struct slice { const uint8_t *p = nullptr; size_t n = 0; };
    const uint8_t *d = nullptr; size_t len = 0, p = 0; bool bad = false;
    reader(const uint8_t *buf, size_t n) : d(buf), len(n) {}
    DWORD u32() { if (p > len || len - p < 4) { bad = true; return 0; } DWORD v = d[p] | d[p + 1] << 8 | d[p + 2] << 16 | (DWORD)d[p + 3] << 24; p += 4; return v; }
    slice ansi_slice()
    {
        DWORD n = u32();
        if (bad || !n) return {};
        if (n > len - p) { bad = true; return {}; }
        slice s{ &d[p], (size_t)n - 1 };
        p += n;
        return s;
    }
    slice wide_slice()
    {
        DWORD n = u32();
        if (bad || !n) return {};
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, (size_t)2, &bytes) || bytes > len - p) { bad = true; return {}; }
        slice s{ &d[p], (size_t)n - 1 };
        p += bytes;
        return s;
    }
    UINT format(bool wide_name)
    {
        DWORD m = u32();
        if (bad || !m) return 0;
        if (m == 0xFFFFFFFF || m == 0xFFFFFFFE) return u32();
        p -= 4;
        tt::TryBuf wname;
        WCHAR nul = 0;
        if (wide_name) {
            slice s = wide_slice();
            if (bad || !s.n || !wname.append(s.p, s.n * sizeof(WCHAR)) || !wname.append(&nul, sizeof(nul))) return 0;
        } else {
            slice s = ansi_slice();
            if (bad || !s.n) return 0;
            size_t alen = strnlen(reinterpret_cast<const char *>(s.p), s.n);
            if (!alen || !utf8_to_utf16_try(reinterpret_cast<const char *>(s.p), alen, wname) || !wname.append(&nul, sizeof(nul))) return 0;
        }
        FN("user32", RegisterClipboardFormatW, UINT (WINAPI *)(const WCHAR *));
        return RegisterClipboardFormatW_(reinterpret_cast<const WCHAR *>(wname.data()));
    }
};
HRESULT read_stream(IStorage_ *stg, const WCHAR *name, OleBuf *out)
{
    if (!tt_probe_com_iface(stg, 5, true)) return E_INVALIDARG_;
    if (!out || !out->ok()) return E_OUTOFMEMORY_;
    struct OpenStage { WCHAR name[16]; IStream_ *s; STATSTG_ st; };
    auto *os = static_cast<OpenStage *>(tt_heap_alloc(sizeof(OpenStage), true));
    if (!os) return E_OUTOFMEMORY_;
    tt::UnwindUndo os_u(os, tt_heap_free);
    copy_stg_name(os->name, name);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = stg->OpenStream(os->name, nullptr, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, 0, &os->s); }
    IStream_ *s = os->s;
    if (hr < 0 || !s) { os_u.end(); tt_heap_free(os); return hr < 0 ? hr : E_FAIL; }
    if (!tt_probe_com_iface(s, 13, true)) {
        os_u.end(); tt_heap_free(os);
        tt::com_release_safe(s);
        return E_INVALIDARG_;
    }
    tt::UnwindUndo s_u(s, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
    /* up to the stream's size (Stat): the storage may be the program's, whose streams must not be read at their end
     * (bug: 4 KiB reads until one returned nothing) */
    HRESULT shr = E_FAIL;
    { tt::AppCall app; shr = s->Stat(&os->st, 1 /* STATFLAG_NONAME */); }
    uint64_t left = shr >= 0 ? os->st.cbSize : ~0ull;
    WCHAR *pwcs = shr >= 0 ? os->st.pwcsName : nullptr;
    os_u.end();
    tt_heap_free(os);
    if (pwcs) tt_CoTaskMemFree(pwcs);
    HRESULT res = tt_istream_read_all(s, *out->p, left);
    s_u.end();
    tt::com_release_safe(s);
    return res;
}
HRESULT write_stream(IStorage_ *stg, const WCHAR *name, const uint8_t *data, size_t len)
{
    if (!tt_probe_com_iface(stg, 4, true)) return E_INVALIDARG_;
    struct CreateStage { WCHAR name[16]; IStream_ *s; };
    auto *cs = static_cast<CreateStage *>(tt_heap_alloc(sizeof(CreateStage), true));
    if (!cs) return E_OUTOFMEMORY_;
    tt::UnwindUndo cs_u(cs, tt_heap_free);
    copy_stg_name(cs->name, name);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = stg->CreateStream(cs->name, 0x1012 /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &cs->s); }
    IStream_ *s = cs->s;
    cs_u.end();
    tt_heap_free(cs);
    if (hr < 0 || !s) return hr < 0 ? hr : E_FAIL;
    if (!tt_probe_com_iface(s, 5, true)) { tt::com_release_safe(s); return E_INVALIDARG_; }
    tt::UnwindUndo s_u(s, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
    hr = tt_istream_write_all(s, data, len);
    s_u.end();
    tt::com_release_safe(s);
    return hr < 0 ? hr : S_OK;
}
}
/* "\1CompObj" (MS-OLEDS 2.3.8): header + CLSID, ANSI user type, clipboard format, ProgID, then the
 * Unicode marker and the same three as Unicode */
static WINAPI HRESULT tt_WriteFmtUserTypeStg(IStorage_ *stg, WORD cf, const WCHAR *user_type)
{
    if (!stg || !tt_probe_com_iface(stg, 18, true)) return E_INVALIDARG_;
    /* Win11 probes existing "\1CompObj" with STGM_SHARE_EXCLUSIVE before Stat + CreateStream */
    struct OpenStage { WCHAR name[16]; IStream_ *s; };
    auto *os = static_cast<OpenStage *>(tt_heap_alloc(sizeof(OpenStage), true));
    if (!os) return E_OUTOFMEMORY_;
    tt::UnwindUndo os_u(os, tt_heap_free);
    copy_stg_name(os->name, compobj_name);
    HRESULT ohr = E_FAIL;
    { tt::AppCall app; ohr = stg->OpenStream(os->name, nullptr, 0x10 /* STGM_SHARE_EXCLUSIVE */, 0, &os->s); }
    IStream_ *existing = os->s;
    os_u.end();
    tt_heap_free(os);
    if (ohr >= 0 && existing && tt_probe_com_iface(existing, 3, true)) { tt::AppCall app; existing->Release(); }
    GUID clsid = CLSID_NULL_;
    tt_ReadClassStg(stg, &clsid);
    OleBuf payload;
    if (!payload.ok()) return E_OUTOFMEMORY_;
    {
        tt::TryBuf ut_buf;
        size_t ulen = 0;
        if (user_type) {
            if (!tt_peek_len(user_type, &ulen)) return E_POINTER_;
            size_t ubytes = 0;
            if (ulen) {
                if (!tt::checked_mul(ulen, sizeof(WCHAR), &ubytes) || !ut_buf.resize(ubytes))
                    return E_OUTOFMEMORY_;
                if (!tt_peek_copy(ut_buf.data(), user_type, ubytes)) return E_POINTER_;
            }
        }
        const WCHAR *ut_ptr = reinterpret_cast<const WCHAR *>(ut_buf.data());
        WCHAR *pid = nullptr;
        size_t pid_len = 0;
        FN("ole32", ProgIDFromCLSID, HRESULT (WINAPI *)(const GUID *, WCHAR **));
        if (!tt_guid_eq(clsid, CLSID_NULL_) && ProgIDFromCLSID_(&clsid, &pid) >= 0 && pid)
            pid_len = tt_wcslen(pid);
        bool ok = put32(payload, 0xFFFE0001) && put32(payload, 0x00000A03) && put32(payload, 0xFFFFFFFF) &&
                  payload.append(&clsid, 16) &&
                  put_ansi_from_wide(payload, ut_ptr, ulen) &&
                  put_format(payload, cf, false) &&
                  put_ansi_from_wide(payload, pid, pid_len) &&
                  put32(payload, UNICODE_MARKER) &&
                  put_wide_span(payload, ut_ptr, ulen) &&
                  put_format(payload, cf, true) &&
                  put_wide_span(payload, pid, pid_len);
        if (pid) tt_CoTaskMemFree(pid);
        if (!ok) return E_OUTOFMEMORY_;
    }
    return write_stream(stg, compobj_name, payload.data(), payload.size());
}
static WINAPI HRESULT tt_ReadFmtUserTypeStg(IStorage_ *stg, WORD *cf, WCHAR **user_type)
{
    if (!stg) return E_INVALIDARG_;
    if (cf && !tt_mem_writable(cf, sizeof(*cf))) return E_INVALIDARG_;
    if (user_type && !tt_mem_writable(user_type, sizeof(*user_type))) return E_INVALIDARG_;
    if (user_type && !tt_poke(user_type, (WCHAR *)nullptr)) return E_POINTER_;
    OleBuf raw;
    HRESULT hr = read_stream(stg, compobj_name, &raw);
    if (hr < 0) return hr;
    reader r(raw.data(), raw.size());
    r.u32(); r.u32(); r.u32(); r.p += 16;                     /* header, CLSID */
    reader::slice ut_ansi = r.ansi_slice();
    UINT fmt = r.format(false);
    r.ansi_slice();                                            /* ProgID */
    reader::slice ut_wide{};
    if (!r.bad && r.p + 4 <= r.len && r.u32() == UNICODE_MARKER) {
        reader::slice w = r.wide_slice();
        UINT wf = r.format(true);
        if (!r.bad) { if (w.n) ut_wide = w; if (wf) fmt = wf; }
    }
    if (r.len < 28) return (HRESULT)0x8003001E;                /* STG_E_READFAULT: not even the header */
    WORD wfmt = (WORD)fmt;
    WCHAR *ut_copy = nullptr;
    if (user_type) {
        if (ut_wide.p && ut_wide.n) {
            size_t bytes = 0;
            if (!tt::checked_mul(ut_wide.n + 1, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY_;
            ut_copy = static_cast<WCHAR *>(tt_CoTaskMemAlloc(bytes));
            if (!ut_copy) return E_OUTOFMEMORY_;
            memcpy(ut_copy, ut_wide.p, ut_wide.n * sizeof(WCHAR));
            ut_copy[ut_wide.n] = 0;
        } else {
            tt::TryBuf wbuf;
            size_t alen = ut_ansi.p ? strnlen(reinterpret_cast<const char *>(ut_ansi.p), ut_ansi.n) : 0;
            WCHAR nul = 0;
            if ((alen && !utf8_to_utf16_try(reinterpret_cast<const char *>(ut_ansi.p), alen, wbuf)) ||
                !wbuf.append(&nul, sizeof(nul)))
                return E_OUTOFMEMORY_;
            ut_copy = static_cast<WCHAR *>(tt_CoTaskMemAlloc(wbuf.size()));
            if (!ut_copy) return E_OUTOFMEMORY_;
            memcpy(ut_copy, wbuf.data(), wbuf.size());
        }
    }
    /* Pre-probe both outputs post-AppCall before writing either so RW->RO on user_type never clobbers *cf. */
    WORD prev_cf = 0;
    bool have_prev_cf = cf && tt_peek_copy(&prev_cf, cf, sizeof prev_cf);
    if ((cf && !tt_mem_writable(cf, sizeof(*cf))) ||
        (user_type && !tt_mem_writable(user_type, sizeof(*user_type)))) {
        if (ut_copy) tt_CoTaskMemFree(ut_copy);
        return E_POINTER_;
    }
    if (cf && !tt_poke_copy(cf, &wfmt, sizeof wfmt)) {
        if (ut_copy) tt_CoTaskMemFree(ut_copy);
        return E_POINTER_;
    }
    if (user_type && !tt_poke_copy(user_type, &ut_copy, sizeof ut_copy)) {
        if (cf && have_prev_cf) (void)tt_poke_copy(cf, &prev_cf, sizeof prev_cf);
        if (ut_copy) tt_CoTaskMemFree(ut_copy);
        return E_POINTER_;
    }
    return S_OK;
}
/* "\1Ole": version 0x02000001, flags (bit 2: convert), link update option, reserved, moniker size */
static WINAPI HRESULT tt_SetConvertStg(IStorage_ *stg, BOOL convert)
{
    if (!stg || !tt_probe_com_iface(stg, 5, true)) return E_INVALIDARG_;
    struct OpenStage { WCHAR name[16]; IStream_ *s; };
    auto *os = static_cast<OpenStage *>(tt_heap_alloc(sizeof(OpenStage), true));
    if (!os) return E_OUTOFMEMORY_;
    tt::UnwindUndo os_u(os, tt_heap_free);
    copy_stg_name(os->name, ole_name);
    bool created = false;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = stg->OpenStream(os->name, nullptr, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, &os->s); }
    if (hr == (HRESULT)0x80030002 /* STG_E_FILENOTFOUND */) {
        { tt::AppCall app; hr = stg->CreateStream(os->name, 0x1012 /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, 0, 0, &os->s); }
        created = (hr >= 0);
    }
    IStream_ *s = os->s;
    os_u.end();
    tt_heap_free(os);
    if (hr < 0 || !s) return hr < 0 ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(s, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IStream_ *>(p)->Release(); } });
    if (!tt_probe_com_iface(s, 6, true)) return E_INVALIDARG_;
    uint8_t d[20] = {};
    if (!created) {
        (void)tt_istream_read_exact(s, d, sizeof d, nullptr, S_FALSE);
    } else {
        d[0] = 1; d[3] = 2;
    }
    DWORD flags = d[4] | (d[5] << 8) | (d[6] << 16) | ((DWORD)d[7] << 24);
    DWORD nf = convert ? (flags | 4u) : (flags & ~4u);
    for (int i = 0; i < 4; i++) d[4 + i] = (uint8_t)(nf >> (i * 8));
    (void)tt_istream_seek(s, 0, 0, nullptr);
    return tt_istream_write_exact(s, d, sizeof d, nullptr, (HRESULT)0x8003001Du /* STG_E_WRITEFAULT */);
}
static WINAPI HRESULT tt_GetConvertStg(IStorage_ *stg)
{
    if (!stg || !tt_probe_com_iface(stg, 5, true)) return E_INVALIDARG_;
    OleBuf d;
    HRESULT hr = read_stream(stg, ole_name, &d);
    if (hr < 0) return hr;
    if (d.size() < 8) return (HRESULT)0x8003001E;              /* STG_E_READFAULT */
    return (d.data()[4] & 4) ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_OleLoadFromStream(IStream_ *stm, const GUID *iid, void **out)
{
    GUID want_iid;
    if (!stm || !iid || !out || !tt_peek_copy(&want_iid, iid, sizeof want_iid) || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG_;
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER_;
    if (!tt_probe_com_iface(stm, 5, true)) return E_INVALIDARG_;
    GUID clsid;
    FN("ole32", ReadClassStm, HRESULT (WINAPI *)(IStream_ *, GUID *));
    HRESULT hr = ReadClassStm_(stm, &clsid);
    if (hr < 0) return hr;
    tt::IUnknown *obj = nullptr;
    FN("ole32", CoCreateInstance, HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **));
    hr = CoCreateInstance_(&clsid, nullptr, 0x17 /* CLSCTX_ALL */, &want_iid, (void **)&obj);
    if (hr < 0) return hr;
    if (!obj || !tt_probe_com_iface(obj, 3, true)) return (HRESULT)0x8000FFFF;
    tt::CallRefs refs;
    refs.hold(obj, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<tt::IUnknown *>(p)->Release(); } });
    IPersistStream_ *ps = nullptr;
    GUID giid = IID_IPersistStream_;
    { tt::AppCall app; hr = obj->QueryInterface(giid, (void **)&ps); }
    if (hr >= 0 && ps) {
        refs.hold(ps, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IPersistStream_ *>(p)->Release(); } });
        if (!tt_probe_com_iface(ps, 6, true)) return E_NOINTERFACE;
        { tt::AppCall app; hr = ps->Load(stm); }
        refs.undo(ps);
    }
    if (hr < 0) return hr;
    if (!tt_poke_copy(out, &obj, sizeof obj)) return E_POINTER_;
    refs.give(obj);
    return S_OK;
}

/* ------------------------------------------------------------------ advise holders */
namespace {
class StatEnum final : public tt::Com<StatEnum, IEnumSTATDATA_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<STATDATA_> v_; size_t pos_ = 0;
    explicit StatEnum(std::vector<STATDATA_> v, size_t pos) : v_(std::move(v)), pos_(pos) {}
    static void drop_staged(void *p)
    {
        auto *sv = static_cast<std::vector<STATDATA_> *>(p);
        if (!sv || tt_unwind_ending) return;
        tt::UnwindUndo retry(sv, drop_staged, false);
        while (!sv->empty()) {
            IAdviseSink_ *sink = sv->back().pAdvSink;
            sv->pop_back();
            tt::com_release_safe(sink);
        }
        retry.end();
        delete sv;
    }
public:
    /* the enumerator owns its copy before any sink is called (a sink that raises leaves no buffer behind; the
     * enumerator's Release gives back the references taken so far); a sink that is gone is listed as null */
    static StatEnum *create(const std::vector<STATDATA_> &src, size_t pos = 0)
    {
        std::vector<STATDATA_> v;
        if (!src.empty()) {
            if (!tt::try_vec_grow(v, src.size())) return nullptr;
            v.assign(src.begin(), src.end());
        }
        for (auto &s : v) s.pAdvSink = nullptr;
        StatEnum *e = new (std::nothrow) StatEnum(std::move(v), pos);
        if (!e) return nullptr;
        tt::CallRefs refs;
        refs.hold(e);
        for (size_t i = 0; i < src.size(); i++)
            if (tt::com_addref_safe(src[i].pAdvSink)) e->v_[i].pAdvSink = src[i].pAdvSink;
        refs.give(e);
        return e;
    }
    ~StatEnum() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *e = static_cast<StatEnum *>(p);
        if (!e || tt_unwind_ending) return;
        if (!e->v_.empty()) {
            tt::UnwindUndo retry(e, destroy);
            while (!e->v_.empty()) {
                IAdviseSink_ *sink = e->v_.back().pAdvSink;
                e->v_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(sink);
            }
            retry.end();
        }
        delete e;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumSTATDATA_ }); }
    HRESULT WINAPI Next(ULONG n, STATDATA_ *out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG_;
        if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER_;
        size_t out_bytes = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof(STATDATA_), &out_bytes) || !tt_mem_writable(out, out_bytes)))
            return E_POINTER_;
        if (n == 0) {
            if (fetched && !tt_poke(fetched, (ULONG)0)) return E_POINTER_;
            return S_OK;
        }
        tt::SelfPin<tt::IUnknown> pin(this);
        size_t start = 0;
        {
            tt::ScopedLock l(lock_);
            start = pos_;
        }
        size_t avail = start < v_.size() ? v_.size() - start : 0;
        size_t take = (size_t)n < avail ? (size_t)n : avail;
        if (take == 0) {
            if (fetched && !tt_poke(fetched, (ULONG)0)) return E_POINTER_;
            return S_FALSE;
        }
        auto *staged = new (std::nothrow) std::vector<STATDATA_>();
        if (!staged) return E_OUTOFMEMORY_;
        tt::UnwindUndo staged_u(staged, drop_staged, false);
        if (!tt::try_vec_grow(*staged, take)) {
            staged_u.end();
            delete staged;
            return E_OUTOFMEMORY_;
        }
        for (size_t i = 0; i < take; i++) {
            STATDATA_ item = v_[start + i];
            if (item.pAdvSink && !tt::com_addref_safe(item.pAdvSink)) item.pAdvSink = nullptr;
            staged->push_back(item);
        }
        size_t copy_bytes = take * sizeof(STATDATA_);
        ULONG k = (ULONG)take;
        ULONG prev_fetched = 0;
        bool have_prev = fetched && tt_peek_copy(&prev_fetched, fetched, sizeof(prev_fetched));
        bool ok = tt_mem_writable(out, copy_bytes) && (!fetched || tt_mem_writable(fetched, sizeof *fetched));
        if (ok && fetched) ok = tt_poke(fetched, k);
        size_t done = 0;
        if (ok) {
            ok = tt_poke_copy(out, staged->data(), copy_bytes, &done);
            if (!ok) {
                if (done) tt_poke_zero(out, done);
                if (fetched && have_prev) tt_poke(fetched, prev_fetched);
            }
        }
        if (!ok) {
            while (!staged->empty()) {
                IAdviseSink_ *sink = staged->back().pAdvSink;
                staged->pop_back();
                tt::com_release_safe(sink);
            }
            staged_u.end();
            delete staged;
            return E_POINTER_;
        }
        staged_u.end();
        delete staged;
        {
            tt::ScopedLock l(lock_);
            if (pos_ == start) pos_ = start + take;
        }
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        tt::ScopedLock l(lock_);
        if (n > v_.size() - pos_) { pos_ = v_.size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(lock_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumSTATDATA_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER_;
        if (!tt_poke(out, (IEnumSTATDATA_ *)nullptr)) return E_POINTER_;
        tt::SelfPin<tt::IUnknown> pin(this);
        size_t pos;
        {
            tt::ScopedLock l(lock_);
            pos = pos_;
        }
        StatEnum *e = StatEnum::create(v_, pos);
        if (!e) return E_OUTOFMEMORY_;
        if (!tt_poke(out, static_cast<IEnumSTATDATA_ *>(e))) { e->Release(); return E_POINTER_; }
        return S_OK;
    }
};
constexpr DWORD ADVF_NODATA = 1, ADVF_PRIMEFIRST = 2, ADVF_ONLYONCE = 4;
/* Refcounted sink entries backed by tt::ComBoxNode so advise holders never invoke guest COM under lock_. */
struct SinkEntry {
    STATDATA_ sd;
    tt::ComBoxNode<IAdviseSink_> *sink;
};
struct PinnedSink {
    STATDATA_ sd;
    tt::ComBox<IAdviseSink_> sink;
};
class DataAdviseHolder final : public tt::Com<DataAdviseHolder, IDataAdviseHolder_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<SinkEntry> s_; DWORD next_ = 1;
    static void notify(IDataObject_ *data, const STATDATA_ &sd)
    {
        FORMATETC_ f = sd.formatetc;
        if (!(sd.advf & ADVF_NODATA) && data) {
            if (!tt_probe_com_iface(data, 4, true)) return;
            struct MedGuard { STGMEDIUM_ m; bool owned; };
            MedGuard *mg = static_cast<MedGuard *>(tt_heap_alloc(sizeof(MedGuard), true));
            if (!mg) return;
            tt::UnwindUndo mg_u(mg, [](void *p) {
                if (tt_unwind_ending) return;
                MedGuard *q = static_cast<MedGuard *>(p);
                STGMEDIUM_ m = q->m;
                bool owned = q->owned;
                tt_heap_free(q);
                if (owned) API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&m);
            }, false);
            HRESULT ghr = E_FAIL;
            { tt::AppCall app; ghr = data->GetData(&f, &mg->m); }
            if (ghr < 0) { mg_u.end(); tt_heap_free(mg); return; }
            mg->owned = true;
            { tt::AppCall app; sd.pAdvSink->OnDataChange(&f, &mg->m); }
            STGMEDIUM_ done_m = mg->m;
            mg_u.end();
            tt_heap_free(mg);
            API_FN("ole32", "ReleaseStgMedium", void (WINAPI *)(STGMEDIUM_ *))(&done_m);
        } else { STGMEDIUM_ m = {}; tt::AppCall app; sd.pAdvSink->OnDataChange(&f, &m); }
    }
public:
    ~DataAdviseHolder() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *h = static_cast<DataAdviseHolder *>(p);
        if (!h || tt_unwind_ending) return;
        if (!h->s_.empty()) {
            tt::UnwindUndo retry(h, destroy);
            while (!h->s_.empty()) {
                tt::ComBoxNode<IAdviseSink_> *node = h->s_.back().sink;
                h->s_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (node) node->release();
            }
            retry.end();
        }
        delete h;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDataAdviseHolder_ }); }
    HRESULT WINAPI Advise(IDataObject_ *data, FORMATETC_ *f, DWORD advf, IAdviseSink_ *sink, DWORD *conn) override
    {
        if (conn) {
            if (!tt_mem_writable(conn, sizeof *conn)) return E_POINTER_;
            DWORD z = 0;
            if (!tt_poke_copy(conn, &z, sizeof z)) return E_POINTER_;
        }
        if (!f || !sink) return E_INVALIDARG_;
        FORMATETC_ f_snap = {};
        if (!tt_peek_copy(&f_snap, f, sizeof f_snap) || !tt_probe_com_iface(sink, 8, true)) return E_INVALIDARG_;
        tt::SelfPin<tt::IUnknown> pin(this);
        STATDATA_ sd = { f_snap, advf, sink, 0 };
        sd.formatetc.ptd = nullptr;
        tt::ComBoxPin<IAdviseSink_> sink_pin(tt::ComBoxNode<IAdviseSink_>::retain(sink));
        if (!sink_pin) return E_OUTOFMEMORY_;
        bool prime = (advf & ADVF_PRIMEFIRST) && data;
        DWORD id = 0;
        bool pushed = false;
        {
            tt::ScopedLock l(lock_);
            if (tt::try_vec_grow(s_, s_.size() + 1)) {
                id = sd.dwConnection = next_++;
                tt::ComBoxNode<IAdviseSink_> *node = prime ? sink_pin.node() : sink_pin.detach();
                if (prime) node->pin();
                s_.push_back({ sd, node });
                pushed = true;
            }
        }
        if (!pushed) return E_OUTOFMEMORY_;
        if (conn && !tt_poke_copy(conn, &id, sizeof id)) {
            Unadvise(id);
            return E_POINTER_;
        }
        if (prime) {
            notify(data, sd);
            sink_pin.reset();
            if (advf & ADVF_ONLYONCE) Unadvise(id);
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD conn) override
    {
        tt::ComBoxNode<IAdviseSink_> *node = nullptr;
        {
            tt::ScopedLock l(lock_);
            for (size_t i = 0; i < s_.size(); i++)
                if (s_[i].sd.dwConnection == conn) { node = s_[i].sink; s_.erase(s_.begin() + (long)i); break; }
        }
        if (!node) return OLE_E_NOCONNECTION;
        node->release();
        return S_OK;
    }
    HRESULT WINAPI EnumAdvise(IEnumSTATDATA_ **out) override
    {
        if (!out) return E_INVALIDARG_;
        if (!tt_mem_writable(out, sizeof *out)) return E_POINTER_;
        if (!tt_poke(out, (IEnumSTATDATA_ *)nullptr)) return E_POINTER_;
        tt::BoxVec<tt::ComBox<IAdviseSink_>> snap;   /* lives across the sinks' AddRef */
        tt::BoxVec<STATDATA_> v;
        if (!snap.v || !v.v) return E_OUTOFMEMORY_;
        bool ok_snap = false;
        {
            tt::ScopedLock l(lock_);
            if (tt::try_vec_grow(*snap.v, s_.size()) && tt::try_vec_grow(*v.v, s_.size())) {
                for (const auto &e : s_) {
                    e.sink->pin();
                    snap.v->emplace_back(e.sink);
                    v.v->push_back(e.sd);
                }
                ok_snap = true;
            }
        }
        if (!ok_snap) return E_OUTOFMEMORY_;
        StatEnum *e = StatEnum::create(*v.v);
        if (!e) return E_OUTOFMEMORY_;
        if (!tt_poke(out, static_cast<IEnumSTATDATA_ *>(e))) { e->Release(); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI SendOnDataChange(IDataObject_ *data, DWORD reserved, DWORD advf) override
    {
        (void)reserved; (void)advf;
        tt::SelfPin<tt::IUnknown> pin(this);
        tt::BoxVec<PinnedSink> now;   /* lives across the sinks' OnDataChange */
        if (!now.v) return E_OUTOFMEMORY_;
        bool ok_snap = false;
        {
            tt::ScopedLock l(lock_);
            if (tt::try_vec_grow(*now.v, s_.size())) {
                for (const auto &e : s_) {
                    e.sink->pin();
                    now.v->push_back({ e.sd, tt::ComBox<IAdviseSink_>(e.sink) });
                }
                ok_snap = true;
            }
        }
        if (!ok_snap) return E_OUTOFMEMORY_;
        for (const auto &e : *now.v) {
            notify(data, e.sd);
            if (e.sd.advf & ADVF_ONLYONCE) Unadvise(e.sd.dwConnection);
        }
        return S_OK;
    }
};
class OleAdviseHolder final : public tt::Com<OleAdviseHolder, IOleAdviseHolder_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<SinkEntry> s_; DWORD next_ = 1;
    template <class F> void each(F f)
    {
        tt::SelfPin<tt::IUnknown> pin(this);
        tt::BoxVec<tt::ComBox<IAdviseSink_>> v;   /* lives across the sinks' OnRename/OnSave/OnClose */
        if (!v.v) return;
        bool ok_snap = false;
        {
            tt::ScopedLock l(lock_);
            if (tt::try_vec_grow(*v.v, s_.size())) {
                for (const auto &e : s_) {
                    e.sink->pin();
                    v.v->emplace_back(e.sink);
                }
                ok_snap = true;
            }
        }
        if (!ok_snap) return;
        for (auto &b : *v.v) {
            IAdviseSink_ *sink = b.get();
            if (sink) f(sink);
            b.reset();
        }
    }
public:
    ~OleAdviseHolder() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *h = static_cast<OleAdviseHolder *>(p);
        if (!h || tt_unwind_ending) return;
        if (!h->s_.empty()) {
            tt::UnwindUndo retry(h, destroy);
            while (!h->s_.empty()) {
                tt::ComBoxNode<IAdviseSink_> *node = h->s_.back().sink;
                h->s_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (node) node->release();
            }
            retry.end();
        }
        delete h;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOleAdviseHolder_ }); }
    HRESULT WINAPI Advise(IAdviseSink_ *sink, DWORD *conn) override
    {
        if (!conn) return E_INVALIDARG_;
        if (!tt_mem_writable(conn, sizeof *conn)) return E_POINTER_;
        DWORD z = 0;
        if (!tt_poke_copy(conn, &z, sizeof z)) return E_POINTER_;
        if (!sink || !tt_probe_com_iface(sink, 8, true)) return E_INVALIDARG_;
        tt::SelfPin<tt::IUnknown> pin(this);
        STATDATA_ sd = { { 0, nullptr, 1, -1, 0 }, 0, sink, 0 };
        tt::ComBoxPin<IAdviseSink_> sink_pin(tt::ComBoxNode<IAdviseSink_>::retain(sink));
        if (!sink_pin) return E_OUTOFMEMORY_;
        DWORD id = 0;
        bool pushed = false;
        {
            tt::ScopedLock l(lock_);
            if (tt::try_vec_grow(s_, s_.size() + 1)) {
                id = sd.dwConnection = next_++;
                s_.push_back({ sd, sink_pin.detach() });
                pushed = true;
            }
        }
        if (!pushed) return E_OUTOFMEMORY_;
        if (!tt_poke_copy(conn, &id, sizeof id)) {
            Unadvise(id);
            return E_POINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD conn) override
    {
        tt::ComBoxNode<IAdviseSink_> *node = nullptr;
        {
            tt::ScopedLock l(lock_);
            for (size_t i = 0; i < s_.size(); i++)
                if (s_[i].sd.dwConnection == conn) { node = s_[i].sink; s_.erase(s_.begin() + (long)i); break; }
        }
        if (!node) return OLE_E_NOCONNECTION;
        node->release();
        return S_OK;
    }
    HRESULT WINAPI EnumAdvise(IEnumSTATDATA_ **out) override
    {
        if (!out) return E_INVALIDARG_;
        if (!tt_mem_writable(out, sizeof *out)) return E_POINTER_;
        if (!tt_poke(out, (IEnumSTATDATA_ *)nullptr)) return E_POINTER_;
        return E_NOTIMPL;
    }
    HRESULT WINAPI SendOnRename(void *mk) override { if (!mk) return E_INVALIDARG_; each([&](IAdviseSink_ *k) { tt::AppCall app; k->OnRename(mk); }); return S_OK; }
    HRESULT WINAPI SendOnSave() override { each([](IAdviseSink_ *k) { tt::AppCall app; k->OnSave(); }); return S_OK; }
    HRESULT WINAPI SendOnClose() override { each([](IAdviseSink_ *k) { tt::AppCall app; k->OnClose(); }); return S_OK; }
};
}
static WINAPI HRESULT tt_CreateDataAdviseHolder(IDataAdviseHolder_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    if (!tt_poke(out, (IDataAdviseHolder_ *)nullptr)) return E_POINTER_;
    auto *h = new (std::nothrow) DataAdviseHolder();
    if (!h) return E_OUTOFMEMORY_;
    if (!tt_poke(out, static_cast<IDataAdviseHolder_ *>(h))) { h->Release(); return E_POINTER_; }
    return S_OK;
}
static WINAPI HRESULT tt_CreateOleAdviseHolder(IOleAdviseHolder_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    if (!tt_poke(out, (IOleAdviseHolder_ *)nullptr)) return E_POINTER_;
    auto *h = new (std::nothrow) OleAdviseHolder();
    if (!h) return E_OUTOFMEMORY_;
    if (!tt_poke(out, static_cast<IOleAdviseHolder_ *>(h))) { h->Release(); return E_POINTER_; }
    return S_OK;
}

/* ------------------------------------------------------------------ in-place menus, accelerators */
namespace {
/* HOLEMENU: an HGLOBAL with the combined menu and the six group widths (container groups 0/2/4,
 * object groups 1/3/5) */
struct ole_menu { HANDLE combined; LONG widths[6]; HWND frame, object; IOleInPlaceFrame_ *ipframe; void *active; LONG_PTR old_proc; bool object_menu; };
const WCHAR menu_prop[] = { 'T', 'T', 'O', 'l', 'e', 'M', 'e', 'n', 'u', 0 };
template <class T> T *lock(HANDLE h)
{
    if (!h || tt_GlobalSize(h) < sizeof(T)) return nullptr;
    return (T *)tt_GlobalLock(h);
}
void unlock(HANDLE h) { tt_GlobalUnlock(h); }
/* which group a top-level popup of the combined menu belongs to: odd groups are the object's */
bool popup_is_object(const ole_menu &m, HANDLE popup)
{
    FN("user32", GetMenuItemCount, int (WINAPI *)(HANDLE));
    FN("user32", GetSubMenu, HANDLE (WINAPI *)(HANDLE, int));
    int n = GetMenuItemCount_(m.combined), pos = -1;
    for (int i = 0; i < n; i++) if (GetSubMenu_(m.combined, i) == popup) { pos = i; break; }
    if (pos < 0) return false;
    for (int g = 0, start = 0; g < 6; start += m.widths[g], g++) if (pos >= start && pos < start + m.widths[g]) return g & 1;
    return false;
}
LRESULT WINAPI frame_hook(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    FN("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    FN("user32", CallWindowProcW, LRESULT (WINAPI *)(LONG_PTR, HWND, UINT, WPARAM, LPARAM));
    HANDLE hm = GetPropW_(h, menu_prop);
    ole_menu *m = hm ? lock<ole_menu>(hm) : nullptr;
    if (!m) return API_FN("user32", "DefWindowProcW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(h, msg, wp, lp);
    LONG_PTR old = m->old_proc;
    HWND obj = m->object;
    bool forward = false;
    switch (msg) {
    case 0x0117:                                         /* WM_INITMENUPOPUP */
        if (!HIWORD_(lp)) { m->object_menu = popup_is_object(*m, (HANDLE)wp); forward = m->object_menu; }
        break;
    case 0x011F:                                         /* WM_MENUSELECT */
        if (lp && (HIWORD_(wp) & 0x0010 /* MF_POPUP */)) { FN("user32", GetSubMenu, HANDLE (WINAPI *)(HANDLE, int)); m->object_menu = popup_is_object(*m, GetSubMenu_((HANDLE)lp, LOWORD_(wp))); }
        forward = m->object_menu;
        break;
    case 0x0111:                                         /* WM_COMMAND from a menu */
        if (!HIWORD_(wp) && !lp && m->object_menu) { forward = true; m->object_menu = false; }
        break;
    }
    unlock(hm);
    if (forward && obj) return API_FN("user32", "SendMessageW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(obj, msg, wp, lp);
    return CallWindowProcW_(old, h, msg, wp, lp);
}
/* as a program reads it from the window (GWLP_WNDPROC): a thunk in ole32's image (include/titania.h) */
TT_IMAGE_PROCS("ole32", wndproc_olemenu, (void *)frame_hook)
}
static WINAPI HANDLE tt_OleCreateMenuDescriptor(HANDLE combined, const LONG *widths)
{
    LONG w_snap[6];
    if (!combined || !widths || !tt_peek_copy(w_snap, widths, sizeof w_snap)) return nullptr;
    HANDLE h = tt_GlobalAlloc(0x0042, sizeof(ole_menu));
    ole_menu *m = h ? lock<ole_menu>(h) : nullptr;
    if (!m) { if (h) tt_GlobalFree(h); return nullptr; }
    m->combined = combined;
    memcpy(m->widths, w_snap, sizeof w_snap);
    unlock(h);
    return h;
}
static WINAPI HRESULT tt_OleSetMenuDescriptor(HANDLE holemenu, HWND frame, HWND object, IOleInPlaceFrame_ *ipframe, void *active);
/* a descriptor still installed on its frame comes off first: the frame's hook would read freed memory */
static WINAPI HRESULT tt_OleDestroyMenuDescriptor(HANDLE h)
{
    if (!h) return S_OK;
    HWND frame = nullptr; bool installed = false;
    if (ole_menu *m = lock<ole_menu>(h)) { frame = m->frame; installed = m->old_proc != 0; unlock(h); }
    FN("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    if (installed && frame && GetPropW_(frame, menu_prop) == h) tt_OleSetMenuDescriptor(nullptr, frame, nullptr, nullptr, nullptr);
    tt_GlobalFree(h);
    return S_OK;
}
static WINAPI HRESULT tt_OleSetMenuDescriptor(HANDLE holemenu, HWND frame, HWND object, IOleInPlaceFrame_ *ipframe, void *active)
{
    FN("user32", IsWindow, BOOL (WINAPI *)(HWND));
    FN("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    FN("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
    FN("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    FN("user32", SetWindowLongPtrW, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
    if (!frame || !IsWindow_(frame)) return E_INVALIDARG_;
    if (holemenu && (!object || !IsWindow_(object))) return E_INVALIDARG_;
    /* uninstall what is there */
    if (HANDLE cur = GetPropW_(frame, menu_prop)) {
        if (ole_menu *m = lock<ole_menu>(cur)) { SetWindowLongPtrW_(frame, -4 /* GWLP_WNDPROC */, m->old_proc); m->old_proc = 0; unlock(cur); }
        RemovePropW_(frame, menu_prop);
    }
    if (!holemenu) return S_OK;
    ole_menu *m = lock<ole_menu>(holemenu);
    if (!m) return E_INVALIDARG_;
    m->frame = frame; m->object = object; m->ipframe = ipframe; m->active = active; m->object_menu = false;
    SetPropW_(frame, menu_prop, holemenu);
    m->old_proc = SetWindowLongPtrW_(frame, -4, (LONG_PTR)frame_hook);
    unlock(holemenu);
    return S_OK;
}
namespace { struct ACCEL_ { BYTE fVirt; WORD key, cmd; }; }
static WINAPI BOOL tt_IsAccelerator(HANDLE haccel, int n, const MSG *msg, WORD *cmd)
{
    MSG msg_snap{};
    if (!haccel || n <= 0 || !msg || !tt_peek_copy(&msg_snap, msg, sizeof msg_snap)) return FALSE;
    if (cmd && !tt_mem_writable(cmd, sizeof(*cmd))) return FALSE;
    UINT m = msg_snap.message;
    if (m != 0x0100 && m != 0x0104 && m != 0x0102 && m != 0x0106) return FALSE;   /* WM_(SYS)KEYDOWN, WM_(SYS)CHAR */
    FN("user32", CopyAcceleratorTableW, int (WINAPI *)(HANDLE, ACCEL_ *, int));
    int actual = CopyAcceleratorTableW_(haccel, nullptr, 0);
    if (actual <= 0) return FALSE;
    if (n > actual) n = actual;
    std::vector<ACCEL_> t;
    if (!tt::try_vec_grow(t, (size_t)n)) return FALSE;
    t.resize((size_t)n);
    n = CopyAcceleratorTableW_(haccel, t.data(), n);
    if (n <= 0) return FALSE;
    FN("user32", GetKeyState, SHORT (WINAPI *)(int));
    BYTE mods = 0;
    if (GetKeyState_(0x10) < 0) mods |= 0x04;               /* FSHIFT */
    if (GetKeyState_(0x11) < 0) mods |= 0x08;               /* FCONTROL */
    if (m == 0x0104 || m == 0x0106 || GetKeyState_(0x12) < 0) mods |= 0x10;   /* FALT */
    bool virt = m == 0x0100 || m == 0x0104;
    for (int i = 0; i < n; i++) {
        const ACCEL_ &a = t[(size_t)i];
        if (a.fVirt & 0x01 /* FVIRTKEY */) {
            if (!virt || a.key != (WORD)msg_snap.wParam) continue;
            if ((a.fVirt & 0x1C) != mods) continue;
        } else {
            if (virt || a.key != (WORD)msg_snap.wParam) continue;
            if ((a.fVirt & 0x10) && !(mods & 0x10)) continue;
        }
        if (cmd && !tt_poke_copy(cmd, &a.cmd, sizeof a.cmd)) return FALSE;
        return TRUE;
    }
    return FALSE;
}
namespace { struct OLEINPLACEFRAMEINFO_ { UINT cb; BOOL fMDIApp; HWND hwndFrame; HANDLE haccel; UINT cAccelEntries; }; }
static WINAPI HRESULT tt_OleTranslateAccelerator(IOleInPlaceFrame_ *frame, const OLEINPLACEFRAMEINFO_ *info, MSG *msg)
{
    OLEINPLACEFRAMEINFO_ info_snap{};
    if (!frame || !info || !msg || !tt_peek_copy(&info_snap, info, sizeof info_snap) || !tt_mem_readable(msg, sizeof(*msg))) return E_INVALIDARG_;
    WORD cmd = 0;
    int entries = info_snap.cAccelEntries > 0x7fffffffu ? 0x7fffffff : (int)info_snap.cAccelEntries;
    if (!tt_IsAccelerator(info_snap.haccel, entries, msg, &cmd)) return S_FALSE;   /* the frame is not looked at */
    if (!tt_probe_com_iface(frame, 15, true)) return E_INVALIDARG_;
    tt::AppCall app;
    return frame->TranslateAccelerator(msg, cmd);
}

/* ------------------------------------------------------------------ running objects, data queries */
static WINAPI HRESULT tt_OleRun(tt::IUnknown *unk)
{
    if (!unk || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG_;
    IRunnableObject_ *r = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IRunnableObject_;
    { tt::AppCall app; qhr = unk->QueryInterface(giid, (void **)&r); }
    if (qhr < 0 || !r) return S_OK;   /* not runnable: running */
    tt::CallRefs refs;
    refs.hold(r, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IRunnableObject_ *>(p)->Release(); } });
    if (!tt_probe_com_iface(r, 5, true)) return E_INVALIDARG_;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = r->Run(nullptr); }
    return hr;
}
static WINAPI BOOL tt_OleIsRunning(tt::IUnknown *obj)
{
    if (!obj || !tt_probe_com_iface(obj, 3, true)) return FALSE;
    IRunnableObject_ *r = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IRunnableObject_;
    { tt::AppCall app; qhr = obj->QueryInterface(giid, (void **)&r); }
    if (qhr < 0 || !r) return TRUE;
    tt::CallRefs refs;
    refs.hold(r, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IRunnableObject_ *>(p)->Release(); } });
    if (!tt_probe_com_iface(r, 6, true)) return FALSE;
    BOOL b = FALSE;
    { tt::AppCall app; b = r->IsRunning(); }
    return b;
}
static WINAPI HRESULT tt_OleSetContainedObject(tt::IUnknown *unk, BOOL contained)
{
    if (!unk || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG_;
    IRunnableObject_ *r = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID giid = IID_IRunnableObject_;
    { tt::AppCall app; qhr = unk->QueryInterface(giid, (void **)&r); }
    if (qhr < 0 || !r) return S_OK;
    tt::CallRefs refs;
    refs.hold(r, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IRunnableObject_ *>(p)->Release(); } });
    if (!tt_probe_com_iface(r, 8, true)) return E_INVALIDARG_;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = r->SetContainedObject(contained); }
    return hr;
}
static WINAPI HRESULT tt_OleNoteObjectVisible(tt::IUnknown *unk, BOOL visible)
{
    if (!unk || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG_;
    return API_FN("ole32", "CoLockObjectExternal", HRESULT (WINAPI *)(tt::IUnknown *, BOOL, BOOL))(unk, visible, TRUE);
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
namespace {
using get_cf_name_fn_t = int (WINAPI *)(UINT, WCHAR *, int);
static get_cf_name_fn_t g_get_cf_name_w = nullptr;
static WINAPI __attribute__((noinline, cold)) get_cf_name_fn_t resolve_get_cf_name_w()
{
    get_cf_name_fn_t fn = (get_cf_name_fn_t)tt_builtin_lookup("user32", "GetClipboardFormatNameW");
    __atomic_store_n(&g_get_cf_name_w, fn, __ATOMIC_RELEASE);
    return fn;
}
static inline __attribute__((always_inline)) bool name_is(const WCHAR *n, const char *s)
{
    for (; *s; s++, n++) if (*n != (WCHAR)*s) return false;
    return !*n;
}
/* the formats a data object offers, by registered name or standard id */
static WINAPI __attribute__((noinline)) HRESULT query_from_data_ms(IDataObject_ *d, bool link)
{
    if (!tt_probe_com_iface(d, 9, true)) return E_INVALIDARG_;
    IEnumFORMATETC_ *e = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = d->EnumFormatEtc(1, &e); }
    if (hr < 0 || !e) return hr < 0 ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(e, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<IEnumFORMATETC_ *>(p)->Release(); } });
    if (!tt_probe_com_iface(e, 4, true)) return E_INVALIDARG_;
    int found = 0;   /* 2: embeddable / link, 1: static picture */
    FORMATETC_ fe; ULONG got = 0;
    for (;;) {
        got = 0;
        HRESULT nhr = S_FALSE;
        { tt::AppCall app; nhr = e->Next(1, &fe, &got); }
        if (nhr != S_OK || got != 1) break;
        if (fe.ptd) tt_CoTaskMemFree(fe.ptd);
        WCHAR name[128] = {};
        if (fe.cfFormat >= 0xC000) {
            get_cf_name_fn_t fn = __atomic_load_n(&g_get_cf_name_w, __ATOMIC_ACQUIRE);
            if (__builtin_expect(!fn, 0)) fn = resolve_get_cf_name_w();
            if (fn) fn(fe.cfFormat, name, 128);
        }
        if (link) {
            if (name_is(name, "Link Source")) { found = 2; break; }
        } else {
            if (name_is(name, "Embedded Object") || name_is(name, "Embed Source") ||
                name_is(name, "FileName") || name_is(name, "FileNameW")) { found = 2; break; }
            if (fe.cfFormat == 3 || fe.cfFormat == 2 || fe.cfFormat == 8 || fe.cfFormat == 14)
                found = found ? found : 1;    /* METAFILEPICT, BITMAP, DIB, ENHMETAFILE */
        }
    }
    return found == 2 ? S_OK : found == 1 ? OLE_S_STATIC : S_FALSE;
}
}
static WINAPI TT_NOSP HRESULT tt_OleQueryCreateFromData(IDataObject_ *d)
{
    if (__builtin_expect(!d, 0)) return E_INVALIDARG_;
    return query_from_data_ms(d, false);
}
static WINAPI TT_NOSP HRESULT tt_OleQueryLinkFromData(IDataObject_ *d)
{
    if (__builtin_expect(!d, 0)) return E_INVALIDARG_;
    return query_from_data_ms(d, true);
}
static WINAPI TT_NOSP BOOL tt_IsEqualGUID(const GUID *a, const GUID *b)
{
    if (!a || !b) return FALSE;
    int64_t a0, a1, b0, b1;
    if (!tt_peek_i64(a, &a0) || !tt_peek_i64((const char *)a + 8, &a1) ||
        !tt_peek_i64(b, &b0) || !tt_peek_i64((const char *)b + 8, &b1))
        return FALSE;
    return (a0 == b0 && a1 == b1) ? TRUE : FALSE;
}
static WINAPI HRESULT tt_StringFromIID(const GUID *iid, WCHAR **out)
{
    if (!iid || !out) return E_INVALIDARG_;
    GUID g{};
    if (!tt_probe_read_guid(iid, &g) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
    WCHAR *s = co_strdup((const WCHAR *)guid_str(g).c_str());
    if (!s) return E_OUTOFMEMORY_;
    if (!tt_poke(out, s)) { tt_CoTaskMemFree(s); return E_POINTER_; }
    return S_OK;
}

TT_EXPORTS("ole32", ole32_ole,
    TT_X(OleRegGetUserType), TT_X(OleRegGetMiscStatus), TT_X(OleRegEnumVerbs), TT_X(CoGetTreatAsClass), TT_X(CoTreatAsClass),
    TT_X(OleGetAutoConvert), TT_X(OleSetAutoConvert), TT_X(ReadClassStg), TT_X(WriteClassStg), TT_X(WriteFmtUserTypeStg),
    TT_X(ReadFmtUserTypeStg), TT_X(SetConvertStg), TT_X(GetConvertStg), TT_X(OleLoadFromStream), TT_X(CreateDataAdviseHolder),
    TT_X(CreateOleAdviseHolder), TT_X(OleCreateMenuDescriptor), TT_X(OleDestroyMenuDescriptor), TT_X(OleSetMenuDescriptor),
    TT_X(IsAccelerator), TT_X(OleTranslateAccelerator), TT_X(OleRun), TT_X(OleIsRunning), TT_X(OleSetContainedObject),
    TT_X(OleNoteObjectVisible), TT_X(OleQueryCreateFromData), TT_X(OleQueryLinkFromData), TT_X(IsEqualGUID), TT_X(StringFromIID))

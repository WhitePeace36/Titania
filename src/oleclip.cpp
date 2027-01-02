/*
 * ole32: the OLE clipboard on top of user32's (src/clipboard.cpp).
 *
 *  - OleSetClipboard(data) makes a hidden window of the calling thread the clipboard owner and puts
 *    every format the data object enumerates (DATADIR_GET) on the clipboard for delayed rendering,
 *    plus "Ole Private Data" (the FORMATETCs) as Windows does. WM_RENDERFORMAT asks the data object
 *    for that format and hands the clipboard a copy; WM_RENDERALLFORMATS renders everything. The data
 *    object is held until the clipboard changes hands, OleSetClipboard(NULL) or OleFlushClipboard.
 *  - OleFlushClipboard renders every format and lets go of the data object: the data stays.
 *  - OleIsCurrentClipboard: whether the object is the one we still provide.
 *  - OleGetClipboard returns a data object over the clipboard's contents (anyone's): GetData copies
 *    the clipboard data into a new HGLOBAL / stream / bitmap; EnumFormatEtc lists the clipboard
 *    formats.
 * The window belongs to the thread that called OleSetClipboard, which (as on Windows) must pump
 * messages for other threads' and processes' requests to be rendered.
 */
#include "user.h"
#include "com.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "istream.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/com_publish.h"
#include "util/istream_read.h"
#include "util/k32_alloc.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <new>
#include <vector>
#include <string.h>

#define OC_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define U32(name, ...) using name##_t = __VA_ARGS__; static void *name##_slot_; name##_t const name##_ = tt::builtin_fn<name##_t>(name##_slot_, "user32", #name)

#define CLIPBRD_E_CANT_OPEN ((HRESULT)0x800401D0)
#define CLIPBRD_E_CANT_EMPTY ((HRESULT)0x800401D1)
#define CLIPBRD_E_CANT_SET ((HRESULT)0x800401D2)
#define CLIPBRD_E_BAD_DATA ((HRESULT)0x800401D3)
#define CLIPBRD_E_CANT_CLOSE ((HRESULT)0x800401D4)
#define DV_E_FORMATETC ((HRESULT)0x80040064)
#define DV_E_CLIPFORMAT ((HRESULT)0x8004006A)
#define DV_E_TYMED ((HRESULT)0x80040069)
#define DV_E_DVASPECT ((HRESULT)0x8004006B)
#define DV_E_LINDEX ((HRESULT)0x80040068)
#define OLE_E_ADVISENOTSUPPORTED ((HRESULT)0x80040003)
#define DATA_S_SAMEFORMATETC ((HRESULT)0x00040130)
#define STG_E_MEDIUMFULL ((HRESULT)0x80030070)
#define TYMED_HGLOBAL_ 1
#define TYMED_ISTREAM_ 4
#define TYMED_ISTORAGE_ 8
#define TYMED_GDI_ 16
#define TYMED_MFPICT_ 32
#define TYMED_ENHMF_ 64

/* interfaces we call on the program's objects: outside an anonymous namespace (see CLAUDE.md) */
namespace tt_oleclip {
struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_ { DWORD tymed; HANDLE h; tt::IUnknown *pUnkForRelease; };
struct IStorage_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(const WCHAR *, DWORD, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI OpenStream(const WCHAR *, void *, DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI CreateStorage(const WCHAR *, DWORD, DWORD, DWORD, IStorage_ **) = 0;
    virtual HRESULT WINAPI OpenStorage(const WCHAR *, IStorage_ *, DWORD, void *, DWORD, IStorage_ **) = 0;
    virtual HRESULT WINAPI CopyTo(DWORD, const GUID *, void *, IStorage_ *) = 0;
    virtual HRESULT WINAPI MoveElementTo(const WCHAR *, IStorage_ *, const WCHAR *, DWORD) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
};
struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, FORMATETC_ *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_ **out) = 0;
};
struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *f) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_ *f, DWORD flags, void *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **out) = 0;
};
TT_GUID(IID_IDataObject_, 0x0000010E, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IEnumFORMATETC_, 0x00000103, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
}
using namespace tt_oleclip;

namespace {
enum { CF_BITMAP_ = 2, CF_METAFILEPICT_ = 3, CF_PALETTE_ = 9, CF_ENHMETAFILE_ = 14 };

pthread_mutex_t clip_lock = PTHREAD_MUTEX_INITIALIZER;
struct ClipBox {
    LONG refs = 1;
    IDataObject_ *p;
    explicit ClipBox(IDataObject_ *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IDataObject_ *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
void clip_undo_close(void *)
{
    U32(CloseClipboard, BOOL (WINAPI *)(void));
    CloseClipboard_();
}
void clip_undo_release_enum(void *p) { tt::com_release_safe(static_cast<IEnumFORMATETC_ *>(p)); }
class ClipRef {
    ClipBox *b_ = nullptr;
    tt::UnwindUndo undo_;
    static void undo_unpin(void *p) { if (p) static_cast<ClipBox *>(p)->unpin(); }
public:
    __attribute__((always_inline)) explicit ClipRef(ClipBox *b) : b_(b), undo_(b, undo_unpin, false) {}
    ClipRef(const ClipRef &) = delete;
    ClipRef &operator=(const ClipRef &) = delete;
    __attribute__((always_inline)) ~ClipRef() { undo_.end(); if (b_) b_->unpin(); }
};
/* Raw ClipBox* so process exit never runs COM Release() from a global destructor. */
ClipBox *clip_src;                 /* the object OleSetClipboard put on the clipboard (boxed reference) */
std::vector<FORMATETC_> clip_fmts; /* its formats, as enumerated */
HWND clip_wnd;                     /* the owner window of clip_src (guarded by clip_lock) */
static __thread HWND tls_clip_wnd; /* per-STA hidden clipboard owner window */
UINT cf_ole_private;
UINT cf_data_object;
class ClipData;
ClipData *cached_clip_data;        /* live OleGetClipboard snapshot for cached_clip_seq (non-owning) */
DWORD cached_clip_seq;             /* clipboard sequence number OleGetClipboard last read with the clipboard open */
bool cached_clip_seq_valid;

UINT ole_private_format()
{
    UINT cf = __atomic_load_n(&cf_ole_private, __ATOMIC_ACQUIRE);
    if (!cf) {
        static const WCHAR n[] = { 'O', 'l', 'e', ' ', 'P', 'r', 'i', 'v', 'a', 't', 'e', ' ', 'D', 'a', 't', 'a', 0 };
        U32(RegisterClipboardFormatW, UINT (WINAPI *)(const WCHAR *));
        cf = RegisterClipboardFormatW_(n);
        __atomic_store_n(&cf_ole_private, cf, __ATOMIC_RELEASE);
    }
    return cf;
}
UINT data_object_format()
{
    UINT cf = __atomic_load_n(&cf_data_object, __ATOMIC_ACQUIRE);
    if (!cf) {
        static const WCHAR n[] = { 'D', 'a', 't', 'a', 'O', 'b', 'j', 'e', 'c', 't', 0 };
        U32(RegisterClipboardFormatW, UINT (WINAPI *)(const WCHAR *));
        cf = RegisterClipboardFormatW_(n);
        __atomic_store_n(&cf_data_object, cf, __ATOMIC_RELEASE);
    }
    return cf;
}
DWORD tymed_for(UINT cf)
{
    switch (cf) {
    case CF_BITMAP_: case CF_PALETTE_: return TYMED_GDI_;
    case CF_METAFILEPICT_: return TYMED_MFPICT_;
    case CF_ENHMETAFILE_: return TYMED_ENHMF_;
    default: return TYMED_HGLOBAL_;
    }
}
HANDLE copy_global(HANDLE h)
{
    void *s = tt_GlobalLock(h);
    if (!s) return nullptr;
    SIZE_T n = tt_GlobalSize(h);   /* (locked: it stays that size) */
    HANDLE r = tt_GlobalAlloc(0x0042 /* GMEM_MOVEABLE | GMEM_ZEROINIT */, n ? n : 1);
    if (!r) { tt_GlobalUnlock(h); return nullptr; }
    void *d = tt_GlobalLock(r);
    if (!d) { tt_GlobalUnlock(h); tt_GlobalFree(r); return nullptr; }
    if (n) memcpy(d, s, n);
    tt_GlobalUnlock(h);
    tt_GlobalUnlock(r);
    return r;
}
/* a CF_METAFILEPICT block holds a metafile handle: a copy gets its own metafile (bug: copy_global shared it between
 * two owners that each delete it, so the clipboard or the program was left with a dead or reused hMF) */
HANDLE copy_mfpict(HANDLE h) { return ((HANDLE (WINAPI *)(HANDLE, WORD, UINT))OC_API("ole32", "OleDuplicateData"))(h, CF_METAFILEPICT_, 0); }
void free_clip_handle(DWORD tymed, HANDLE h)
{
    if (!h) return;
    if (tymed == TYMED_MFPICT_) {   /* its metafile, then the block */
        STGMEDIUM_ m = { TYMED_MFPICT_, h, nullptr };
        ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&m);
    } else if (tymed == TYMED_GDI_) {
        if (auto fn = (BOOL (WINAPI *)(HANDLE))OC_API("gdi32", "DeleteObject")) fn(h);
    } else if (tymed == TYMED_ENHMF_) {
        if (auto fn = (BOOL (WINAPI *)(HANDLE))OC_API("gdi32", "DeleteEnhMetaFile")) fn(h);
    } else {
        tt_GlobalFree(h);
    }
}
/* a medium from the data object -> a handle the clipboard can own (caller retains STGMEDIUM ownership) */
HANDLE medium_to_clip(UINT cf, STGMEDIUM_ &m)
{
    HANDLE h = nullptr;
    switch (m.tymed) {
    case TYMED_HGLOBAL_: h = copy_global(m.h); break;
    case TYMED_ISTREAM_: {
        /* the program's stream from its start up to its size (Stat), never a Read at its end (the Guild Wars 2 crash
         * class: bug, 4 KiB reads until one returned nothing); without a size, until a Read returns nothing. As Wine,
         * the program's position is put back; a stream that cannot seek is read from where it is to its size */
        IStream_ *s = (IStream_ *)m.h;
        if (!tt_probe_com_slots(s, { 3 })) break;
        tt::Box<tt::TryBuf> buf;
        if (!buf) break;
        STATSTG_ st = {};
        uint64_t left = ~0ull;
        if (tt_istream_stat(s, &st, sizeof(st), 1 /* STATFLAG_NONAME */) >= 0) left = st.cbSize;
        uint64_t old = 0;
        bool have_old = false;
        if (tt_probe_com_slots(s, { 5 })) {
            have_old = tt_istream_seek(s, 0, 1 /* STREAM_SEEK_CUR */, &old) >= 0;
            if (tt_istream_seek(s, 0, 0 /* STREAM_SEEK_SET */, nullptr) < 0 && left != ~0ull)
                left = have_old && old < left ? left - old : 0;
        }
        HRESULT rhr = tt_istream_read_all(s, *buf, left);
        if (have_old) tt_istream_seek(s, (int64_t)old, 0 /* STREAM_SEEK_SET */, nullptr);
        if (rhr >= 0) {
            h = tt_GlobalAlloc(0x0042, buf->size() ? buf->size() : 1);
            if (h) {
                void *d = tt_GlobalLock(h);
                if (!d) { tt_GlobalFree(h); h = nullptr; }
                else {
                    if (buf->size()) memcpy(d, buf->data(), buf->size());
                    tt_GlobalUnlock(h);
                }
            }
        }
        break;
    }
    case TYMED_ISTORAGE_: {
        if (!m.h || !tt_probe_com_slots(m.h, { 7 })) break;
        void *lb = nullptr;
        IStorage_ *dst = nullptr;
        if (((HRESULT (WINAPI *)(HANDLE, BOOL, void **))OC_API("ole32", "CreateILockBytesOnHGlobal"))(nullptr, FALSE, &lb) >= 0 && lb) {
            tt::CallRefs refs;
            refs.hold((tt::IUnknown *)lb);
            HANDLE hg = nullptr;
            ((HRESULT (WINAPI *)(void *, HANDLE *))OC_API("ole32", "GetHGlobalFromILockBytes"))(lb, &hg);
            if (hg) refs.hold(hg, [](void *p) { tt_GlobalFree((HANDLE)p); });
            HRESULT chr = E_FAIL;
            if (((HRESULT (WINAPI *)(void *, DWORD, DWORD, IStorage_ **))OC_API("ole32", "StgCreateDocfileOnILockBytes"))(lb, 0x1012 /* STGM_CREATE|STGM_READWRITE|STGM_SHARE_EXCLUSIVE */, 0, &dst) >= 0 && dst) {
                refs.hold(dst);
                { tt::AppCall app; chr = ((IStorage_ *)m.h)->CopyTo(0, nullptr, nullptr, dst); }
                if (chr >= 0) dst->Commit(0);
                refs.undo(dst);
            }
            if (chr >= 0 && hg) {
                refs.give(hg);
                h = hg;
            }
        }
        break;
    }
    case TYMED_GDI_:
        if (cf == CF_BITMAP_) h = ((HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))OC_API("user32", "CopyImage"))(m.h, 0 /* IMAGE_BITMAP */, 0, 0, 0);
        else h = ((HANDLE (WINAPI *)(HANDLE, WORD, UINT))OC_API("ole32", "OleDuplicateData"))(m.h, (WORD)cf, 0);
        break;
    case TYMED_MFPICT_: h = copy_mfpict(m.h); break;
    case TYMED_ENHMF_: {
        auto cemf = (HANDLE (WINAPI *)(HANDLE, const WCHAR *))OC_API("gdi32", "CopyEnhMetaFileW");
        h = cemf ? cemf(m.h, nullptr) : nullptr;
        break;
    }
    }
    return h;
}
/* asks src for one format and gives it to the open clipboard */
bool render_one(IDataObject_ *src, const FORMATETC_ &f0)
{
    FORMATETC_ f = f0;
    f.tymed &= TYMED_HGLOBAL_ | TYMED_ISTREAM_ | TYMED_ISTORAGE_ | TYMED_GDI_ | TYMED_MFPICT_ | TYMED_ENHMF_;
    if (!f.tymed) return false;
    U32(SetClipboardData, HANDLE (WINAPI *)(UINT, HANDLE));
    /* For TYMED_ISTORAGE-only formats, create a docfile on HGLOBAL and try GetDataHere first. */
    if ((f.tymed & TYMED_ISTORAGE_) && !(f.tymed & (TYMED_HGLOBAL_ | TYMED_ISTREAM_))) {
        void *lb = nullptr;
        IStorage_ *stg = nullptr;
        if (((HRESULT (WINAPI *)(HANDLE, BOOL, void **))OC_API("ole32", "CreateILockBytesOnHGlobal"))(nullptr, FALSE, &lb) >= 0 && lb) {
            tt::CallRefs refs;
            refs.hold((tt::IUnknown *)lb);
            HANDLE hg = nullptr;
            ((HRESULT (WINAPI *)(void *, HANDLE *))OC_API("ole32", "GetHGlobalFromILockBytes"))(lb, &hg);
            if (hg) refs.hold(hg, [](void *p) { tt_GlobalFree((HANDLE)p); });
            HRESULT ghr = E_FAIL;
            if (((HRESULT (WINAPI *)(void *, DWORD, DWORD, IStorage_ **))OC_API("ole32", "StgCreateDocfileOnILockBytes"))(lb, 0x1012, 0, &stg) >= 0 && stg) {
                refs.hold(stg);
                STGMEDIUM_ mh = {};
                mh.tymed = TYMED_ISTORAGE_;
                mh.h = (HANDLE)stg;
                FORMATETC_ fh = f;
                fh.tymed = TYMED_ISTORAGE_;
                if (tt_probe_com_slots(src, { 4 })) { tt::AppCall app; ghr = src->GetDataHere(&fh, &mh); }
                if (ghr >= 0) stg->Commit(0);
                refs.undo(stg);
            }
            refs.undo(lb);
            if (ghr >= 0 && hg) {
                refs.give(hg);
                if (SetClipboardData_(f.cfFormat, hg)) return true;
                tt_GlobalFree(hg);
                return false;
            }
        }
    }
    /* For TYMED_ISTREAM-only formats, Windows creates an HGLOBAL stream and asks GetDataHere first. */
    if ((f.tymed & TYMED_ISTREAM_) && !(f.tymed & TYMED_HGLOBAL_)) {
        void *stm = nullptr;
        if (((HRESULT (WINAPI *)(HANDLE, BOOL, void **))OC_API("ole32", "CreateStreamOnHGlobal"))(nullptr, FALSE, &stm) >= 0 && stm) {
            tt::CallRefs refs;
            refs.hold((IStream_ *)stm);
            HANDLE hg = nullptr;
            ((HRESULT (WINAPI *)(void *, HANDLE *))OC_API("ole32", "GetHGlobalFromStream"))(stm, &hg);
            if (hg) refs.hold(hg, [](void *p) { tt_GlobalFree((HANDLE)p); });
            STGMEDIUM_ mh = {};
            mh.tymed = TYMED_ISTREAM_;
            mh.h = (HANDLE)stm;
            FORMATETC_ fh = f;
            fh.tymed = TYMED_ISTREAM_;
            HRESULT ghr = E_FAIL;
            if (tt_probe_com_slots(src, { 4 })) { tt::AppCall app; ghr = src->GetDataHere(&fh, &mh); }
            refs.undo(stm);
            if (ghr >= 0 && hg) {
                refs.give(hg);
                if (SetClipboardData_(f.cfFormat, hg)) return true;
                tt_GlobalFree(hg);
                return false;
            }
        }
    }
    struct MedGuard {
        STGMEDIUM_ m;
        bool owned;
        DWORD clip_tymed;
        HANDLE clip_h;
        static void drain(void *p)
        {
            MedGuard *q = static_cast<MedGuard *>(p);
            if (!q) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo cont(q, drain);
                if (q->owned) {
                    STGMEDIUM_ m = q->m;
                    q->owned = false;
                    ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&m);
                }
                if (q->clip_h) {
                    DWORD t = q->clip_tymed;
                    HANDLE ch = q->clip_h;
                    q->clip_h = nullptr;
                    free_clip_handle(t, ch);
                }
                cont.end();
            }
            tt_heap_free(q);
        }
    };
    auto *mg = (MedGuard *)tt_heap_alloc(sizeof(MedGuard), true);
    if (!mg) return false;
    tt::UnwindUndo mg_u(mg, MedGuard::drain, false);
    if (!tt_probe_com_slots(src, { 3 })) { mg_u.end(); tt_heap_free(mg); return false; }
    HRESULT hr;
    { tt::AppCall app; hr = src->GetData(&f, &mg->m); }
    if (hr < 0 && (f.tymed & TYMED_HGLOBAL_)) { mg->m = {}; f.tymed = TYMED_HGLOBAL_; tt::AppCall app; hr = src->GetData(&f, &mg->m); }
    if (hr < 0) { mg_u.end(); tt_heap_free(mg); return false; }
    mg->owned = true;
    mg->clip_tymed = mg->m.tymed;
    mg->clip_h = medium_to_clip(f.cfFormat, mg->m);
    STGMEDIUM_ done_m = mg->m;
    mg->owned = false;
    ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&done_m);
    DWORD tymed = mg->clip_tymed;
    HANDLE h = mg->clip_h;
    mg->clip_h = nullptr;
    mg_u.end();
    tt_heap_free(mg);
    if (!h) return false;
    if (SetClipboardData_(f.cfFormat, h)) return true;
    free_clip_handle(tymed, h);
    return false;
}
void release_src_locked(ClipBox **out) { *out = clip_src; clip_src = nullptr; clip_wnd = nullptr; clip_fmts.clear(); }

LRESULT WINAPI clip_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case 0x0305: {                                   /* WM_RENDERFORMAT */
        ClipBox *box = nullptr;
        FORMATETC_ f = { (WORD)wp, nullptr, 1, -1, tymed_for((UINT)wp) };
        {
            tt::SysvScopedLock lk(clip_lock);
            box = (clip_wnd == h) ? clip_src : nullptr;
            if (box) box->pin();
            for (const auto &e : clip_fmts) if (e.cfFormat == (WORD)wp) { f = e; break; }
        }
        if (box) { ClipRef ref(box); render_one(box->p, f); }
        return 0;
    }
    case 0x0306: {                                   /* WM_RENDERALLFORMATS */
        tt::BoxVec<FORMATETC_> fmts;
        ClipBox *box = nullptr;
        bool fmts_ok = false;
        {
            tt::SysvScopedLock lk(clip_lock);
            box = (clip_wnd == h) ? clip_src : nullptr;
            if (box) box->pin();
            if (fmts.v && tt::try_vec_grow(*fmts.v, clip_fmts.size())) {
                *fmts.v = clip_fmts;
                fmts_ok = true;
            }
        }
        if (!box) return 0;
        ClipRef ref(box);
        if (!fmts_ok) return 0;
        U32(OpenClipboard, BOOL (WINAPI *)(HWND));
        U32(CloseClipboard, BOOL (WINAPI *)(void));
        if (OpenClipboard_(h)) {
            tt::UnwindUndo close_undo(nullptr, clip_undo_close, false);
            for (const auto &f : *fmts.v) render_one(box->p, f);
            close_undo.end();
            CloseClipboard_();
        }
        return 0;
    }
    case 0x0307: {                                   /* WM_DESTROYCLIPBOARD: someone else owns it now */
        ClipBox *old = nullptr;
        { tt::SysvScopedLock lk(clip_lock); if (clip_wnd == h) release_src_locked(&old); }
        if (old) old->unpin();
        return 0;
    }
    }
    return ((LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))OC_API("user32", "DefWindowProcW"))(h, msg, wp, lp);
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("ole32", wndproc_clip, (void *)clip_wndproc)
TT_IMAGE_PROCS("combase", wndproc_clip_cb, (void *)clip_wndproc)
HWND owner_window()
{
    U32(IsWindow, BOOL (WINAPI *)(HWND));
    if (tls_clip_wnd && IsWindow_(tls_clip_wnd)) return tls_clip_wnd;
    static const WCHAR cls[] = { 'C', 'L', 'I', 'P', 'B', 'R', 'D', 'W', 'N', 'D', 'C', 'L', 'A', 'S', 'S', 0 };
    struct WNDCLASSW_ { UINT style; void *proc; int ce, we; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    static bool ole32_loaded;
    if (!__atomic_load_n(&ole32_loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("ole32.dll", nullptr))
            __atomic_store_n(&ole32_loaded, true, __ATOMIC_RELEASE);
    }
    static pthread_once_t clip_cls_once = PTHREAD_ONCE_INIT;
    pthread_once(&clip_cls_once, [] {
        WNDCLASSW_ wc = {}; wc.proc = (void *)clip_wndproc; wc.name = cls;
        ((WORD (WINAPI *)(const WNDCLASSW_ *))OC_API("user32", "RegisterClassW"))(&wc);
    });
    HWND w = ((HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *))
        OC_API("user32", "CreateWindowExW"))(0, cls, cls, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
    if (w) tls_clip_wnd = w;
    return w;
}

/* ---- the data object OleGetClipboard returns: the clipboard's current contents ---- */
class FormatList final : public tt::Com<FormatList, IEnumFORMATETC_> {
    std::vector<FORMATETC_> f_;
    std::atomic<size_t> pos_{0};
public:
    explicit FormatList(std::vector<FORMATETC_> f) : f_(std::move(f)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFORMATETC_ }); }
    HRESULT WINAPI Next(ULONG n, FORMATETC_ *out, ULONG *fetched) override
    {
        if (!out || (n > 1 && !fetched)) return E_INVALIDARG;
        if (n && !tt_probe_write_array(out, n, sizeof(FORMATETC_))) return E_POINTER;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
        if (fetched && !tt::com_poke_u32_ms(fetched, 0u)) return E_POINTER;
        size_t start = pos_.load(std::memory_order_acquire), take = 0, end = 0;
        for (;;) {
            size_t avail = start < f_.size() ? f_.size() - start : 0;
            take = (size_t)n < avail ? (size_t)n : avail;
            end = start + take;
            if (!take || pos_.compare_exchange_weak(start, end, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }
        if (!take) return n == 0 ? S_OK : S_FALSE;
        ULONG got = (ULONG)take;
        const size_t copy_bytes = take * sizeof(FORMATETC_);
        bool ok = !fetched || tt::com_poke_u32_ms(fetched, got);
        bool wrote_out = false;
        if (ok) {
            wrote_out = true;
            ok = tt_poke_copy(out, f_.data() + start, copy_bytes);
        }
        if (!ok) {
            size_t expected = end;
            pos_.compare_exchange_strong(expected, start, std::memory_order_acq_rel, std::memory_order_relaxed);
            if (wrote_out) tt_poke_zero_rollback(out, copy_bytes);
            if (fetched) (void)tt::com_poke_u32_ms(fetched, 0u);
            return E_POINTER;
        }
        return got == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        size_t cur = pos_.load(std::memory_order_acquire);
        for (;;) {
            size_t rem = cur < f_.size() ? f_.size() - cur : 0;
            bool ok = (size_t)n <= rem;
            size_t next = ok ? cur + (size_t)n : f_.size();
            if (pos_.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                return ok ? S_OK : S_FALSE;
        }
    }
    HRESULT WINAPI Reset() override { pos_.store(0, std::memory_order_release); return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IEnumFORMATETC_ *)nullptr)) return E_POINTER;
        FormatList *e = new (std::nothrow) FormatList(f_);
        if (!e) return E_OUTOFMEMORY;
        e->pos_.store(pos_.load(std::memory_order_acquire), std::memory_order_relaxed);
        if (!tt_poke(out, static_cast<IEnumFORMATETC_ *>(e))) { e->Release(); return E_POINTER; }
        return S_OK;
    }
};
bool open_clipboard()
{
    U32(OpenClipboard, BOOL (WINAPI *)(HWND));
    for (int i = 0; i < 20; i++) { if (OpenClipboard_(nullptr)) return true; ((void (WINAPI *)(DWORD))OC_API("kernel32", "Sleep"))(5); }
    return false;
}
class ClipData final : public IDataObject_ {
    LONG cd_refs_ = 1;
    ClipBox *latched_ = nullptr;
    bool latched_tried_ = false;
    ClipBox *get_live_src()
    {
        ClipBox *cand = nullptr;
        HWND ow = nullptr;
        {
            tt::SysvScopedLock lk(clip_lock);
            if (latched_) {
                ClipBox *b = latched_;
                b->pin();
                return b;
            }
            if (latched_tried_) return nullptr;
            cand = clip_src;
            ow = clip_wnd;
            if (cand && ow) {
                cand->pin();
            } else {
                latched_tried_ = true;
                return nullptr;
            }
        }
        tt::UnwindUndo cand_undo(cand, [](void *p) { static_cast<ClipBox *>(p)->unpin(); });
        U32(GetClipboardOwner, HWND (WINAPI *)(void));
        bool match = (GetClipboardOwner_() == ow);
        cand_undo.end();
        ClipBox *drop = nullptr;
        ClipBox *ret = nullptr;
        {
            tt::SysvScopedLock lk(clip_lock);
            if (latched_) {
                drop = cand;
                ret = latched_;
                ret->pin();
            } else if (latched_tried_) {
                drop = cand;
            } else {
                latched_tried_ = true;
                if (match) {
                    latched_ = cand; /* takes cand's pin */
                    ret = cand;
                    ret->pin();      /* returned to caller */
                } else {
                    drop = cand;
                }
            }
        }
        if (drop) drop->unpin();
        return ret;
    }
    HRESULT check(const FORMATETC_ *f, DWORD *tymed)
    {
        if (!f) return E_INVALIDARG;
        if (f->dwAspect != 1 /* DVASPECT_CONTENT */) return DV_E_FORMATETC;
        if (f->lindex != -1) return DV_E_FORMATETC;
        U32(IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
        if (!IsClipboardFormatAvailable_(f->cfFormat)) return DV_E_CLIPFORMAT;
        DWORD want = tymed_for(f->cfFormat);
        if (want == TYMED_HGLOBAL_) want |= TYMED_ISTREAM_ | TYMED_ISTORAGE_;
        if (!(f->tymed & want)) return DV_E_TYMED;
        DWORD matched = f->tymed & want;
        if (matched & TYMED_HGLOBAL_) *tymed = TYMED_HGLOBAL_;
        else if (matched & TYMED_ISTREAM_) *tymed = TYMED_ISTREAM_;
        else *tymed = matched;
        return S_OK;
    }
public:
    ClipData() = default;
    ~ClipData() = default;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&cd_refs_, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&cd_refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&cd_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&cd_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) TT_COM_COLD({
            {
                tt::SysvScopedLock lk(clip_lock);
                if (cached_clip_data == this) cached_clip_data = nullptr;
            }
            ClipBox *b = latched_;
            latched_ = nullptr;
            delete this;
            if (b && !tt_unwind_ending) b->unpin();
        });
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID giid;
        memcpy(&giid, piid, sizeof(GUID));
        if (giid == IID_IUnknown || giid == IID_IDataObject_) { AddRef(); *out = static_cast<IDataObject_ *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) override
    {
        STGMEDIUM_ z = {};
        if (!m || !tt_mem_writable(m, sizeof(*m)) || !tt_poke_copy(m, &z, sizeof(z))) return E_INVALIDARG;
        FORMATETC_ lf = {};
        if (!f || !tt_peek_copy(&lf, f, sizeof(lf))) return E_INVALIDARG;
        if (ClipBox *b = get_live_src()) {
            ClipRef ref(b);
            HRESULT lhr = E_FAIL;
            if (tt_probe_com_slots(b->p, { 3 })) {
                tt::AppCall app;
                lhr = b->p->GetData(f, m);
            }
            if (lhr >= 0) return lhr;
            if (!tt_poke_copy(m, &z, sizeof(z))) return E_POINTER;
            U32(IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
            if (lf.dwAspect != 1 || lf.lindex != -1 || !IsClipboardFormatAvailable_(lf.cfFormat)) return lhr;
        }
        DWORD ty; HRESULT hr = check(&lf, &ty);
        if (hr < 0) return hr == DV_E_CLIPFORMAT ? DV_E_FORMATETC : hr;
        if (!open_clipboard()) return CLIPBRD_E_CANT_OPEN;
        tt::UnwindUndo close_undo(nullptr, clip_undo_close, false);
        U32(GetClipboardData, HANDLE (WINAPI *)(UINT));
        U32(CloseClipboard, BOOL (WINAPI *)(void));
        HANDLE h = GetClipboardData_(lf.cfFormat), r = nullptr;
        if (h) {
            if (ty == TYMED_GDI_) r = ((HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))OC_API("user32", "CopyImage"))(h, 0, 0, 0, 0);
            else if (ty == TYMED_ENHMF_) { auto c = (HANDLE (WINAPI *)(HANDLE, const WCHAR *))OC_API("gdi32", "CopyEnhMetaFileW"); r = c ? c(h, nullptr) : nullptr; }
            else if (ty == TYMED_MFPICT_) r = copy_mfpict(h);
            else r = copy_global(h);
        }
        close_undo.end();
        CloseClipboard_();
        if (!r) return DV_E_FORMATETC;
        STGMEDIUM_ res = {};
        if (ty == TYMED_ISTREAM_) {
            void *s = nullptr;
            hr = ((HRESULT (WINAPI *)(HANDLE, BOOL, void **))OC_API("ole32", "CreateStreamOnHGlobal"))(r, TRUE, &s);
            if (hr < 0) { tt_GlobalFree(r); return hr; }
            res.tymed = TYMED_ISTREAM_; res.h = (HANDLE)s;
        } else if (ty == TYMED_ISTORAGE_) {
            void *lb = nullptr;
            IStorage_ *stg = nullptr;
            hr = ((HRESULT (WINAPI *)(HANDLE, BOOL, void **))OC_API("ole32", "CreateILockBytesOnHGlobal"))(r, TRUE, &lb);
            if (hr < 0 || !lb) { tt_GlobalFree(r); return E_FAIL; }
            hr = ((HRESULT (WINAPI *)(void *, void *, DWORD, void *, DWORD, IStorage_ **))OC_API("ole32", "StgOpenStorageOnILockBytes"))(
                lb, nullptr, 0x12 /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */, nullptr, 0, &stg);
            ((tt::IUnknown *)lb)->Release();
            if (hr < 0 || !stg) return E_FAIL;
            res.tymed = TYMED_ISTORAGE_; res.h = (HANDLE)stg;
        } else {
            res.tymed = ty; res.h = r;
        }
        if (!tt_poke_copy(m, &res, sizeof(res))) {
            ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&res);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) override
    {
        FORMATETC_ lf = {};
        STGMEDIUM_ lm = {};
        if (!f || !m || !tt_peek_copy(&lf, f, sizeof(lf)) || !tt_peek_copy(&lm, m, sizeof(lm))) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(static_cast<IDataObject_ *>(this));
        if (ClipBox *b = get_live_src()) {
            ClipRef ref(b);
            FORMATETC_ cf = lf;
            if (!cf.tymed) cf.tymed = lm.tymed;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(b->p, { 4 })) {
                tt::AppCall app;
                hr = b->p->GetDataHere(&cf, m);
            }
            if (hr >= 0) return hr;
            /* If source doesn't support GetDataHere directly for this tymed, fall through to clipboard/GetData conversion. */
        }
        if (lm.tymed != TYMED_HGLOBAL_ && lm.tymed != TYMED_ISTREAM_ && lm.tymed != TYMED_ISTORAGE_) return DV_E_TYMED;
        if (!lm.h) return E_INVALIDARG;
        U32(IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
        if (!IsClipboardFormatAvailable_(lf.cfFormat)) return DV_E_FORMATETC;
        if (lm.tymed == TYMED_ISTORAGE_) {
            FORMATETC_ g = lf; g.tymed = TYMED_ISTORAGE_;
            STGMEDIUM_ tmp = {};
            HRESULT hr = GetData(&g, &tmp);
            if (hr < 0) return hr;
            if (tmp.tymed != TYMED_ISTORAGE_ || !tmp.h) {
                ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&tmp);
                return E_FAIL;
            }
            tt::IUnknown *rel = tmp.pUnkForRelease ? tmp.pUnkForRelease : (tt::IUnknown *)tmp.h;
            tt::UnwindUndo tmp_undo(rel, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }, false);
            if (!tt_probe_com_slots(tmp.h, { 7 }) || !tt_probe_com_slots(lm.h, {})) hr = E_INVALIDARG;
            else { tt::AppCall app; hr = ((IStorage_ *)tmp.h)->CopyTo(0, nullptr, nullptr, (IStorage_ *)lm.h); }
            tmp_undo.end();
            ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&tmp);
            return hr < 0 ? hr : S_OK;
        }
        FORMATETC_ g = lf; g.tymed = TYMED_HGLOBAL_;
        STGMEDIUM_ tmp = {};
        HRESULT hr = GetData(&g, &tmp);
        if (hr < 0) return hr;
        if (tmp.tymed != TYMED_HGLOBAL_ || !tmp.h) {
            ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&tmp);
            return E_FAIL;
        }
        SIZE_T n = tt_GlobalSize(tmp.h);
        void *s = tt_GlobalLock(tmp.h);
        if (!s) {
            ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&tmp);
            return E_OUTOFMEMORY;
        }
        if (lm.tymed == TYMED_HGLOBAL_) {
            if (tt_GlobalSize(lm.h) < n) hr = STG_E_MEDIUMFULL;
            else {
                void *d = tt_GlobalLock(lm.h);
                if (!d) hr = E_OUTOFMEMORY;
                else { memcpy(d, s, n); tt_GlobalUnlock(lm.h); }
            }
        } else {
            if (!tt_probe_com_slots(lm.h, { 4 })) hr = E_INVALIDARG;
            else {
                tt::UnwindUndo med_undo(
                    tmp.pUnkForRelease ? (void *)tmp.pUnkForRelease : (void *)tmp.h,
                    tmp.pUnkForRelease
                        ? [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
                        : [](void *p) { tt_GlobalFree((HANDLE)p); },
                    false);
                tt::UnwindUndo lock_undo((void *)tmp.h, [](void *p) { tt_GlobalUnlock((HANDLE)p); }, false);
                hr = tt_istream_write_exact(lm.h, s, (size_t)n);
                lock_undo.end();
                med_undo.end();
            }
        }
        tt_GlobalUnlock(tmp.h);
        ((void (WINAPI *)(STGMEDIUM_ *))OC_API("ole32", "ReleaseStgMedium"))(&tmp);
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI QueryGetData(FORMATETC_ *f) override
    {
        FORMATETC_ lf = {};
        if (!f || !tt_peek_copy(&lf, f, sizeof(lf))) return E_INVALIDARG;
        if (lf.dwAspect != 1 /* DVASPECT_CONTENT */) return DV_E_FORMATETC;
        if (lf.lindex != -1) return DV_E_FORMATETC;
        U32(IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
        if (!IsClipboardFormatAvailable_(lf.cfFormat)) return DV_E_CLIPFORMAT;
        return S_OK;
    }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) override
    {
        FORMATETC_ lf = {};
        if (!in || !out || !tt_peek_copy(&lf, in, sizeof(lf))) return E_INVALIDARG;
        lf.ptd = nullptr;
        if (!tt_poke_copy(out, &lf, sizeof(lf))) return E_POINTER;
        return DATA_S_SAMEFORMATETC;
    }
    HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) override
    {
        FORMATETC_ lf = {};
        STGMEDIUM_ lm = {};
        if (!f || !m || !tt_peek_copy(&lf, f, sizeof(lf)) || !tt_peek_copy(&lm, m, sizeof(lm))) return E_INVALIDARG;
        if (release && !tt_mem_writable(m, sizeof(*m))) return E_INVALIDARG;
        if (lf.dwAspect != 1 /* DVASPECT_CONTENT */) return DV_E_DVASPECT;
        if (lf.lindex != -1) return DV_E_LINDEX;
        if (!(lm.tymed & (TYMED_HGLOBAL_ | TYMED_ISTREAM_ | TYMED_GDI_ | TYMED_MFPICT_ | TYMED_ENHMF_))) return DV_E_TYMED;
        ClipBox *box = nullptr;
        HWND w = nullptr;
        {
            tt::SysvScopedLock lk(clip_lock);
            box = clip_src;
            if (box) box->pin();
            w = clip_wnd;
        }
        U32(GetClipboardOwner, HWND (WINAPI *)(void));
        if (!box || !w || GetClipboardOwner_() != w) {
            if (box) box->unpin();
            return E_NOTIMPL;
        }
        ClipRef ref(box);
        HRESULT shr = E_NOTIMPL;
        if (tt_probe_com_slots(box->p, { 7 })) { tt::AppCall app; shr = box->p->SetData(f, m, release); }
        return shr;
    }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (IEnumFORMATETC_ *)nullptr)) return E_POINTER;
        if (dir != 1 /* DATADIR_GET */) return E_NOTIMPL;
        if (!open_clipboard()) return CLIPBRD_E_CANT_OPEN;
        U32(EnumClipboardFormats, UINT (WINAPI *)(UINT));
        U32(GetClipboardOwner, HWND (WINAPI *)(void));
        U32(CloseClipboard, BOOL (WINAPI *)(void));
        HWND owner = GetClipboardOwner_();
        std::vector<FORMATETC_> v;
        bool oom = false;
        {
            tt::SysvScopedLock lk(clip_lock);
            if (clip_wnd && owner == clip_wnd && !clip_fmts.empty()) {
                if (!tt::try_vec_grow(v, clip_fmts.size())) oom = true;
                else v = clip_fmts;
            }
        }
        if (oom) {
            CloseClipboard_();
            return E_OUTOFMEMORY;
        }
        if (v.empty()) {
            UINT priv = ole_private_format(), dobj = data_object_format();
            U32(GetClipboardData, HANDLE (WINAPI *)(UINT));
            U32(IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
            if (priv) {
                if (HANDLE hp = GetClipboardData_(priv)) {
                    SIZE_T sz = tt_GlobalSize(hp);
                    if (sz >= 8) {
                        const uint32_t *p = (const uint32_t *)tt_GlobalLock(hp);
                        if (p) {
                            uint32_t count = p[0];
                            if (p[1] == 0 && (size_t)count <= (sz - 8) / 16 && sz == 8 + (size_t)count * 16) {
                                for (uint32_t i = 0; i < count; i++) {
                                    FORMATETC_ fe = {};
                                    fe.cfFormat = (WORD)p[2 + i * 4];
                                    fe.dwAspect = p[3 + i * 4];
                                    fe.lindex = (LONG)(int32_t)p[4 + i * 4];
                                    fe.tymed = p[5 + i * 4];
                                    if (fe.cfFormat != priv && fe.cfFormat != dobj &&
                                        IsClipboardFormatAvailable_(fe.cfFormat)) {
                                        if (!tt::try_vec_grow(v, v.size() + 1u)) { oom = true; break; }
                                        v.push_back(fe);
                                    }
                                }
                            }
                            tt_GlobalUnlock(hp);
                        }
                    }
                }
            }
            if (!oom) {
                for (UINT cf = EnumClipboardFormats_(0); cf; cf = EnumClipboardFormats_(cf)) {
                    if (cf == priv || cf == dobj) continue;
                    bool dup = false;
                    for (const FORMATETC_ &e : v) if (e.cfFormat == (WORD)cf) { dup = true; break; }
                    if (!dup) {
                        DWORD ty = tymed_for(cf);
                        if (ty == TYMED_HGLOBAL_) ty |= TYMED_ISTREAM_;
                        if (!tt::try_vec_grow(v, v.size() + 1u)) { oom = true; break; }
                        v.push_back({ (WORD)cf, nullptr, 1, -1, ty });
                    }
                }
            }
        }
        CloseClipboard_();
        if (oom) return E_OUTOFMEMORY;
        FormatList *fl = new (std::nothrow) FormatList(std::move(v));
        if (!fl) return E_OUTOFMEMORY;
        if (!tt_poke(out, static_cast<IEnumFORMATETC_ *>(fl))) { fl->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI DAdvise(FORMATETC_ *, DWORD, void *, DWORD *) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT WINAPI DUnadvise(DWORD) override { return OLE_E_ADVISENOTSUPPORTED; }
    HRESULT WINAPI EnumDAdvise(void **out) override { if (out) tt_poke(out, (void *)nullptr); return OLE_E_ADVISENOTSUPPORTED; }
};
}   // namespace

static WINAPI HRESULT tt_OleSetClipboard(IDataObject_ *data)
{
    extern bool tt_ole_initialized(void);
    if (!tt_ole_initialized()) return (HRESULT)0x800401F0; /* CO_E_NOTINITIALIZED */
    if (data && !tt_probe_com_slots(data, { 8 })) return E_INVALIDARG;
    U32(OpenClipboard, BOOL (WINAPI *)(HWND));
    U32(EmptyClipboard, BOOL (WINAPI *)(void));
    U32(CloseClipboard, BOOL (WINAPI *)(void));
    U32(SetClipboardData, HANDLE (WINAPI *)(UINT, HANDLE));
    /* Also for NULL: Windows empties the clipboard whoever owns it, leaving OLE's clipboard window the owner. */
    HWND w = owner_window();
    if (!w || !OpenClipboard_(w)) return CLIPBRD_E_CANT_OPEN;
    tt::UnwindUndo close_undo(nullptr, clip_undo_close, false);
    if (!EmptyClipboard_()) { close_undo.end(); CloseClipboard_(); return CLIPBRD_E_CANT_EMPTY; }   /* our old object goes in WM_DESTROYCLIPBOARD */
    if (!data) {
        ClipBox *old;
        { tt::SysvScopedLock lk(clip_lock); release_src_locked(&old); }
        close_undo.end();
        BOOL closed = CloseClipboard_();
        if (old) old->unpin();
        return closed ? S_OK : CLIPBRD_E_CANT_CLOSE;
    }
    tt::BoxVec<FORMATETC_> fmts;
    if (!fmts.v) { close_undo.end(); CloseClipboard_(); return E_OUTOFMEMORY; }
    /* Windows' order: "DataObject" (the owner window handle), the offered formats, then "Ole Private Data".
     * Win11 26100 (S146-RP-04): even if EnumFormatEtc fails, the owner data object is still recorded on the
     * clipboard so subsequent OleGetClipboard()->SetData forwards to it while returning EnumFormatEtc's hr. */
    HANDLE dobj_h = tt_GlobalAlloc(0x0042, sizeof(HWND));
    if (dobj_h) {
        HWND *hp = (HWND *)tt_GlobalLock(dobj_h);
        if (hp) { *hp = w; tt_GlobalUnlock(dobj_h); SetClipboardData_(data_object_format(), dobj_h); }
        else tt_GlobalFree(dobj_h);
    }
    IEnumFORMATETC_ *e = nullptr;
    HRESULT enum_hr;
    { tt::AppCall app; enum_hr = data->EnumFormatEtc(1 /* DATADIR_GET */, &e); }
    if (enum_hr >= 0 && e) {
        if (!tt_probe_com_slots(e, { 3 })) {
            tt::com_release_safe(e);
            close_undo.end();
            CloseClipboard_();
            return E_FAIL;
        }
        tt::UnwindUndo enum_undo(e, clip_undo_release_enum, false);
        FORMATETC_ f;
        tt::BoxVec<UINT> placed_cfs;
        if (!placed_cfs.v) { enum_undo.end(); tt::com_release_safe(e); close_undo.end(); CloseClipboard_(); return E_OUTOFMEMORY; }
        for (ULONG got = 0; fmts.v->size() < 4096; ) {
            got = 0;
            HRESULT nhr;
            { tt::AppCall app; nhr = e->Next(1, &f, &got); }
            if (nhr != S_OK || got != 1) break;
            if (f.ptd) { tt_CoTaskMemFree(f.ptd); f.ptd = nullptr; }
            if (!tt::try_vec_grow(*fmts.v, fmts.v->size() + 1u)) {
                enum_hr = E_OUTOFMEMORY;
                break;
            }
            fmts.v->push_back(f);
            if (!(f.tymed & (TYMED_HGLOBAL_ | TYMED_ISTREAM_ | TYMED_ISTORAGE_ | TYMED_GDI_ | TYMED_MFPICT_ | TYMED_ENHMF_))) continue;
            bool dup = false;
            for (UINT x : *placed_cfs.v) if (x == f.cfFormat) { dup = true; break; }
            if (!dup) {
                if (!tt::try_vec_grow(*placed_cfs.v, placed_cfs.v->size() + 1u)) {
                    enum_hr = E_OUTOFMEMORY;
                    break;
                }
                placed_cfs.v->push_back(f.cfFormat);
                SetClipboardData_(f.cfFormat, nullptr);          /* delayed: WM_RENDERFORMAT */
            }
        }
        enum_undo.end();
        tt::com_release_safe(e);
        /* "Ole Private Data": the FORMATETCs, so OLE knows how the formats were offered */
        size_t priv_arr = 0, priv_sz = 0;
        if (enum_hr >= 0 && fmts.v->size() <= (size_t)UINT32_MAX &&
            tt::checked_mul(fmts.v->size(), (size_t)16u, &priv_arr) &&
            tt::checked_add((size_t)8u, priv_arr, &priv_sz)) {
            HANDLE priv = tt_GlobalAlloc(0x0042, priv_sz);
            if (priv) {
                uint32_t *p = (uint32_t *)tt_GlobalLock(priv);
                if (p) {
                    p[0] = (uint32_t)fmts.v->size(); p[1] = 0;
                    for (size_t i = 0; i < fmts.v->size(); i++) { p[2 + i * 4] = (*fmts.v)[i].cfFormat; p[3 + i * 4] = (*fmts.v)[i].dwAspect; p[4 + i * 4] = (uint32_t)(*fmts.v)[i].lindex; p[5 + i * 4] = (*fmts.v)[i].tymed; }
                    tt_GlobalUnlock(priv);
                    SetClipboardData_(ole_private_format(), priv);
                } else {
                    tt_GlobalFree(priv);
                }
            }
        }
    } else if (enum_hr >= 0) {
        enum_hr = E_FAIL;
    }
    if (!tt::com_addref_safe(data)) { close_undo.end(); CloseClipboard_(); return E_FAIL; }
    ClipBox *box = new (std::nothrow) ClipBox(data);
    if (!box) { tt::com_release_safe(data); close_undo.end(); CloseClipboard_(); return E_OUTOFMEMORY; }
    ClipBox *old = nullptr;
    {
        tt::SysvScopedLock lk(clip_lock);
        old = clip_src;
        clip_src = box; clip_fmts.swap(*fmts.v); clip_wnd = w;
    }
    close_undo.end();
    BOOL closed = CloseClipboard_();
    if (old) old->unpin();
    if (enum_hr < 0) return enum_hr;
    return closed ? S_OK : CLIPBRD_E_CANT_CLOSE;
}
static WINAPI HRESULT tt_OleFlushClipboard(void)
{
    extern bool tt_ole_initialized(void);
    if (!tt_ole_initialized()) return E_FAIL;
    /* Windows: once this thread has an OLE clipboard window, flushing while another window owns the clipboard fails */
    U32(GetClipboardOwner, HWND (WINAPI *)(void));
    if (tls_clip_wnd && GetClipboardOwner_() != tls_clip_wnd) return E_FAIL;
    tt::BoxVec<FORMATETC_> fmts;
    ClipBox *box = nullptr;
    HWND w = nullptr;
    bool fmts_ok = false;
    {
        tt::SysvScopedLock lk(clip_lock);
        box = clip_wnd ? clip_src : nullptr;
        if (box) box->pin();
        if (fmts.v && tt::try_vec_grow(*fmts.v, clip_fmts.size())) {
            *fmts.v = clip_fmts;
            fmts_ok = true;
        }
        w = clip_wnd;
    }
    if (!box) return S_OK;
    ClipRef ref(box);
    if (!fmts_ok) return E_OUTOFMEMORY;
    U32(OpenClipboard, BOOL (WINAPI *)(HWND));
    U32(CloseClipboard, BOOL (WINAPI *)(void));
    if (!OpenClipboard_(w)) return CLIPBRD_E_CANT_OPEN;
    tt::UnwindUndo close_undo(nullptr, clip_undo_close, false);
    for (const auto &f : *fmts.v) render_one(box->p, f);
    ClipBox *old = nullptr;
    {
        tt::SysvScopedLock lk(clip_lock);
        if (clip_src == box) release_src_locked(&old);
        cached_clip_data = nullptr; /* flush creates a new clipboard snapshot for subsequent OleGetClipboard */
    }
    close_undo.end();
    BOOL closed = CloseClipboard_();
    if (old) old->unpin();
    return closed ? S_OK : CLIPBRD_E_CANT_CLOSE;
}
static WINAPI HRESULT tt_OleIsCurrentClipboard(IDataObject_ *data)
{
    extern bool tt_ole_initialized(void);
    if (!data || !tt_ole_initialized()) return S_FALSE;
    bool cur = false;
    HWND w = nullptr;
    {
        tt::SysvScopedLock lk(clip_lock);
        cur = clip_src && clip_src->p == data;
        w = clip_wnd;
    }
    U32(GetClipboardOwner, HWND (WINAPI *)(void));
    return cur && w && GetClipboardOwner_() == w ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_OleGetClipboard(IDataObject_ **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, static_cast<IDataObject_ *>(nullptr))) return E_POINTER;
    U32(GetClipboardSequenceNumber, DWORD (WINAPI *)(void));
    U32(CloseClipboard, BOOL (WINAPI *)(void));
    /* Windows reuses its last snapshot without opening the clipboard while the contents are unchanged
     * (so it succeeds even while another window holds the clipboard open) */
    DWORD seq = GetClipboardSequenceNumber_();
    bool known = false;
    {
        tt::SysvScopedLock lk(clip_lock);
        known = cached_clip_seq_valid && cached_clip_seq == seq;
    }
    if (!known) {
        if (!open_clipboard()) return CLIPBRD_E_CANT_OPEN;
        seq = GetClipboardSequenceNumber_();
        CloseClipboard_();
    }
    ClipData *cd = nullptr;
    {
        tt::SysvScopedLock lk(clip_lock);
        if (cached_clip_data && cached_clip_seq == seq && cached_clip_data->try_addref()) {
            cd = cached_clip_data;
        } else {
            cd = new (std::nothrow) ClipData();
            if (!cd) return E_OUTOFMEMORY;
            cached_clip_data = cd;
            cached_clip_seq = seq;
            cached_clip_seq_valid = true;
        }
    }
    if (!tt_poke(out, static_cast<IDataObject_ *>(cd))) { cd->Release(); return E_POINTER; }
    return S_OK;
}

void tt_oleclip_apartment_teardown(long apt)
{
    if (apt == 0 || !tls_clip_wnd) return;
    HWND w = tls_clip_wnd;
    tls_clip_wnd = nullptr;
    /* Win11 26100 (sweep119): keep the clipboard IDataObject reference across OleUninitialize/CoUninitialize
     * while detaching & destroying the STA's hidden clipboard window so future threads never deadlock on it. */
    {
        tt::SysvScopedLock lk(clip_lock);
        if (clip_wnd == w) { clip_wnd = nullptr; clip_fmts.clear(); }
    }
    if (auto dw = (BOOL (WINAPI *)(HWND))OC_API("user32", "DestroyWindow")) dw(w);
}

TT_EXPORTS("ole32", ole32_clipboard, TT_X(OleSetClipboard), TT_X(OleGetClipboard), TT_X(OleFlushClipboard), TT_X(OleIsCurrentClipboard))

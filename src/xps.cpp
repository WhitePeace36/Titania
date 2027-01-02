/*
 * Builtin xpsprint.dll (XPS Print API) and xpssvcs.dll (Native Code XPS Services Library).
 *   - xpsprint (2 exports): StartXpsPrintJob, StartXpsPrintJob1
 *   - xpssvcs  (9 exports): CreateContainerConsumer, CreateContainerProducer,
 *       CreateReachPackageReceiver, CreateReachPackageSender, CreateSeekableBuffer,
 *       CreateStreamReceiverOnFileHandle, CreateStreamSenderOnFileHandle,
 *       CreateStreamSenderOnIStream, DDLogHelper
 */
#include "titania.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/sysv_lock.h"
#include "com.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#define XPS_API(dll, name, ret, ...) TT_BUILTIN_FN(dll, name, ret __VA_OPT__(,) __VA_ARGS__)

namespace tt_xps_com {

TT_GUID(IID_ISequentialStream_,    0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IStream_,              0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IXpsPrintJobStream_,   0x7a77dc5f, 0x45d6, 0x4dff, 0x93, 0x07, 0xd8, 0xcb, 0x84, 0x63, 0x47, 0xca);
TT_GUID(IID_IXpsPrintJob_,         0x5ab89b06, 0x8194, 0x425f, 0xab, 0x3b, 0xd7, 0xa9, 0x6e, 0x35, 0x01, 0x61);
TT_GUID(IID_IXpsOMPackageTarget_,  0x219a9db0, 0x4959, 0x47d0, 0x80, 0x34, 0xb1, 0xce, 0x84, 0xf4, 0x1a, 0x4d);
TT_GUID(IID_IXpsOMPackageWriter_,  0x4e2aa182, 0xa443, 0x42c6, 0xb4, 0x1b, 0x4f, 0x8e, 0x9d, 0xe7, 0x3f, 0xf9);
TT_GUID(CLSID_XpsOMObjectFactory_, 0xe974d26d, 0x3d9b, 0x4d47, 0x88, 0xcc, 0x38, 0x72, 0xf2, 0xdc, 0x35, 0x85);
TT_GUID(IID_IXpsOMObjectFactory_,  0xf9b2a685, 0xa50d, 0x4fc2, 0xb7, 0x64, 0xb5, 0x6e, 0x09, 0x3e, 0xa0, 0xca);
TT_GUID(IID_IXpsOMObjectFactory1_, 0x0a91b617, 0xd612, 0x4181, 0xbf, 0x7c, 0xbe, 0x58, 0x24, 0xe9, 0xcc, 0x8f);
TT_GUID(CLSID_OpcFactory_xps_,     0x6b2d6ba0, 0x9f3e, 0x4f27, 0x92, 0x0b, 0x31, 0x3c, 0xc4, 0x26, 0xa3, 0x9e);
TT_GUID(IID_IOpcFactory_xps_,      0x6d0b4446, 0xcd73, 0x4ab3, 0x94, 0xf4, 0x8c, 0xcd, 0xf6, 0x11, 0x61, 0x54);

constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001u;
constexpr HRESULT STG_E_ACCESSDENIED_    = (HRESULT)0x80030005u;
constexpr HRESULT STG_E_INVALIDPOINTER_  = (HRESULT)0x80030009u;
constexpr HRESULT STG_E_SEEKERROR_       = (HRESULT)0x80030019u;
constexpr HRESULT STG_E_MEDIUMFULL_      = (HRESULT)0x80030070u;
constexpr HRESULT HR_CANCELLED_          = (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */
constexpr HRESULT HR_INVALID_PRINTER_    = (HRESULT)0x80070709u; /* HRESULT_FROM_WIN32(ERROR_INVALID_PRINTER_NAME) */
constexpr HRESULT HR_INVALID_HANDLE_     = (HRESULT)0x80070006u; /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */

static HRESULT hr_from_win32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

enum XPS_JOB_COMPLETION_ : int32_t {
    XPS_JOB_IN_PROGRESS_ = 0,
    XPS_JOB_COMPLETED_   = 1,
    XPS_JOB_CANCELLED_   = 2,
    XPS_JOB_FAILED_      = 3,
};

struct XPS_JOB_STATUS_ {
    UINT32              jobId;
    int32_t             currentDocument;
    int32_t             currentPage;
    int32_t             currentPageTotal;
    XPS_JOB_COMPLETION_ completion;
    HRESULT             jobStatus;
};
static_assert(sizeof(XPS_JOB_STATUS_) == 24);

struct XPS_SIZE_ {
    float width;
    float height;
};
static_assert(sizeof(XPS_SIZE_) == 8);

struct FILETIME_xps_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_xps_) == 8);

struct STATSTG_xps_ {
    WCHAR         *pwcsName;
    DWORD          type;
    ULONGLONG      cbSize;
    FILETIME_xps_  mtime;
    FILETIME_xps_  ctime;
    FILETIME_xps_  atime;
    DWORD          grfMode;
    DWORD          grfLocksSupported;
    GUID           clsid;
    DWORD          grfStateBits;
    DWORD          reserved;
};
static_assert(sizeof(STATSTG_xps_) == (TT_64 ? 80 : 72));

struct DOC_INFO_1W_xps_ {
    WCHAR *pDocName;
    WCHAR *pOutputFile;
    WCHAR *pDatatype;
};

struct ISequentialStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IStream_ : ISequentialStream_ {
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_xps_ *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_ **ppstm) = 0;
};

struct IXpsPrintJobStream_ : ISequentialStream_ {
    virtual HRESULT WINAPI Close() = 0;
};

struct IXpsPrintJob_ : tt::IUnknown {
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI GetJobStatus(XPS_JOB_STATUS_ *jobStatus) = 0;
};

struct IXpsOMPackageWriter_ : tt::IUnknown {
    virtual HRESULT WINAPI StartNewDocument(void *documentPartName, void *documentPrintTicket,
                                            void *documentStructure, void *signatureBlockResources,
                                            void *restrictedFonts) = 0;
    virtual HRESULT WINAPI AddPage(void *page, const XPS_SIZE_ *advisoryPageDimensions,
                                   void *discardableResourceParts, void *storyFragments,
                                   void *pagePrintTicket, void *pageThumbnail) = 0;
    virtual HRESULT WINAPI AddResource(void *resource) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI IsClosed(BOOL *isClosed) = 0;
};

struct IXpsOMPackageTarget_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateXpsOMPackageWriter(void *documentSequencePartName,
                                                    void *documentSequencePrintTicket,
                                                    void *discardControlPartName,
                                                    IXpsOMPackageWriter_ **packageWriter) = 0;
};

/* ================================================================== Shared XPS print job state */

static UINT32 g_next_file_job_id = 1;

static HANDLE dup_event_handle(HANDLE h)
{
    if (!h || h == (HANDLE)(intptr_t)-1) return nullptr;
    auto gcp = XPS_API("kernel32", GetCurrentProcess, HANDLE);
    auto dh  = XPS_API("kernel32", DuplicateHandle, BOOL, HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
    if (!gcp || !dh) return nullptr;
    HANDLE dup = nullptr;
    HANDLE me = gcp();
    if (!dh(me, h, me, &dup, 0x0002u /* EVENT_MODIFY_STATE */, FALSE, 0)) return nullptr;
    return dup;
}

static void signal_handle(HANDLE h)
{
    if (!h) return;
    auto se = XPS_API("kernel32", SetEvent, BOOL, HANDLE);
    if (se) se(h);
}

struct XpsPrintJobState {
    LONG            refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    XPS_JOB_STATUS_ status = {};
    HANDLE          h_file = nullptr;
    HANDLE          h_printer = nullptr;
    HANDLE          ev_progress = nullptr;
    HANDLE          ev_completion = nullptr;
    bool            doc_started = false;
    bool            doc_closed = false;
    bool            ticket_closed = false;
    tt::TryBuf      ticket_buf;

    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }

    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            HANDLE hf = h_file, hp = h_printer, ep = ev_progress, ec = ev_completion;
            bool ds = doc_started;
            h_file = h_printer = ev_progress = ev_completion = nullptr;
            auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
            if (hf && ch) ch(hf);
            if (hp) {
                if (ds) {
                    auto edp = XPS_API("winspool.drv", EndDocPrinter, BOOL, HANDLE);
                    if (edp) edp(hp);
                }
                auto cp = XPS_API("winspool.drv", ClosePrinter, BOOL, HANDLE);
                if (cp) cp(hp);
            }
            if (ep && ch) ch(ep);
            if (ec && ch) ch(ec);
            pthread_mutex_destroy(&mu);
            delete this;
        }
    }

    HRESULT finish_job(bool cancel)
    {
        HANDLE hf = nullptr, hp = nullptr, ep = nullptr, ec = nullptr;
        bool ds = false;
        {
            tt::ScopedLock g(mu);
            if (status.completion != XPS_JOB_IN_PROGRESS_) return S_OK;
            status.completion = cancel ? XPS_JOB_CANCELLED_ : XPS_JOB_COMPLETED_;
            status.jobStatus  = cancel ? HR_CANCELLED_ : S_OK;
            doc_closed = true;
            hf = h_file;    h_file = nullptr;
            hp = h_printer; h_printer = nullptr;
            ds = doc_started; doc_started = false;
            ep = ev_progress;
            ec = ev_completion;
        }
        auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
        if (hf && ch) ch(hf);
        if (hp) {
            if (ds) {
                if (cancel) {
                    auto ap = XPS_API("winspool.drv", AbortPrinter, BOOL, HANDLE);
                    if (ap) ap(hp);
                } else {
                    auto edp = XPS_API("winspool.drv", EndDocPrinter, BOOL, HANDLE);
                    if (edp) edp(hp);
                }
            }
            auto cp = XPS_API("winspool.drv", ClosePrinter, BOOL, HANDLE);
            if (cp) cp(hp);
        }
        signal_handle(ep);
        signal_handle(ec);
        return S_OK;
    }
};

struct XpsPrintJobObj final : tt::Com<XpsPrintJobObj, IXpsPrintJob_> {
    XpsPrintJobState *st_;
    explicit XpsPrintJobObj(XpsPrintJobState *s) : st_(s) { st_->add_ref(); }
    ~XpsPrintJobObj() { st_->release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IXpsPrintJob_)
            return tt::com_publish(out, static_cast<IXpsPrintJob_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Cancel() override
    {
        return st_->finish_job(true);
    }

    HRESULT WINAPI TT_NOSP GetJobStatus(XPS_JOB_STATUS_ *jobStatus) override
    {
        if (!jobStatus || !tt_mem_writable(jobStatus, sizeof(*jobStatus))) return E_POINTER;
        XPS_JOB_STATUS_ snap;
        memset(&snap, 0, sizeof(snap));
        {
            tt::ScopedLock g(st_->mu);
            snap = st_->status;
        }
        return tt_probe_poke_copy(jobStatus, &snap, sizeof(snap)) ? S_OK : E_POINTER;
    }
};

struct XpsPrintJobStreamObj final : tt::Com<XpsPrintJobStreamObj, IXpsPrintJobStream_> {
    XpsPrintJobState *st_;
    bool              is_ticket_;
    XpsPrintJobStreamObj(XpsPrintJobState *s, bool ticket) : st_(s), is_ticket_(ticket) { st_->add_ref(); }
    ~XpsPrintJobStreamObj() { st_->release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ISequentialStream_ || g == IID_IXpsPrintJobStream_)
            return tt::com_publish(out, static_cast<IXpsPrintJobStream_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        (void)pv; (void)cb;
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0))
            return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), 0))
            return E_POINTER;
        if (cb > 0 && (!pv || !tt_mem_readable(pv, cb))) return STG_E_INVALIDPOINTER_;

        HANDLE ep = nullptr;
        DWORD total_written = 0;
        if (is_ticket_) {
            tt::Malloc<BYTE> host_buf(cb ? (BYTE *)malloc(cb) : nullptr);
            if (cb && !host_buf) return E_OUTOFMEMORY;
            if (cb && !tt_probe_peek_copy(host_buf.get(), pv, cb)) return STG_E_INVALIDPOINTER_;
            {
                tt::SysvScopedLock g(st_->mu);
                if (st_->status.completion == XPS_JOB_CANCELLED_) return HR_CANCELLED_;
                if (st_->ticket_closed) return HR_INVALID_HANDLE_;
                if (cb && !st_->ticket_buf.append(host_buf.get(), cb)) return E_OUTOFMEMORY;
                ep = st_->ev_progress;
            }
            total_written = cb;
        } else {
            auto wf = XPS_API("kernel32", WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *);
            auto wp = XPS_API("winspool.drv", WritePrinter, BOOL, HANDLE, void *, DWORD, DWORD *);
            BYTE chunk[2048];
            ULONG off = 0;
            do {
                ULONG n = std::min<ULONG>(cb - off, (ULONG)sizeof(chunk));
                if (n > 0 && !tt_probe_peek_copy(chunk, (const BYTE *)pv + off, n))
                    return STG_E_INVALIDPOINTER_;
                DWORD w = 0;
                {
                    tt::SysvScopedLock g(st_->mu);
                    if (st_->status.completion == XPS_JOB_CANCELLED_) return HR_CANCELLED_;
                    if (st_->doc_closed || st_->status.completion != XPS_JOB_IN_PROGRESS_)
                        return HR_INVALID_HANDLE_;
                    if (st_->h_file) {
                        if (!wf) return E_FAIL;
                        if (n > 0 && !wf(st_->h_file, chunk, n, &w, nullptr))
                            return hr_from_win32(tt_get_last_error());
                        if (st_->status.currentDocument == 0 && w > 0) st_->status.currentDocument = 1;
                    } else if (st_->h_printer) {
                        if (!wp) return E_FAIL;
                        if (n > 0 && !wp(st_->h_printer, chunk, n, &w))
                            return hr_from_win32(tt_get_last_error());
                        if (st_->status.currentDocument == 0 && w > 0) st_->status.currentDocument = 1;
                    } else {
                        return HR_INVALID_HANDLE_;
                    }
                    ep = st_->ev_progress;
                }
                total_written += w;
                off += n;
                if (w < n) break;
            } while (off < cb);
        }
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), total_written))
            return E_POINTER;
        signal_handle(ep);
        return S_OK;
    }

    HRESULT WINAPI Close() override
    {
        if (is_ticket_) {
            HANDLE ep = nullptr;
            {
                tt::ScopedLock g(st_->mu);
                st_->ticket_closed = true;
                ep = st_->ev_progress;
            }
            signal_handle(ep);
            return S_OK;
        }
        return st_->finish_job(false);
    }
};

struct XpsOMPackageWriterObj final : tt::Com<XpsOMPackageWriterObj, IXpsOMPackageWriter_> {
    XpsPrintJobState *st_;
    bool              closed_ = false;
    explicit XpsOMPackageWriterObj(XpsPrintJobState *s) : st_(s) { st_->add_ref(); }
    ~XpsOMPackageWriterObj() { st_->release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IXpsOMPackageWriter_)
            return tt::com_publish(out, static_cast<IXpsOMPackageWriter_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI StartNewDocument(void *documentPartName, void *documentPrintTicket,
                                    void *documentStructure, void *signatureBlockResources,
                                    void *restrictedFonts) override
    {
        (void)documentPrintTicket; (void)documentStructure;
        (void)signatureBlockResources; (void)restrictedFonts;
        if (!documentPartName || !tt_mem_readable(documentPartName, sizeof(void *))) return E_POINTER;
        HANDLE ep = nullptr;
        {
            tt::ScopedLock g(st_->mu);
            if (closed_ || st_->status.completion != XPS_JOB_IN_PROGRESS_) return E_FAIL;
            st_->status.currentDocument++;
            st_->status.currentPage = 0;
            ep = st_->ev_progress;
        }
        signal_handle(ep);
        return S_OK;
    }

    HRESULT WINAPI AddPage(void *page, const XPS_SIZE_ *advisoryPageDimensions,
                           void *discardableResourceParts, void *storyFragments,
                           void *pagePrintTicket, void *pageThumbnail) override
    {
        (void)discardableResourceParts; (void)storyFragments;
        (void)pagePrintTicket; (void)pageThumbnail;
        if (!page || !tt_mem_readable(page, sizeof(void *))) return E_POINTER;
        if (advisoryPageDimensions && !tt_mem_readable(advisoryPageDimensions, sizeof(*advisoryPageDimensions)))
            return E_INVALIDARG;
        HANDLE ep = nullptr;
        {
            tt::ScopedLock g(st_->mu);
            if (closed_ || st_->status.completion != XPS_JOB_IN_PROGRESS_) return E_FAIL;
            if (st_->status.currentDocument == 0) st_->status.currentDocument = 1;
            st_->status.currentPage++;
            st_->status.currentPageTotal++;
            ep = st_->ev_progress;
        }
        signal_handle(ep);
        return S_OK;
    }

    HRESULT WINAPI AddResource(void *resource) override
    {
        if (!resource || !tt_mem_readable(resource, sizeof(void *))) return E_POINTER;
        tt::ScopedLock g(st_->mu);
        if (closed_ || st_->status.completion != XPS_JOB_IN_PROGRESS_) return E_FAIL;
        return S_OK;
    }

    HRESULT WINAPI Close() override
    {
        {
            tt::ScopedLock g(st_->mu);
            if (closed_) return S_OK;
            closed_ = true;
        }
        return st_->finish_job(false);
    }

    HRESULT WINAPI IsClosed(BOOL *isClosed) override
    {
        if (!isClosed || !tt_mem_writable(isClosed, sizeof(*isClosed))) return E_POINTER;
        bool closed = false;
        {
            tt::ScopedLock g(st_->mu);
            closed = closed_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(isClosed), closed ? (uint32_t)TRUE : (uint32_t)FALSE) ? S_OK : E_POINTER;
    }
};

struct XpsOMPackageTargetObj final : tt::Com<XpsOMPackageTargetObj, IXpsOMPackageTarget_> {
    XpsPrintJobState *st_;
    explicit XpsOMPackageTargetObj(XpsPrintJobState *s) : st_(s) { st_->add_ref(); }
    ~XpsOMPackageTargetObj() { st_->release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IXpsOMPackageTarget_)
            return tt::com_publish(out, static_cast<IXpsOMPackageTarget_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreateXpsOMPackageWriter(void *documentSequencePartName,
                                            void *documentSequencePrintTicket,
                                            void *discardControlPartName,
                                            IXpsOMPackageWriter_ **packageWriter) override
    {
        (void)documentSequencePrintTicket; (void)discardControlPartName;
        if (!tt::com_clear(packageWriter)) return E_POINTER;
        if (!documentSequencePartName || !tt_mem_readable(documentSequencePartName, sizeof(void *)))
            return E_POINTER;
        auto *w = new (std::nothrow) XpsOMPackageWriterObj(st_);
        return tt::com_publish_owned(packageWriter, static_cast<IXpsOMPackageWriter_ *>(w), w);
    }
};

/* ================================================================== xpssvcs COM stream/pipeline objects */

struct SeekableBufferStream final : tt::Com<SeekableBufferStream, IStream_> {
    struct FallibleBuf {
        BYTE  *p = nullptr;
        size_t len = 0;
        size_t cap = 0;
        ~FallibleBuf() { free(p); }
        bool resize(size_t n)
        {
            if (n > cap) {
                if (!tt::can_alloc_hw(n)) return false;
                size_t c = n;
                if (cap && cap <= SIZE_MAX - cap / 2 && n < cap + cap / 2 && tt::can_alloc_hw(cap + cap / 2))
                    c = cap + cap / 2;
                BYTE *q = (BYTE *)realloc(p, c);
                if (!q && c > n) q = (BYTE *)realloc(p, c = n);
                if (!q) return false;
                p = q;
                cap = c;
            }
            if (n > len) memset(p + len, 0, n - len);
            len = n;
            return true;
        }
        bool copy_from(const FallibleBuf &o)
        {
            if (!o.len) { len = 0; return true; }
            if (!tt::can_alloc_hw(o.len)) return false;
            BYTE *q = (BYTE *)malloc(o.len);
            if (!q) return false;
            memcpy(q, o.p, o.len);
            free(p);
            p = q; len = o.len; cap = o.len;
            return true;
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    FallibleBuf     data_;
    ULONGLONG       pos_ = 0;

    ~SeekableBufferStream() { pthread_mutex_destroy(&mu_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ISequentialStream_ || g == IID_IStream_)
            return tt::com_publish(out, static_cast<IStream_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0))
            return STG_E_INVALIDPOINTER_;
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return STG_E_INVALIDPOINTER_;
        BYTE *raw = nullptr;
        ULONG got = 0;
        {
            tt::SysvScopedLock g(mu_);
            ULONGLONG avail = pos_ < data_.len ? (data_.len - pos_) : 0;
            ULONG n = (ULONG)std::min<ULONGLONG>(cb, avail);
            if (n > 0) {
                raw = (BYTE *)malloc(n);
                if (!raw) return E_OUTOFMEMORY;
                memcpy(raw, data_.p + (size_t)pos_, n);
                pos_ += n;
                got = n;
            }
        }
        tt::Malloc<BYTE> tmp(raw);
        if (got && !tt_probe_poke_copy(pv, tmp.get(), got)) return STG_E_INVALIDPOINTER_;
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), got))
            return STG_E_INVALIDPOINTER_;
        return got == cb ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), 0))
            return STG_E_INVALIDPOINTER_;
        if (cb > 0 && (!pv || !tt_mem_readable(pv, cb))) return STG_E_INVALIDPOINTER_;
        tt::Malloc<BYTE> tmp(cb ? (BYTE *)malloc(cb) : nullptr);
        if (cb && !tmp) return E_OUTOFMEMORY;
        if (cb && !tt_probe_peek_copy(tmp.get(), pv, cb)) return STG_E_INVALIDPOINTER_;
        {
            tt::SysvScopedLock g(mu_);
            ULONGLONG end = 0;
            if (__builtin_add_overflow(pos_, (ULONGLONG)cb, &end) || end > (ULONGLONG)SIZE_MAX)
                return E_OUTOFMEMORY;
            if (end > data_.len && !data_.resize((size_t)end)) return E_OUTOFMEMORY;
            if (cb) memcpy(data_.p + (size_t)pos_, tmp.get(), cb);
            pos_ = end;
        }
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), cb))
            return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(*plibNewPosition)))
            return STG_E_INVALIDPOINTER_;
        ULONGLONG new_pos = 0;
        {
            tt::ScopedLock g(mu_);
            LONGLONG base = 0;
            if (dwOrigin == 0 /* STREAM_SEEK_SET */) base = 0;
            else if (dwOrigin == 1 /* STREAM_SEEK_CUR */) base = (LONGLONG)pos_;
            else if (dwOrigin == 2 /* STREAM_SEEK_END */) base = (LONGLONG)data_.len;
            else return STG_E_INVALIDFUNCTION_;
            LONGLONG next = 0;
            if (__builtin_add_overflow(base, dlibMove, &next) || next < 0) return STG_E_SEEKERROR_;
            pos_ = (ULONGLONG)next;
            new_pos = pos_;
        }
        if (plibNewPosition && !tt_probe_poke_copy(plibNewPosition, &new_pos, sizeof(new_pos)))
            return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI SetSize(ULONGLONG libNewSize) override
    {
        if (libNewSize > (ULONGLONG)SIZE_MAX) return E_OUTOFMEMORY;
        tt::SysvScopedLock g(mu_);
        if (!data_.resize((size_t)libNewSize)) return E_OUTOFMEMORY;
        return S_OK;
    }

    HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override
    {
        if ((pcbRead && !tt_mem_writable(pcbRead, sizeof(*pcbRead))) ||
            (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(*pcbWritten))))
            return STG_E_INVALIDPOINTER_;
        if (pcbRead && !tt_poke_zero(pcbRead, sizeof(*pcbRead))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_poke_zero(pcbWritten, sizeof(*pcbWritten))) return STG_E_INVALIDPOINTER_;
        if (!pstm || !tt_probe_com_slots(pstm, {4}, false)) return STG_E_INVALIDPOINTER_;
        size_t n = 0;
        tt::Box<tt::TryBuf> chunk;
        if (!chunk) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock g(mu_);
            ULONGLONG avail = pos_ < data_.len ? (data_.len - pos_) : 0;
            n = (size_t)std::min<ULONGLONG>(cb, avail);
            if (n) {
                if (!chunk->assign(data_.p + (size_t)pos_, n)) return E_OUTOFMEMORY;
                pos_ += n;
            }
        }
        size_t wr = 0;
        HRESULT hr = S_OK;
        if (n) hr = tt_istream_write_exact(pstm, chunk->data(), n, &wr, STG_E_MEDIUMFULL_);
        ULONGLONG nr = (ULONGLONG)n, nw = (ULONGLONG)wr;
        if (pcbRead && !tt_probe_poke_copy(pcbRead, &nr, sizeof(nr))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &nw, sizeof(nw))) {
            if (pcbRead) { ULONGLONG z = 0; (void)tt_probe_poke_copy(pcbRead, &z, sizeof(z)); }
            return STG_E_INVALIDPOINTER_;
        }
        return hr;
    }

    HRESULT WINAPI Commit(DWORD grfCommitFlags) override { (void)grfCommitFlags; return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return STG_E_INVALIDFUNCTION_; }

    HRESULT WINAPI Stat(STATSTG_xps_ *pstatstg, DWORD grfStatFlag) override
    {
        (void)grfStatFlag;
        if (!pstatstg || !tt_mem_writable(pstatstg, sizeof(*pstatstg))) return STG_E_INVALIDPOINTER_;
        ULONGLONG sz = 0;
        {
            tt::SysvScopedLock g(mu_);
            sz = data_.len;
        }
        STATSTG_xps_ st;
        memset(&st, 0, sizeof(st));
        st.type = 2 /* STGTY_STREAM */;
        st.cbSize = sz;
        return tt_probe_poke_copy(pstatstg, &st, sizeof(st)) ? S_OK : STG_E_INVALIDPOINTER_;
    }

    HRESULT WINAPI Clone(IStream_ **ppstm) override
    {
        if (!ppstm || !tt::com_clear(ppstm)) return STG_E_INVALIDPOINTER_;
        auto *c = new (std::nothrow) SeekableBufferStream();
        if (!c) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock g(mu_);
            ok = c->data_.copy_from(data_);
            if (ok) c->pos_ = pos_;
        }
        if (!ok) {
            c->Release();
            return E_OUTOFMEMORY;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppstm), static_cast<IStream_ *>(c))) {
            c->Release();
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
};

struct FileStreamLock {
    LONG            refs = 1;
    pthread_mutex_t mu   = PTHREAD_MUTEX_INITIALIZER;
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            pthread_mutex_destroy(&mu);
            delete this;
        }
    }
};

struct FileHandleStream final : tt::Com<FileHandleStream, IStream_> {
    HANDLE          h_file_;
    bool            writable_;
    bool            owns_handle_;
    bool            seekable_;
    FileStreamLock *lock_;
    ULONGLONG       pos_;

    FileHandleStream(HANDLE h, bool w, bool owns, FileStreamLock *lk, bool seekable, ULONGLONG pos)
        : h_file_(h), writable_(w), owns_handle_(owns), seekable_(seekable), lock_(lk), pos_(pos)
    {
        lock_->add_ref();
    }

    ~FileHandleStream()
    {
        if (owns_handle_ && h_file_) {
            auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
            if (ch) ch(h_file_);
        }
        lock_->release();
    }

    static HRESULT create(HANDLE h, bool w, bool owns, IStream_ **out)
    {
        auto *lk = new (std::nothrow) FileStreamLock();
        if (!lk) return E_OUTOFMEMORY;
        bool seekable = false;
        ULONGLONG pos = 0;
        auto gft = XPS_API("kernel32", GetFileType, DWORD, HANDLE);
        if (gft && gft(h) == 1u /* FILE_TYPE_DISK */) {
            auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
            LONGLONG cur = 0;
            if (sfpe && sfpe(h, 0, &cur, 1 /* FILE_CURRENT */) && cur >= 0) {
                seekable = true;
                pos = (ULONGLONG)cur;
            }
        }
        auto *stm = new (std::nothrow) FileHandleStream(h, w, owns, lk, seekable, pos);
        lk->release();
        if (!stm) return E_OUTOFMEMORY;
        *out = static_cast<IStream_ *>(stm);
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ISequentialStream_ || g == IID_IStream_)
            return tt::com_publish(out, static_cast<IStream_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0))
            return STG_E_INVALIDPOINTER_;
        if (writable_) return STG_E_ACCESSDENIED_;
        if (cb == 0) return S_OK;
        if (!pv || !tt_mem_writable(pv, cb)) return STG_E_INVALIDPOINTER_;
        auto rf = XPS_API("kernel32", ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *);
        auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
        if (!rf) return E_FAIL;
        constexpr ULONG kChunk = 65536u;
        ULONG bufsz = cb < kChunk ? cb : kChunk;
        tt::Malloc<BYTE> tmp((BYTE *)malloc(bufsz));
        if (!tmp) return E_OUTOFMEMORY;
        ULONG total = 0;
        const bool is_seek = __atomic_load_n(&seekable_, __ATOMIC_ACQUIRE);
        while (total < cb) {
            ULONG want = (cb - total) < bufsz ? (cb - total) : bufsz;
            DWORD rd = 0;
            BOOL ok = FALSE;
            HRESULT io_hr = S_OK;
            if (is_seek) {
                tt::SysvScopedLock g(lock_->mu);
                if (pos_ > (ULONGLONG)INT64_MAX) {
                    io_hr = STG_E_SEEKERROR_;
                } else if (!sfpe) {
                    io_hr = E_FAIL;
                } else if (!sfpe(h_file_, (LONGLONG)pos_, nullptr, 0 /* FILE_BEGIN */)) {
                    io_hr = hr_from_win32(tt_get_last_error());
                } else {
                    ok = rf(h_file_, tmp.get(), want, &rd, nullptr);
                    if (!ok) io_hr = hr_from_win32(tt_get_last_error());
                    else pos_ += rd;
                }
            } else {
                ok = rf(h_file_, tmp.get(), want, &rd, nullptr);
                if (!ok) io_hr = hr_from_win32(tt_get_last_error());
            }
            if (!ok) {
                if (pcbRead) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), total);
                return io_hr;
            }
            if (rd == 0) break;
            if (!tt_probe_poke_copy((uint8_t *)pv + total, tmp.get(), rd)) {
                if (pcbRead) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), total);
                return STG_E_INVALIDPOINTER_;
            }
            total += rd;
            if (rd < want) break;
        }
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), total))
            return STG_E_INVALIDPOINTER_;
        return total == cb ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), 0))
            return STG_E_INVALIDPOINTER_;
        if (!writable_) return STG_E_ACCESSDENIED_;
        if (cb == 0) return S_OK;
        if (!pv || !tt_mem_readable(pv, cb)) return STG_E_INVALIDPOINTER_;
        auto wf = XPS_API("kernel32", WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *);
        auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
        if (!wf) return E_FAIL;
        constexpr ULONG kChunk = 65536u;
        ULONG bufsz = cb < kChunk ? cb : kChunk;
        tt::Malloc<BYTE> tmp((BYTE *)malloc(bufsz));
        if (!tmp) return E_OUTOFMEMORY;
        ULONG total = 0;
        const bool is_seek = __atomic_load_n(&seekable_, __ATOMIC_ACQUIRE);
        while (total < cb) {
            ULONG want = (cb - total) < bufsz ? (cb - total) : bufsz;
            if (!tt_probe_peek_copy(tmp.get(), (const uint8_t *)pv + total, want)) {
                if (pcbWritten) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), total);
                return STG_E_INVALIDPOINTER_;
            }
            DWORD wr = 0;
            BOOL ok = FALSE;
            HRESULT io_hr = S_OK;
            if (is_seek) {
                tt::SysvScopedLock g(lock_->mu);
                if (pos_ > (ULONGLONG)INT64_MAX) {
                    io_hr = STG_E_SEEKERROR_;
                } else if (!sfpe) {
                    io_hr = E_FAIL;
                } else if (!sfpe(h_file_, (LONGLONG)pos_, nullptr, 0 /* FILE_BEGIN */)) {
                    io_hr = hr_from_win32(tt_get_last_error());
                } else {
                    ok = wf(h_file_, tmp.get(), want, &wr, nullptr);
                    if (!ok) io_hr = hr_from_win32(tt_get_last_error());
                    else pos_ += wr;
                }
            } else {
                ok = wf(h_file_, tmp.get(), want, &wr, nullptr);
                if (!ok) io_hr = hr_from_win32(tt_get_last_error());
            }
            if (!ok) {
                if (pcbWritten) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), total);
                return io_hr;
            }
            total += wr;
            if (wr < want) break;
        }
        if (pcbWritten && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), total))
            return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(*plibNewPosition)))
            return STG_E_INVALIDPOINTER_;
        if (dwOrigin > 2u) return STG_E_INVALIDFUNCTION_;
        if (!__atomic_load_n(&seekable_, __ATOMIC_ACQUIRE)) return STG_E_SEEKERROR_;
        auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
        auto gfse = XPS_API("kernel32", GetFileSizeEx, BOOL, HANDLE, LONGLONG *);
        if (!sfpe) return E_FAIL;
        LONGLONG np = 0;
        {
            tt::SysvScopedLock g(lock_->mu);
            LONGLONG base = 0;
            if (dwOrigin == 1 /* STREAM_SEEK_CUR */) {
                if (pos_ > (ULONGLONG)INT64_MAX) return STG_E_SEEKERROR_;
                base = (LONGLONG)pos_;
            } else if (dwOrigin == 2 /* STREAM_SEEK_END */) {
                if (!gfse || !gfse(h_file_, &base) || base < 0) return STG_E_SEEKERROR_;
            }
            LONGLONG target = 0;
            if (__builtin_add_overflow(base, dlibMove, &target) || target < 0) return STG_E_SEEKERROR_;
            if (!sfpe(h_file_, target, &np, 0 /* FILE_BEGIN */)) return STG_E_SEEKERROR_;
            pos_ = (ULONGLONG)np;
            seekable_ = true;
        }
        ULONGLONG unp = (ULONGLONG)np;
        if (plibNewPosition && !tt_probe_poke_copy(plibNewPosition, &unp, sizeof(unp)))
            return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI SetSize(ULONGLONG libNewSize) override
    {
        if (!writable_) return STG_E_ACCESSDENIED_;
        if (libNewSize > (ULONGLONG)INT64_MAX) return STG_E_INVALIDFUNCTION_;
        auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
        auto seof = XPS_API("kernel32", SetEndOfFile, BOOL, HANDLE);
        if (!sfpe || !seof) return E_FAIL;
        DWORD err = 0;
        BOOL ok = FALSE;
        {
            tt::ScopedLock g(lock_->mu);
            if (!sfpe(h_file_, (LONGLONG)libNewSize, nullptr, 0 /* FILE_BEGIN */)) {
                err = tt_get_last_error();
            } else {
                ok = seof(h_file_);
                if (!ok) err = tt_get_last_error();
                if (seekable_ && pos_ <= (ULONGLONG)INT64_MAX)
                    (void)sfpe(h_file_, (LONGLONG)pos_, nullptr, 0 /* FILE_BEGIN */);
            }
        }
        return ok ? S_OK : hr_from_win32(err);
    }

    HRESULT WINAPI CopyTo(IStream_ *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override
    {
        if ((pcbRead && !tt_mem_writable(pcbRead, sizeof(*pcbRead))) ||
            (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(*pcbWritten))))
            return STG_E_INVALIDPOINTER_;
        if (pcbRead && !tt_poke_zero(pcbRead, sizeof(*pcbRead))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_poke_zero(pcbWritten, sizeof(*pcbWritten))) return STG_E_INVALIDPOINTER_;
        void *write_fn_ptr = nullptr;
        if (!pstm || !tt_peek_com_slot(pstm, 4, &write_fn_ptr, false)) return STG_E_INVALIDPOINTER_;
        if (writable_) return STG_E_ACCESSDENIED_;
        if (cb == 0) return S_OK;
        auto rf = XPS_API("kernel32", ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *);
        auto sfpe = XPS_API("kernel32", SetFilePointerEx, BOOL, HANDLE, LONGLONG, LONGLONG *, DWORD);
        if (!rf) return E_FAIL;

        using write_fn_t = HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *);
        auto write_fn = reinterpret_cast<write_fn_t>(write_fn_ptr);
        constexpr ULONG kChunk = 65536u;
        const ULONG bufsz = cb < kChunk ? (ULONG)cb : kChunk;
        const size_t wr_off = ((size_t)bufsz + 7u) & ~(size_t)7u;
        auto *buf = static_cast<BYTE *>(tt_heap_alloc(wr_off + sizeof(ULONG), false));
        if (!buf) return E_OUTOFMEMORY;
        auto *wr_p = reinterpret_cast<ULONG *>(buf + wr_off);

        ULONGLONG rem = cb, total_rd = 0, total_wr = 0;
        HRESULT hr = S_OK;
        {
            tt::SelfPin<FileHandleStream> pin_self(this);
            tt::UnwindUndo undo_st(buf, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }, false);
            const bool is_seek = __atomic_load_n(&seekable_, __ATOMIC_ACQUIRE);
            while (rem > 0) {
                ULONG want = rem < bufsz ? (ULONG)rem : bufsz;
                DWORD rd = 0;
                BOOL ok = FALSE;
                HRESULT io_hr = S_OK;
                if (is_seek) {
                    tt::SysvScopedLock g(lock_->mu);
                    if (pos_ > (ULONGLONG)INT64_MAX) {
                        io_hr = STG_E_SEEKERROR_;
                    } else if (!sfpe) {
                        io_hr = E_FAIL;
                    } else if (!sfpe(h_file_, (LONGLONG)pos_, nullptr, 0 /* FILE_BEGIN */)) {
                        io_hr = hr_from_win32(tt_get_last_error());
                    } else {
                        ok = rf(h_file_, buf, want, &rd, nullptr);
                        if (!ok) io_hr = hr_from_win32(tt_get_last_error());
                        else pos_ += rd;
                    }
                } else {
                    ok = rf(h_file_, buf, want, &rd, nullptr);
                    if (!ok) io_hr = hr_from_win32(tt_get_last_error());
                }
                if (!ok) { hr = io_hr; break; }
                if (rd == 0) break;
                total_rd += rd;
                rem -= rd;
                ULONG sub = 0;
                while (sub < rd) {
                    *wr_p = 0;
                    HRESULT whr = E_FAIL;
                    { tt::AppCall app; whr = write_fn(pstm, buf + sub, rd - sub, wr_p); }
                    if (whr < 0) { hr = whr; break; }
                    ULONG wr = *wr_p;
                    if (!wr || wr > rd - sub) { hr = STG_E_MEDIUMFULL_; break; }
                    sub += wr;
                    total_wr += wr;
                }
                if (hr < 0) break;
            }
            undo_st.end();
            tt_heap_free(buf);
        }
        if (pcbRead && !tt_probe_poke_copy(pcbRead, &total_rd, sizeof(total_rd))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &total_wr, sizeof(total_wr))) {
            if (pcbRead) { ULONGLONG z = 0; (void)tt_probe_poke_copy(pcbRead, &z, sizeof(z)); }
            return STG_E_INVALIDPOINTER_;
        }
        return hr;
    }

    HRESULT WINAPI Commit(DWORD grfCommitFlags) override
    {
        (void)grfCommitFlags;
        if (writable_) {
            auto ffb = XPS_API("kernel32", FlushFileBuffers, BOOL, HANDLE);
            if (ffb) ffb(h_file_);
        }
        return S_OK;
    }

    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return STG_E_INVALIDFUNCTION_; }

    HRESULT WINAPI Stat(STATSTG_xps_ *pstatstg, DWORD grfStatFlag) override
    {
        (void)grfStatFlag;
        if (!pstatstg || !tt_mem_writable(pstatstg, sizeof(*pstatstg))) return STG_E_INVALIDPOINTER_;
        STATSTG_xps_ st;
        memset(&st, 0, sizeof(st));
        st.type = 2 /* STGTY_STREAM */;
        auto gfse = XPS_API("kernel32", GetFileSizeEx, BOOL, HANDLE, LONGLONG *);
        LONGLONG sz = 0;
        if (gfse && gfse(h_file_, &sz) && sz >= 0) st.cbSize = (ULONGLONG)sz;
        return tt_probe_poke_copy(pstatstg, &st, sizeof(st)) ? S_OK : STG_E_INVALIDPOINTER_;
    }

    HRESULT WINAPI Clone(IStream_ **ppstm) override
    {
        if (!tt::com_clear(ppstm)) return STG_E_INVALIDPOINTER_;
        auto gcp = XPS_API("kernel32", GetCurrentProcess, HANDLE);
        auto dh  = XPS_API("kernel32", DuplicateHandle, BOOL, HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
        if (!gcp || !dh) return E_FAIL;
        HANDLE me = gcp();
        HANDLE dup = nullptr;
        if (!dh(me, h_file_, me, &dup, 0, FALSE, 2u /* DUPLICATE_SAME_ACCESS */) || !dup)
            return hr_from_win32(tt_get_last_error());
        ULONGLONG cur_pos = 0;
        bool cur_seekable = false;
        {
            tt::SysvScopedLock g(lock_->mu);
            cur_pos = pos_;
            cur_seekable = seekable_;
        }
        auto *cloned = new (std::nothrow) FileHandleStream(dup, writable_, true, lock_, cur_seekable, cur_pos);
        if (!cloned) {
            auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
            if (ch) ch(dup);
            return E_OUTOFMEMORY;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppstm), static_cast<IStream_ *>(cloned))) {
            cloned->Release();
            return STG_E_INVALIDPOINTER_;
        }
        return S_OK;
    }
};

/* Minimal IOpcFactory slice for CreatePartUri delegation (src/opcservices.cpp). */
struct IOpcFactory_xps_ : tt::IUnknown {
    virtual HRESULT WINAPI CreatePackageRootUri(void **uri) = 0;
    virtual HRESULT WINAPI CreatePartUri(const WCHAR *uri, void **part_uri) = 0;
};

/* Exact IXpsOMObjectFactory / IXpsOMObjectFactory1 vtable layout (xpsobjectmodel.h / xpsobjectmodel_1.h). */
struct IXpsOMObjectFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreatePackage(void **package) = 0;
    virtual HRESULT WINAPI CreatePackageFromFile(const WCHAR *filename, BOOL reuseObjects, void **package) = 0;
    virtual HRESULT WINAPI CreatePackageFromStream(IStream_ *stream, BOOL reuseObjects, void **package) = 0;
    virtual HRESULT WINAPI CreateStoryFragmentsResource(IStream_ *acquiredStream, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateDocumentStructureResource(IStream_ *acquiredStream, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateSignatureBlockResource(IStream_ *acquiredStream, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateRemoteDictionaryResource(void *dictionary, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateRemoteDictionaryResourceFromStream(IStream_ *stream, void *partUri, void *resources, void **out) = 0;
    virtual HRESULT WINAPI CreatePartResources(void **out) = 0;
    virtual HRESULT WINAPI CreateDocumentSequence(void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateDocument(void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreatePageReference(const XPS_SIZE_ *dims, void **out) = 0;
    virtual HRESULT WINAPI CreatePage(const XPS_SIZE_ *dims, const WCHAR *language, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreatePageFromStream(IStream_ *stream, void *partUri, void *resources, BOOL reuseObjects, void **out) = 0;
    virtual HRESULT WINAPI CreateCanvas(void **out) = 0;
    virtual HRESULT WINAPI CreateGlyphs(void *fontResource, void **out) = 0;
    virtual HRESULT WINAPI CreatePath(void **out) = 0;
    virtual HRESULT WINAPI CreateGeometry(void **out) = 0;
    virtual HRESULT WINAPI CreateGeometryFigure(const void *startPoint, void **out) = 0;
    virtual HRESULT WINAPI CreateMatrixTransform(const void *matrix, void **out) = 0;
    virtual HRESULT WINAPI CreateSolidColorBrush(const void *color, void *colorProfile, void **out) = 0;
    virtual HRESULT WINAPI CreateColorProfileResource(IStream_ *acquiredStream, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateImageBrush(void *image, const void *viewBox, const void *viewPort, void **out) = 0;
    virtual HRESULT WINAPI CreateVisualBrush(const void *viewBox, const void *viewPort, void **out) = 0;
    virtual HRESULT WINAPI CreateImageResource(IStream_ *acquiredStream, int contentType, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreatePrintTicketResource(IStream_ *acquiredStream, void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateFontResource(IStream_ *acquiredStream, int fontEmbedding, void *partUri, BOOL isObf, void **out) = 0;
    virtual HRESULT WINAPI CreateGradientStop(const void *color, void *colorProfile, float offset, void **out) = 0;
    virtual HRESULT WINAPI CreateLinearGradientBrush(void *s1, void *s2, const void *p1, const void *p2, void **out) = 0;
    virtual HRESULT WINAPI CreateRadialGradientBrush(void *s1, void *s2, const void *c, const void *o, const XPS_SIZE_ *r, void **out) = 0;
    virtual HRESULT WINAPI CreateCoreProperties(void *partUri, void **out) = 0;
    virtual HRESULT WINAPI CreateDictionary(void **out) = 0;
    virtual HRESULT WINAPI CreatePartUriCollection(void **out) = 0;
    virtual HRESULT WINAPI CreatePackageWriterOnFile(const WCHAR *fileName, void *sa, DWORD flags, BOOL opt, int ilv,
                                                     void *docSeq, void *coreProps, void *thumb, void *ticket, void *discard,
                                                     IXpsOMPackageWriter_ **out) = 0;
    virtual HRESULT WINAPI CreatePackageWriterOnStream(ISequentialStream_ *outputStream, BOOL opt, int ilv,
                                                       void *docSeq, void *coreProps, void *thumb, void *ticket, void *discard,
                                                       IXpsOMPackageWriter_ **out) = 0;
    virtual HRESULT WINAPI CreatePartUri(const WCHAR *uri, void **partUri) = 0;
    virtual HRESULT WINAPI CreateReadOnlyStreamOnFile(const WCHAR *filename, IStream_ **stream) = 0;
};

struct IXpsOMObjectFactory1_ : IXpsOMObjectFactory_ {
    virtual HRESULT WINAPI GetDocumentTypeFromFile(const WCHAR *filename, int *documentType) = 0;
    virtual HRESULT WINAPI GetDocumentTypeFromStream(IStream_ *stream, int *documentType) = 0;
    virtual HRESULT WINAPI ConvertHDPhotoToJpegXR(void *imageResource) = 0;
    virtual HRESULT WINAPI ConvertJpegXRToHDPhoto(void *imageResource) = 0;
    virtual HRESULT WINAPI CreatePackageWriterOnFile1(const WCHAR *fileName, void *sa, DWORD flags, BOOL opt, int ilv,
                                                      void *docSeq, void *coreProps, void *thumb, void *ticket, void *discard,
                                                      int docType, IXpsOMPackageWriter_ **out) = 0;
    virtual HRESULT WINAPI CreatePackageWriterOnStream1(ISequentialStream_ *outputStream, BOOL opt, int ilv,
                                                        void *docSeq, void *coreProps, void *thumb, void *ticket, void *discard,
                                                        int docType, IXpsOMPackageWriter_ **out) = 0;
    virtual HRESULT WINAPI CreatePackage1(void **package) = 0;
    virtual HRESULT WINAPI CreatePackageFromStream1(IStream_ *stream, BOOL reuseObjects, void **package) = 0;
    virtual HRESULT WINAPI CreatePackageFromFile1(const WCHAR *filename, BOOL reuseObjects, void **package) = 0;
    virtual HRESULT WINAPI CreatePage1(const XPS_SIZE_ *dims, const WCHAR *language, void *partUri, void **page) = 0;
    virtual HRESULT WINAPI CreatePageFromStream1(IStream_ *stream, void *partUri, void *resources, BOOL reuseObjects, void **page) = 0;
    virtual HRESULT WINAPI CreateRemoteDictionaryResourceFromStream1(IStream_ *stream, void *partUri, void *resources, void **out) = 0;
};

[[gnu::noinline, gnu::noipa]] static HRESULT copy_guest_filename(const WCHAR *filename, std::basic_string<WCHAR> &path)
{
    size_t flen = 0;
    if (!tt_peek_len(filename, &flen)) return E_POINTER;
    if (flen == 0) return E_INVALIDARG;
    if (!tt_probe_try_resize_str(path, flen)) return E_OUTOFMEMORY;
    if (!tt_probe_peek_copy(path.data(), filename, flen * sizeof(WCHAR))) return E_POINTER;
    return S_OK;
}

struct XpsOMObjectFactoryObj final : tt::Com<XpsOMObjectFactoryObj, IXpsOMObjectFactory1_> {
    static HRESULT notimpl_out(void **out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IXpsOMObjectFactory_ || g == IID_IXpsOMObjectFactory1_)
            return tt::com_publish(out, static_cast<IXpsOMObjectFactory1_ *>(this), this);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI CreatePackage(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePackageFromFile(const WCHAR *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePackageFromStream(IStream_ *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateStoryFragmentsResource(IStream_ *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateDocumentStructureResource(IStream_ *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateSignatureBlockResource(IStream_ *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateRemoteDictionaryResource(void *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateRemoteDictionaryResourceFromStream(IStream_ *, void *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePartResources(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateDocumentSequence(void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateDocument(void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePageReference(const XPS_SIZE_ *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePage(const XPS_SIZE_ *, const WCHAR *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePageFromStream(IStream_ *, void *, void *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateCanvas(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateGlyphs(void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePath(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateGeometry(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateGeometryFigure(const void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateMatrixTransform(const void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateSolidColorBrush(const void *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateColorProfileResource(IStream_ *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateImageBrush(void *, const void *, const void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateVisualBrush(const void *, const void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateImageResource(IStream_ *, int, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePrintTicketResource(IStream_ *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateFontResource(IStream_ *, int, void *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateGradientStop(const void *, void *, float, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateLinearGradientBrush(void *, void *, const void *, const void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateRadialGradientBrush(void *, void *, const void *, const void *, const XPS_SIZE_ *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateCoreProperties(void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateDictionary(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePartUriCollection(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePackageWriterOnFile(const WCHAR *, void *, DWORD, BOOL, int, void *, void *, void *, void *, void *, IXpsOMPackageWriter_ **p) override
    { return notimpl_out((void **)p); }
    HRESULT WINAPI CreatePackageWriterOnStream(ISequentialStream_ *, BOOL, int, void *, void *, void *, void *, void *, IXpsOMPackageWriter_ **p) override
    { return notimpl_out((void **)p); }

    HRESULT WINAPI CreatePartUri(const WCHAR *uri, void **partUri) override
    {
        if (!tt::com_clear(partUri)) return E_POINTER;
        if (!uri) return E_POINTER;
        void *opc_raw = nullptr;
        HRESULT hr = tt_com_create(CLSID_OpcFactory_xps_, IID_IOpcFactory_xps_, &opc_raw);
        if (hr < 0 || !opc_raw) return hr < 0 ? hr : E_FAIL;
        auto *opc = static_cast<IOpcFactory_xps_ *>(opc_raw);
        hr = opc->CreatePartUri(uri, partUri);
        opc->Release();
        return hr;
    }

    HRESULT WINAPI CreateReadOnlyStreamOnFile(const WCHAR *filename, IStream_ **stream) override
    {
        if (!tt::com_clear(stream)) return E_POINTER;
        if (!filename) return E_POINTER;
        std::basic_string<WCHAR> path;
        HRESULT chr = copy_guest_filename(filename, path);
        if (chr < 0) return chr;
        auto cfw = XPS_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        if (!cfw) return E_FAIL;
        HANDLE hf = cfw(path.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */,
                        nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (!hf || hf == (HANDLE)(intptr_t)-1) return hr_from_win32(tt_get_last_error());
        IStream_ *stm = nullptr;
        HRESULT hr = FileHandleStream::create(hf, false, true, &stm);
        if (hr < 0) {
            auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
            if (ch) ch(hf);
            return hr;
        }
        return tt::com_publish_owned(stream, stm);
    }

    HRESULT WINAPI GetDocumentTypeFromFile(const WCHAR *filename, int *t) override
    {
        if (!t || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), 0)) return E_POINTER;
        if (!filename) return E_POINTER;
        std::basic_string<WCHAR> path;
        HRESULT chr = copy_guest_filename(filename, path);
        if (chr < 0) return chr;
        auto cfw = XPS_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        if (!cfw) return E_FAIL;
        HANDLE hf = cfw(path.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */,
                        nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (!hf || hf == (HANDLE)(intptr_t)-1) return hr_from_win32(tt_get_last_error());
        auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
        if (ch) ch(hf);
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetDocumentTypeFromStream(IStream_ *, int *t) override
    { if (!t || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), 0)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI ConvertHDPhotoToJpegXR(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI ConvertJpegXRToHDPhoto(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreatePackageWriterOnFile1(const WCHAR *, void *, DWORD, BOOL, int, void *, void *, void *, void *, void *, int, IXpsOMPackageWriter_ **p) override
    { return notimpl_out((void **)p); }
    HRESULT WINAPI CreatePackageWriterOnStream1(ISequentialStream_ *, BOOL, int, void *, void *, void *, void *, void *, int, IXpsOMPackageWriter_ **p) override
    { return notimpl_out((void **)p); }
    HRESULT WINAPI CreatePackage1(void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePackageFromStream1(IStream_ *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePackageFromFile1(const WCHAR *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePage1(const XPS_SIZE_ *, const WCHAR *, void *, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreatePageFromStream1(IStream_ *, void *, void *, BOOL, void **p) override { return notimpl_out(p); }
    HRESULT WINAPI CreateRemoteDictionaryResourceFromStream1(IStream_ *, void *, void *, void **p) override { return notimpl_out(p); }
};

static HRESULT create_xps_om_object_factory(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *obj = new (std::nothrow) XpsOMObjectFactoryObj();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

struct StreamSenderAdapter final : ISequentialStream_ {
    LONG refs_ = 1;
    ISequentialStream_ *inner_;
    explicit StreamSenderAdapter(ISequentialStream_ *s) : inner_(s) {} /* adopts ref */
    ~StreamSenderAdapter() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StreamSenderAdapter *>(p);
        if (!self || tt_unwind_ending) return;
        ISequentialStream_ *in = self->inner_;
        self->inner_ = nullptr;
        delete self;
        if (in) tt::com_release_safe(in);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ISequentialStream_) {
            AddRef();
            return tt::com_publish_guest_owned(out, static_cast<ISequentialStream_ *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *, ULONG, ULONG *pcbRead) override
    {
        if (pcbRead && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbRead), 0))
            return STG_E_INVALIDPOINTER_;
        return STG_E_ACCESSDENIED_;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (!inner_ || !tt_probe_com_slots(inner_, {4}, false)) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        tt::AppCall app;
        return inner_->Write(pv, cb, pcbWritten);
    }
};

struct XpsPipelineObj final : tt::IUnknown {
    LONG refs_ = 1;
    tt::IUnknown *backing_;
    explicit XpsPipelineObj(tt::IUnknown *b) : backing_(b) {} /* adopts caller's ref */
    ~XpsPipelineObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<XpsPipelineObj *>(p);
        if (!self || tt_unwind_ending) return;
        tt::IUnknown *b = self->backing_;
        self->backing_ = nullptr;
        delete self;
        if (b) tt::com_release_safe(b);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown) {
            AddRef();
            return tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }
};

static HRESULT open_xps_job_state(const WCHAR *printerName, const WCHAR *jobName,
                                  const WCHAR *outputFileName, HANDLE progressEvent,
                                  HANDLE completionEvent, XpsPrintJobState **out_state)
{
    *out_state = nullptr;
    std::u16string pname_s;
    bool poom = false;
    if (!printerName || !tt_peek_guest_wstr(printerName, pname_s, false, &poom))
        return poom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (pname_s.empty()) return HR_INVALID_PRINTER_;

    std::u16string jname_s;
    if (jobName) {
        bool joom = false;
        if (!tt_peek_guest_wstr(jobName, jname_s, false, &joom))
            return joom ? E_OUTOFMEMORY : E_INVALIDARG;
    }

    std::basic_string<WCHAR> out_copy;
    if (outputFileName) {
        size_t out_len = 0;
        if (!tt_peek_len(outputFileName, &out_len)) return E_INVALIDARG;
        if (out_len > 0) {
            if (!tt_probe_try_resize_str(out_copy, out_len)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(out_copy.data(), outputFileName, out_len * sizeof(WCHAR))) return E_INVALIDARG;
        }
    }

    HANDLE h_file = nullptr;
    HANDLE h_printer = nullptr;
    UINT32 job_id = 0;
    bool doc_started = false;

    if (!out_copy.empty()) {
        auto cfw = XPS_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        if (!cfw) return E_FAIL;
        HANDLE hf = cfw(out_copy.c_str(), 0x40000000u /* GENERIC_WRITE */, 1u /* FILE_SHARE_READ */,
                        nullptr, 2u /* CREATE_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (!hf || hf == (HANDLE)(intptr_t)-1) return hr_from_win32(tt_get_last_error());
        h_file = hf;
        job_id = __atomic_fetch_add(&g_next_file_job_id, 1u, __ATOMIC_RELAXED);
    } else {
        auto opw = XPS_API("winspool.drv", OpenPrinterW, BOOL, WCHAR *, HANDLE *, void *);
        auto sdp = XPS_API("winspool.drv", StartDocPrinterW, DWORD, HANDLE, DWORD, void *);
        auto cp  = XPS_API("winspool.drv", ClosePrinter, BOOL, HANDLE);
        if (!opw || !sdp || !cp) return E_FAIL;

        {
            tt::GuestScratch<HANDLE> hp_sc;
            if (!hp_sc) return E_OUTOFMEMORY;
            *hp_sc.get() = nullptr;
            if (!opw(reinterpret_cast<WCHAR *>(pname_s.data()), hp_sc.get(), nullptr) || !*hp_sc.get()) {
                DWORD err = tt_get_last_error();
                return err ? hr_from_win32(err) : HR_INVALID_PRINTER_;
            }
            h_printer = *hp_sc.get();
        }
        WCHAR default_dname[] = { 'X','P','S',' ','P','r','i','n','t',' ','J','o','b', 0 };
        WCHAR dtype[] = { 'X','P','S','_','P','A','S','S', 0 };
        tt::GuestScratch<DOC_INFO_1W_xps_> di_sc;
        if (!di_sc) { cp(h_printer); return E_OUTOFMEMORY; }
        tt::UnwindUndo di_undo(di_sc.heap ? (void *)di_sc.ptr : nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
        *di_sc.get() = { !jname_s.empty() ? reinterpret_cast<WCHAR *>(jname_s.data()) : default_dname, nullptr, dtype };
        DWORD jid = sdp(h_printer, 1u, di_sc.get());
        if (jid == 0) {
            DWORD err = tt_get_last_error();
            cp(h_printer);
            return err ? hr_from_win32(err) : E_FAIL;
        }
        job_id = jid;
        doc_started = true;
    }

    auto *st = new (std::nothrow) XpsPrintJobState();
    if (!st) {
        auto ch = XPS_API("kernel32", CloseHandle, BOOL, HANDLE);
        if (h_file && ch) ch(h_file);
        if (h_printer) {
            auto edp = XPS_API("winspool.drv", EndDocPrinter, BOOL, HANDLE);
            auto cp  = XPS_API("winspool.drv", ClosePrinter, BOOL, HANDLE);
            if (doc_started && edp) edp(h_printer);
            if (cp) cp(h_printer);
        }
        return E_OUTOFMEMORY;
    }
    st->h_file = h_file;
    st->h_printer = h_printer;
    st->doc_started = doc_started;
    st->status.jobId = job_id;
    st->status.completion = XPS_JOB_IN_PROGRESS_;
    st->status.jobStatus = S_OK;
    st->ev_progress = dup_event_handle(progressEvent);
    st->ev_completion = dup_event_handle(completionEvent);
    *out_state = st;
    return S_OK;
}

static HRESULT validate_file_handle(HANDLE hFile)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return E_INVALIDARG;
    auto gft = XPS_API("kernel32", GetFileType, DWORD, HANDLE);
    if (!gft) return E_FAIL;
    tt_set_last_error(0);
    DWORD t = gft(hFile);
    if (t == 0 /* FILE_TYPE_UNKNOWN */ && tt_get_last_error() != 0)
        return HR_INVALID_HANDLE_;
    return S_OK;
}

} // namespace tt_xps_com

using namespace tt_xps_com;

/* ================================================================== xpsprint.dll (2 exports) */

static WINAPI HRESULT tt_StartXpsPrintJob(const WCHAR *printerName, const WCHAR *jobName,
                                          const WCHAR *outputFileName, HANDLE progressEvent,
                                          HANDLE completionEvent, BYTE *printablePagesOn,
                                          UINT32 printablePagesOnCount, void **xpsPrintJob,
                                          void **documentStream, void **printTicketStream)
{
    if (!documentStream || !tt_mem_writable(documentStream, sizeof(*documentStream))) return E_POINTER;
    if (xpsPrintJob && !tt_mem_writable(xpsPrintJob, sizeof(*xpsPrintJob))) return E_POINTER;
    if (printTicketStream && !tt_mem_writable(printTicketStream, sizeof(*printTicketStream))) return E_POINTER;
    if (xpsPrintJob && !tt::com_clear(xpsPrintJob)) return E_POINTER;
    if (!tt::com_clear(documentStream)) return E_POINTER;
    if (printTicketStream && !tt::com_clear(printTicketStream)) return E_POINTER;
    if (printablePagesOnCount > 0 && (!printablePagesOn || !tt_mem_readable(printablePagesOn, printablePagesOnCount)))
        return E_INVALIDARG;

    XpsPrintJobState *st = nullptr;
    HRESULT hr = open_xps_job_state(printerName, jobName, outputFileName, progressEvent, completionEvent, &st);
    if (hr < 0) return hr;

    XpsPrintJobObj *job = nullptr;
    if (xpsPrintJob) {
        job = new (std::nothrow) XpsPrintJobObj(st);
        if (!job) { st->release(); return E_OUTOFMEMORY; }
    }
    auto *doc = new (std::nothrow) XpsPrintJobStreamObj(st, false);
    if (!doc) {
        if (job) job->Release();
        st->release();
        return E_OUTOFMEMORY;
    }
    XpsPrintJobStreamObj *ticket = nullptr;
    if (printTicketStream) {
        ticket = new (std::nothrow) XpsPrintJobStreamObj(st, true);
        if (!ticket) {
            doc->Release();
            if (job) job->Release();
            st->release();
            return E_OUTOFMEMORY;
        }
    }
    st->release();
    bool ok = true;
    bool wrote_job = false, wrote_doc = false;
    if (xpsPrintJob) {
        ok = tt::com_poke_ptr_ms(xpsPrintJob, static_cast<IXpsPrintJob_ *>(job));
        wrote_job = ok;
    }
    if (ok) {
        ok = tt::com_poke_ptr_ms(documentStream, static_cast<IXpsPrintJobStream_ *>(doc));
        wrote_doc = ok;
    }
    if (ok && printTicketStream) {
        ok = tt::com_poke_ptr_ms(printTicketStream, static_cast<IXpsPrintJobStream_ *>(ticket));
    }
    if (!ok) {
        if (wrote_doc) (void)tt::com_clear(documentStream);
        if (wrote_job) (void)tt::com_clear(xpsPrintJob);
        if (ticket) ticket->Release();
        doc->Release();
        if (job) job->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_StartXpsPrintJob1(const WCHAR *printerName, const WCHAR *jobName,
                                           const WCHAR *outputFileName, HANDLE progressEvent,
                                           HANDLE completionEvent, void **xpsPrintJob,
                                           void **printContentReceiver)
{
    if (!printContentReceiver || !tt_mem_writable(printContentReceiver, sizeof(*printContentReceiver)))
        return E_POINTER;
    if (xpsPrintJob && !tt_mem_writable(xpsPrintJob, sizeof(*xpsPrintJob))) return E_POINTER;
    if (xpsPrintJob && !tt::com_clear(xpsPrintJob)) return E_POINTER;
    if (!tt::com_clear(printContentReceiver)) return E_POINTER;

    XpsPrintJobState *st = nullptr;
    HRESULT hr = open_xps_job_state(printerName, jobName, outputFileName, progressEvent, completionEvent, &st);
    if (hr < 0) return hr;

    XpsPrintJobObj *job = nullptr;
    if (xpsPrintJob) {
        job = new (std::nothrow) XpsPrintJobObj(st);
        if (!job) { st->release(); return E_OUTOFMEMORY; }
    }
    auto *target = new (std::nothrow) XpsOMPackageTargetObj(st);
    if (!target) {
        if (job) job->Release();
        st->release();
        return E_OUTOFMEMORY;
    }
    st->release();
    bool ok = true;
    bool wrote_job = false;
    if (xpsPrintJob) {
        ok = tt::com_poke_ptr_ms(xpsPrintJob, static_cast<IXpsPrintJob_ *>(job));
        wrote_job = ok;
    }
    if (ok) {
        ok = tt::com_poke_ptr_ms(printContentReceiver, static_cast<IXpsOMPackageTarget_ *>(target));
    }
    if (!ok) {
        if (wrote_job) (void)tt::com_clear(xpsPrintJob);
        target->Release();
        if (job) job->Release();
        return E_POINTER;
    }
    return S_OK;
}

TT_EXPORTS("xpsprint", xpsprint_mod,
    TT_X(StartXpsPrintJob),
    TT_X(StartXpsPrintJob1))

/* ================================================================== xpssvcs.dll (9 exports) */

static HRESULT create_xps_pipeline_obj(tt::IUnknown *pStream, void **ppOut)
{
    if (!tt::com_clear(ppOut)) return E_POINTER;
    if (!pStream || !tt_probe_com_slots(pStream, {}, true)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) XpsPipelineObj(pStream);
    if (!obj) return E_OUTOFMEMORY;
    tt::UnwindUndo undo_obj(obj, [](void *p) {
        auto *o = static_cast<XpsPipelineObj *>(p);
        o->backing_ = nullptr;
        delete o;
    });
    { tt::AppCall app; pStream->AddRef(); }
    undo_obj.end();
    return tt::com_publish_owned(ppOut, static_cast<tt::IUnknown *>(obj), obj);
}

static WINAPI HRESULT tt_CreateContainerConsumer(tt::IUnknown *pStream, void **ppConsumer)
{
    return create_xps_pipeline_obj(pStream, ppConsumer);
}

static WINAPI HRESULT tt_CreateContainerProducer(tt::IUnknown *pStream, void **ppProducer)
{
    return create_xps_pipeline_obj(pStream, ppProducer);
}

static WINAPI HRESULT tt_CreateReachPackageReceiver(tt::IUnknown *pStream, void *pReserved, void **ppReceiver)
{
    (void)pReserved;
    return create_xps_pipeline_obj(pStream, ppReceiver);
}

static WINAPI HRESULT tt_CreateReachPackageSender(tt::IUnknown *pStream, void *pReserved, void **ppSender)
{
    (void)pReserved;
    return create_xps_pipeline_obj(pStream, ppSender);
}

static WINAPI HRESULT tt_CreateSeekableBuffer(tt::IUnknown *pStream, void **ppBuffer)
{
    if (!tt::com_clear(ppBuffer)) return E_POINTER;
    if (pStream && !tt_probe_com_slots(pStream, {}, true)) return E_INVALIDARG;
    auto *buf = new (std::nothrow) SeekableBufferStream();
    return tt::com_publish_owned(ppBuffer, static_cast<IStream_ *>(buf), buf);
}

static WINAPI HRESULT tt_CreateStreamReceiverOnFileHandle(HANDLE hFile, void **ppReceiver)
{
    if (!tt::com_clear(ppReceiver)) return E_POINTER;
    HRESULT hr = validate_file_handle(hFile);
    if (hr < 0) return hr;
    IStream_ *stm = nullptr;
    hr = FileHandleStream::create(hFile, false, false, &stm);
    if (hr < 0) return hr;
    return tt::com_publish_owned(ppReceiver, stm);
}

static WINAPI HRESULT tt_CreateStreamSenderOnFileHandle(HANDLE hFile, void **ppSender)
{
    if (!tt::com_clear(ppSender)) return E_POINTER;
    HRESULT hr = validate_file_handle(hFile);
    if (hr < 0) return hr;
    IStream_ *stm = nullptr;
    hr = FileHandleStream::create(hFile, true, false, &stm);
    if (hr < 0) return hr;
    return tt::com_publish_owned(ppSender, stm);
}

static WINAPI HRESULT tt_CreateStreamSenderOnIStream(tt::IUnknown *pStream, void **ppSender)
{
    if (!tt::com_clear(ppSender)) return E_POINTER;
    if (!pStream || !tt_probe_com_slots(pStream, {}, true)) return E_INVALIDARG;
    ISequentialStream_ *seq = nullptr;
    GUID seq_iid = IID_ISequentialStream_;
    HRESULT hr;
    { tt::AppCall app; hr = pStream->QueryInterface(seq_iid, (void **)&seq); }
    if (hr < 0 || !seq) {
        seq = nullptr;
        GUID stm_iid = IID_IStream_;
        { tt::AppCall app; hr = pStream->QueryInterface(stm_iid, (void **)&seq); }
        if (hr < 0 || !seq) return hr < 0 ? hr : E_NOINTERFACE;
    }
    if (!tt_probe_com_slots(seq, {4}, true)) {
        if (tt_probe_com_slots(seq, {2}, false)) { tt::AppCall app; seq->Release(); }
        return E_NOINTERFACE;
    }
    auto *ad = new (std::nothrow) StreamSenderAdapter(seq);
    if (!ad) {
        { tt::AppCall app; seq->Release(); }
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(ppSender, static_cast<ISequentialStream_ *>(ad), ad);
}

static WINAPI HRESULT tt_DDLogHelper(const WCHAR *wszMessage)
{
    size_t n = 0;
    if (!wszMessage || !tt_peek_len(wszMessage, &n)) return E_INVALIDARG;
    TT_TRACE("xpssvcs: DDLogHelper len=%zu", n);
    return S_OK;
}

TT_EXPORTS("xpssvcs", xpssvcs_mod,
    TT_X(CreateContainerConsumer),
    TT_X(CreateContainerProducer),
    TT_X(CreateReachPackageReceiver),
    TT_X(CreateReachPackageSender),
    TT_X(CreateSeekableBuffer),
    TT_X(CreateStreamReceiverOnFileHandle),
    TT_X(CreateStreamSenderOnFileHandle),
    TT_X(CreateStreamSenderOnIStream),
    TT_X(DDLogHelper))

TT_COM_CLASS(xps_om_object_factory, CLSID_XpsOMObjectFactory_, create_xps_om_object_factory)

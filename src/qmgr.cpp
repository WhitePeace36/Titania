/*
 * qmgr.dll: Background Intelligent Transfer Service (BITS) svchost service entry point
 * and COM BackgroundCopyManager (CLSID_BackgroundCopyManager / IBackgroundCopyManager).
 *
 * Exports ServiceMain only (Win11 26100 qmgr.dll is a 64-bit svchost service DLL).
 * BackgroundCopyManager is registered via TT_COM_CLASS so CoCreateInstance works on both x64 and x86.
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <new>
#include <string>
#include <vector>

namespace tt_qmgr {

using tt::IUnknown;

static constexpr HRESULT BG_E_NOT_FOUND_ = (HRESULT)0x80200001;

TT_GUID(CLSID_BackgroundCopyManager_,  0x4991D34B, 0x80A1, 0x4291, 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97);
TT_GUID(IID_IBackgroundCopyManager_,   0x5CE34C0D, 0x0DC9, 0x4C1F, 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C);
TT_GUID(IID_IEnumBackgroundCopyJobs_,  0x1AF4F612, 0x3B71, 0x466F, 0x8F, 0x58, 0x7B, 0x6F, 0x73, 0xAC, 0x57, 0xAD);
TT_GUID(IID_IBackgroundCopyJob_,       0x37668D37, 0x507E, 0x4160, 0x93, 0x16, 0x26, 0x30, 0x6D, 0x15, 0x0B, 0x12);

struct IBackgroundCopyJob_;

struct IEnumBackgroundCopyJobs_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IBackgroundCopyJob_ **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumBackgroundCopyJobs_ **ppenum) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *puCount) = 0;
};

struct IBackgroundCopyManager_ : IUnknown {
    virtual HRESULT WINAPI CreateJob(LPCWSTR DisplayName, DWORD Type, GUID *pJobId, IBackgroundCopyJob_ **ppJob) = 0;
    virtual HRESULT WINAPI GetJob(const GUID &jobID, IBackgroundCopyJob_ **ppJob) = 0;
    virtual HRESULT WINAPI EnumJobs(DWORD dwFlags, IEnumBackgroundCopyJobs_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetErrorDescription(HRESULT hResult, DWORD LanguageId, LPWSTR *pErrorDescription) = 0;
};

static void *g_svc_status = nullptr;
static HANDLE g_stop_event = nullptr;
static DWORD g_svc_state = 1; /* SERVICE_STOPPED */

template <class F>
static inline F api(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

class EnumBackgroundCopyJobsImpl final : public tt::Com<EnumBackgroundCopyJobsImpl, IEnumBackgroundCopyJobs_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IEnumBackgroundCopyJobs_ });
    }
    HRESULT WINAPI Next(ULONG celt, IBackgroundCopyJob_ **rgelt, ULONG *pceltFetched) override
    {
        if (celt > 0) {
            size_t rbytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &rbytes) || !tt_mem_writable(rgelt, rbytes))
                return E_POINTER;
        }
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
        if (celt != 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched) *pceltFetched = 0;
        return celt == 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override { return celt == 0 ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { return S_OK; }
    HRESULT WINAPI Clone(IEnumBackgroundCopyJobs_ **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) EnumBackgroundCopyJobsImpl();
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCount(ULONG *puCount) override
    {
        if (!puCount || !tt_mem_writable(puCount, sizeof(*puCount))) return E_POINTER;
        *puCount = 0;
        return S_OK;
    }
};

class BackgroundCopyManagerImpl final : public tt::Com<BackgroundCopyManagerImpl, IBackgroundCopyManager_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IBackgroundCopyManager_ });
    }
    HRESULT WINAPI CreateJob(LPCWSTR DisplayName, DWORD Type, GUID *pJobId, IBackgroundCopyJob_ **ppJob) override
    {
        if (!DisplayName || !pJobId || !ppJob) return E_INVALIDARG;
        if (!tt_mem_writable(pJobId, sizeof(*pJobId)) || !tt_mem_writable(ppJob, sizeof(*ppJob))) return E_POINTER;
        *ppJob = nullptr;
        if (Type > 2u) return E_INVALIDARG;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetJob(const GUID &jobID, IBackgroundCopyJob_ **ppJob) override
    {
        if (!ppJob || !tt_mem_writable(ppJob, sizeof(*ppJob))) return E_POINTER;
        *ppJob = nullptr;
        const GUID *p = tt_refiid_ptr(jobID);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return BG_E_NOT_FOUND_;
    }
    HRESULT WINAPI EnumJobs(DWORD dwFlags, IEnumBackgroundCopyJobs_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(*ppEnum))) return E_POINTER;
        *ppEnum = nullptr;
        if (dwFlags & ~1u /* BG_JOB_ENUM_ALL_USERS */) return E_INVALIDARG;
        *ppEnum = new (std::nothrow) EnumBackgroundCopyJobsImpl();
        return *ppEnum ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetErrorDescription(HRESULT hResult, DWORD LanguageId, LPWSTR *pErrorDescription) override
    {
        (void)LanguageId;
        if (!pErrorDescription || !tt_mem_writable(pErrorDescription, sizeof(*pErrorDescription))) return E_POINTER;
        *pErrorDescription = nullptr;
        const char16_t *msg = u"The requested job was not found.";
        if (hResult != BG_E_NOT_FOUND_) msg = u"Background Intelligent Transfer Service error.";
        size_t len = 0;
        while (msg[len]) len++;
        auto alloc = api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc");
        if (!alloc) return E_OUTOFMEMORY;
        WCHAR *buf = (WCHAR *)alloc((len + 1) * sizeof(WCHAR));
        if (!buf) return E_OUTOFMEMORY;
        for (size_t i = 0; i <= len; i++) buf[i] = (WCHAR)msg[i];
        *pErrorDescription = buf;
        return S_OK;
    }
};

static HRESULT create_bits_manager(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *m = new (std::nothrow) BackgroundCopyManagerImpl();
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}

static void report_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    auto set_stat = api<BOOL (WINAPI *)(void *, const DWORD *)>("advapi32", "SetServiceStatus");
    void *h = __atomic_load_n(&g_svc_status, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_svc_state, state, __ATOMIC_RELEASE);
    /* SERVICE_STATUS: SERVICE_WIN32_SHARE_PROCESS (0x20) */
    DWORD accepted = (state == 4 /* SERVICE_RUNNING */)
                   ? (1u /* STOP */ | 4u /* SHUTDOWN */)
                   : 0u;
    DWORD st[7] = { 0x20u, state, accepted, exit_code, 0u, 0u, wait_hint };
    if (set_stat && h) set_stat(h, st);
}

static WINAPI DWORD svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    if (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        report_status(3 /* SERVICE_STOP_PENDING */, 0, 0);
        HANDLE ev = __atomic_load_n(&g_stop_event, __ATOMIC_ACQUIRE);
        auto set_ev = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent");
        if (set_ev && ev) set_ev(ev);
        return 0; /* NO_ERROR */
    }
    if (ctrl == 4 /* SERVICE_CONTROL_INTERROGATE */) {
        report_status(__atomic_load_n(&g_svc_state, __ATOMIC_ACQUIRE), 0, 0);
        return 0;
    }
    return 120; /* ERROR_CALL_NOT_IMPLEMENTED */
}

} // namespace tt_qmgr

static WINAPI void tt_qmgr_ServiceMain(DWORD argc, LPWSTR *argv)
{
    const WCHAR *name = (const WCHAR *)u"BITS";
    if (argc) {
        size_t n = 0;
        if (!argv || !tt_mem_readable(argv, sizeof(*argv)) || !argv[0] || !tt_safe_cwcsnlen(argv[0], 256, &n) || !n)
            return;
        name = argv[0];
    }
    auto reg_ctrl = tt_qmgr::api<void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *)>(
        "advapi32", "RegisterServiceCtrlHandlerExW");
    void *h = reg_ctrl ? reg_ctrl(name, tt_qmgr::svc_ctrl, nullptr) : nullptr;
    if (!h) return; /* Not started by the SCM */
    __atomic_store_n(&tt_qmgr::g_svc_status, h, __ATOMIC_RELEASE);
    tt_qmgr::report_status(2 /* SERVICE_START_PENDING */, 0, 3000);

    auto create_ev = tt_qmgr::api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW");
    auto wait_one = tt_qmgr::api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    auto close_h = tt_qmgr::api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    HANDLE ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) {
        tt_qmgr::report_status(1 /* SERVICE_STOPPED */, tt_get_last_error(), 0);
        return;
    }
    __atomic_store_n(&tt_qmgr::g_stop_event, ev, __ATOMIC_RELEASE);
    tt_qmgr::report_status(4 /* SERVICE_RUNNING */, 0, 0);

    if (wait_one) wait_one(ev, 0xFFFFFFFFu /* INFINITE */);

    __atomic_store_n(&tt_qmgr::g_stop_event, nullptr, __ATOMIC_RELEASE);
    if (close_h) close_h(ev);
    tt_qmgr::report_status(1 /* SERVICE_STOPPED */, 0, 0);
}

TT_COM_CLASS(BackgroundCopyManager, tt_qmgr::CLSID_BackgroundCopyManager_, tt_qmgr::create_bits_manager)

/* Win11 26100 qmgr.dll exports ServiceMain only (BITS svchost service). */
TT_EXPORTS("qmgr", qmgr,
    { "ServiceMain",         (void *)tt_qmgr_ServiceMain })

/*
 * windows.gaming.ui.gamebar.dll: Windows.Gaming.UI.GameBar WinRT static class.
 *
 * Exposes IGameBarStatics (Visible, IsInputRedirected, and their change events).
 * Titania does not render an Xbox Game Bar overlay, so Visible and IsInputRedirected
 * are always FALSE while event handlers are tracked with proper token/refcount semantics.
 */
#include "winrt.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include <pthread.h>
#include <vector>

namespace tt_gamebar {

TT_GUID(IID_IGameBarStatics, 0x1DB9A292, 0xCC78, 0x4173, 0xBE, 0x45, 0xB6, 0x1E, 0x67, 0x28, 0x3E, 0xA7);
TT_GUID(IID_IEventHandler_IInspectable, 0xC50898F6, 0xC536, 0x5F47, 0x85, 0x83, 0x8B, 0x2C, 0x24, 0x38, 0xA1, 0x3B);
static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;

struct IGameBarStatics : tt::IInspectable {
    virtual HRESULT WINAPI add_VisibilityChanged(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_VisibilityChanged(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI add_IsInputRedirectedChanged(tt::IUnknown *handler, EventRegistrationToken *token) = 0;
    virtual HRESULT WINAPI remove_IsInputRedirectedChanged(EventRegistrationToken token) = 0;
    virtual HRESULT WINAPI get_Visible(uint8_t *value) = 0;
    virtual HRESULT WINAPI get_IsInputRedirected(uint8_t *value) = 0;
};

struct HandlerEntry {
    int64_t token;
    tt::IUnknown *handler;
};

class GameBarFactory final : public tt::IActivationFactory {
    LONG refs_ = 1;
    struct StaticsTearOff final : IGameBarStatics {
        GameBarFactory *outer = nullptr;
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override { return outer->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return outer->AddRef(); }
        ULONG WINAPI Release() override { return outer->Release(); }
        HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override { return outer->GetIids(count, iids); }
        HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override { return outer->GetRuntimeClassName(name); }
        HRESULT WINAPI GetTrustLevel(int *level) override { return outer->GetTrustLevel(level); }
        HRESULT WINAPI add_VisibilityChanged(tt::IUnknown *handler, EventRegistrationToken *token) override
        {
            return outer->add_handler(outer->vis_handlers_, handler, token);
        }
        HRESULT WINAPI remove_VisibilityChanged(EventRegistrationToken token) override
        {
            return outer->remove_handler(outer->vis_handlers_, token);
        }
        HRESULT WINAPI add_IsInputRedirectedChanged(tt::IUnknown *handler, EventRegistrationToken *token) override
        {
            return outer->add_handler(outer->input_handlers_, handler, token);
        }
        HRESULT WINAPI remove_IsInputRedirectedChanged(EventRegistrationToken token) override
        {
            return outer->remove_handler(outer->input_handlers_, token);
        }
        HRESULT WINAPI get_Visible(uint8_t *value) override
        {
            if (!value || !tt_mem_writable(value, sizeof *value)) return E_POINTER;
            *value = 0;
            return S_OK;
        }
        HRESULT WINAPI get_IsInputRedirected(uint8_t *value) override
        {
            if (!value || !tt_mem_writable(value, sizeof *value)) return E_POINTER;
            *value = 0;
            return S_OK;
        }
    };

    StaticsTearOff statics_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<HandlerEntry> vis_handlers_;
    std::vector<HandlerEntry> input_handlers_;
    int64_t next_token_ = 1;

    HRESULT add_handler(std::vector<HandlerEntry> &list, tt::IUnknown *handler, EventRegistrationToken *token)
    {
        if (!token || !tt_mem_writable(token, sizeof *token)) return E_POINTER;
        EventRegistrationToken zero = { 0 };
        memcpy(token, &zero, sizeof zero);
        if (!handler) return E_INVALIDARG;
        if (!tt_probe_com_iface(handler, 3, true)) return E_INVALIDARG;
        tt::IUnknown *eh = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        {
            GUID iid_eh = IID_IEventHandler_IInspectable;
            asm volatile("" : "+m"(iid_eh));
            tt::AppCall app;
            qhr = handler->QueryInterface(iid_eh, (void **)&eh);
        }
        if (qhr < 0) return qhr;
        if (!eh || !tt_probe_com_iface(eh, 4, true)) {
            if (eh && tt_probe_com_iface(eh, 3, true)) { tt::AppCall app; eh->Release(); }
            return E_NOINTERFACE;
        }
        int64_t id = 0;
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_vec_grow(list, list.size() + 1u)) {
                oom = true;
            } else {
                id = next_token_++;
                list.push_back({ id, eh });
            }
        }
        if (oom) {
            tt::AppCall app;
            eh->Release();
            return E_OUTOFMEMORY;
        }
        EventRegistrationToken out = { id };
        if (!tt_probe_poke_copy(token, &out, sizeof out)) {
            tt::IUnknown *drop = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = 0; i < list.size(); i++) {
                    if (list[i].token == id) {
                        drop = list[i].handler;
                        list.erase(list.begin() + (ptrdiff_t)i);
                        break;
                    }
                }
            }
            if (drop) { tt::AppCall app; drop->Release(); }
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT remove_handler(std::vector<HandlerEntry> &list, EventRegistrationToken token)
    {
        tt::IUnknown *victim = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < list.size(); i++) {
                if (list[i].token == token.value) {
                    victim = list[i].handler;
                    list.erase(list.begin() + (ptrdiff_t)i);
                    break;
                }
            }
        }
        if (victim) tt::com_release_safe(victim);
        return S_OK;
    }

public:
    GameBarFactory() { statics_.outer = this; }
    ~GameBarFactory()
    {
        pthread_mutex_destroy(&lock_);
        if (tt_unwind_ending || (vis_handlers_.empty() && input_handlers_.empty())) return;
        struct Drain {
            std::vector<HandlerEntry> vis, inp;
            static void run(void *p)
            {
                auto *d = static_cast<Drain *>(p);
                if (!d || tt_unwind_ending) return;
                {
                    tt::UnwindUndo rearm(d, run);
                    while (!d->vis.empty()) {
                        tt::IUnknown *h = d->vis.back().handler;
                        d->vis.pop_back();
                        tt::com_release_safe(h);
                    }
                    while (!d->inp.empty()) {
                        tt::IUnknown *h = d->inp.back().handler;
                        d->inp.pop_back();
                        tt::com_release_safe(h);
                    }
                    rearm.end();
                }
                delete d;
            }
        };
        if (auto *d = new (std::nothrow) Drain()) {
            d->vis.swap(vis_handlers_);
            d->inp.swap(input_handlers_);
            Drain::run(d);
        } else {
            for (auto &e : vis_handlers_) tt::com_release_safe(e.handler);
            for (auto &e : input_handlers_) tt::com_release_safe(e.handler);
        }
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return (ULONG)(r > 1 ? r - 1 : 1);
    }

    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(iid, &id)) return E_POINTER;
        if (id == IID_IUnknown || id == IID_IInspectable || id == IID_IActivationFactory || id == IID_IAgileObject) {
            AddRef();
            *out = static_cast<tt::IActivationFactory *>(this);
            return S_OK;
        }
        if (id == IID_IGameBarStatics) {
            AddRef();
            *out = static_cast<IGameBarStatics *>(&statics_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivationFactory, &IID_IGameBarStatics });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override { return tt_winrt_factory_class_name(name); }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!level || !tt_mem_writable(level, sizeof *level)) return E_POINTER;
        *level = 0; /* BaseTrust */
        return S_OK;
    }
    HRESULT WINAPI ActivateInstance(tt::IInspectable **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return E_NOTIMPL;
    }
};

HRESULT get_gamebar_factory(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID id;
    if (!tt_probe_guid_ref(iid, &id)) return E_INVALIDARG;
    static GameBarFactory *cached = nullptr;
    GameBarFactory *obj = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (!obj) {
        GameBarFactory *fresh = new (std::nothrow) GameBarFactory();
        if (!fresh) return E_OUTOFMEMORY;
        GameBarFactory *expected = nullptr;
        if (__atomic_compare_exchange_n(&cached, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            obj = fresh;
        } else {
            delete fresh;
            obj = expected;
        }
    }
    return obj->QueryInterface(id, out);
}

} // namespace tt_gamebar

TT_WINRT_CLASS(GameBar, u"Windows.Gaming.UI.GameBar", tt_gamebar::get_gamebar_factory)

static WINAPI HRESULT tt_gamebar_DllCanUnloadNow(void) { return S_FALSE; }

static WINAPI HRESULT tt_gamebar_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return tt_gamebar::CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_gamebar_DllGetActivationFactory(HSTRING cls, tt::IActivationFactory **out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    if (!cls) return E_INVALIDARG;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(cls, &len);
    static const char16_t kName[] = u"Windows.Gaming.UI.GameBar";
    constexpr uint32_t kLen = (uint32_t)(sizeof(kName) / sizeof(kName[0]) - 1);
    if (!buf || len != kLen || memcmp(buf, kName, kLen * sizeof(WCHAR)) != 0)
        return tt_gamebar::CLASS_E_CLASSNOTAVAILABLE_;
    return tt_gamebar::get_gamebar_factory(IID_IActivationFactory, (void **)out);
}

TT_EXPORTS("windows.gaming.ui.gamebar", windows_gaming_ui_gamebar,
    { "DllCanUnloadNow",         (void *)tt_gamebar_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_gamebar_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_gamebar_DllGetClassObject })

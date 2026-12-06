/*
 * gamingtcui.dll: Xbox Live / PC Game UI helpers (ProcessPendingGameUI, ShowPlayerPickerUI,
 * ShowProfileCardUI, CheckGamingPrivilegeSilently).
 *
 * Titania does not fake an Xbox Live account or session: privilege checks honestly report FALSE,
 * and UI operations queue deterministic empty/completed callbacks that ProcessPendingGameUI drains
 * unlocked on the caller's thread.
 */
#include "titania.h"
#include "winrt.h"
#include <deque>
#include <stdint.h>
#include <string.h>

namespace {

typedef void (WINAPI *GameUICompletionRoutine)(HRESULT returnCode, void *context);
typedef void (WINAPI *PlayerPickerUICompletionRoutine)(HRESULT returnCode, void *context,
                                                       const HSTRING *selectedXuids, size_t selectedXuidsCount);

struct pending_ui {
    bool is_picker;
    PlayerPickerUICompletionRoutine picker_cb;
    GameUICompletionRoutine game_cb;
    void *context;
};

pthread_mutex_t g_ui_lock = PTHREAD_MUTEX_INITIALIZER;
std::deque<pending_ui> *g_pending;

bool valid_hstring(HSTRING h)
{
    if (!h) return true;   /* NULL is the empty HSTRING in WinRT */
    return tt_mem_readable(h, TT_64 ? 24 : 20);
}

bool valid_hstring_array(const HSTRING *arr, size_t count)
{
    if (!count) return true;
    if (!arr || count > SIZE_MAX / sizeof(HSTRING)) return false;
    if (!tt_mem_readable(arr, count * sizeof(HSTRING))) return false;
    size_t check = count < 4096 ? count : 4096;
    for (size_t i = 0; i < check; i++) {
        HSTRING h = nullptr;
        memcpy(&h, arr + i, sizeof(HSTRING));
        if (!valid_hstring(h)) return false;
    }
    return true;
}

void enqueue_ui(const pending_ui &item)
{
    tt::ScopedLock l(g_ui_lock);
    if (!g_pending) g_pending = new std::deque<pending_ui>();
    g_pending->push_back(item);
}

} // namespace

static WINAPI HRESULT tt_ProcessPendingGameUI(BOOL waitForCompletion)
{
    size_t budget = 0;
    {
        tt::ScopedLock l(g_ui_lock);
        if (!g_pending || g_pending->empty()) return S_OK;
        budget = waitForCompletion ? 4096 : g_pending->size();
    }
    for (size_t done = 0; done < budget; done++) {
        pending_ui item{};
        {
            tt::ScopedLock l(g_ui_lock);
            if (!g_pending || g_pending->empty()) break;
            item = g_pending->front();
            g_pending->pop_front();
        }
        if (item.is_picker) {
            if (item.picker_cb) item.picker_cb(S_OK, item.context, nullptr, 0);
        } else {
            if (item.game_cb) item.game_cb(S_OK, item.context);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_ShowPlayerPickerUI(HSTRING promptDisplayText,
                                            const HSTRING *xuids, size_t xuidCount,
                                            const HSTRING *preselectedXuids, size_t preselectedXuidCount,
                                            size_t minSelectionCount, size_t maxSelectionCount,
                                            PlayerPickerUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(promptDisplayText)) return E_INVALIDARG;
    if (!valid_hstring_array(xuids, xuidCount)) return E_INVALIDARG;
    if (!valid_hstring_array(preselectedXuids, preselectedXuidCount)) return E_INVALIDARG;
    if (minSelectionCount > maxSelectionCount) return E_INVALIDARG;
    if (minSelectionCount > xuidCount) return E_INVALIDARG;

    if (completionRoutine)
        enqueue_ui({ true, completionRoutine, nullptr, context });
    return S_OK;
}

static WINAPI HRESULT tt_ShowProfileCardUI(HSTRING targetUserXuid,
                                           GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(targetUserXuid)) return E_INVALIDARG;

    if (completionRoutine)
        enqueue_ui({ false, nullptr, completionRoutine, context });
    return S_OK;
}

static WINAPI HRESULT tt_CheckGamingPrivilegeSilently(UINT32 privilegeId, HSTRING scope, HSTRING policy, BOOL *hasPrivilege)
{
    (void)privilegeId;
    if (!hasPrivilege || !tt_mem_writable(hasPrivilege, sizeof(BOOL))) return E_POINTER;
    if (!valid_hstring(scope) || !valid_hstring(policy)) return E_INVALIDARG;
    BOOL granted = FALSE;
    memcpy(hasPrivilege, &granted, sizeof(BOOL));
    return S_OK;
}

TT_EXPORTS("gamingtcui", gamingtcui,
    TT_X(ProcessPendingGameUI),
    TT_X(ShowPlayerPickerUI),
    TT_X(ShowProfileCardUI),
    TT_X(CheckGamingPrivilegeSilently))

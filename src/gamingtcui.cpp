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
#include "util/code_ptr.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <deque>
#include <new>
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
    HRESULT result;
};

pthread_mutex_t g_ui_lock = PTHREAD_MUTEX_INITIALIZER;
std::deque<pending_ui> *g_pending;

bool valid_user(void *user)
{
    if (!user) return true;
    return tt_mem_readable(user, sizeof(void *));
}

bool valid_hstring(HSTRING h)
{
    if (!h) return true;   /* NULL is the empty HSTRING in WinRT */
    uint32_t len = 0;
    return tt_hstring_buffer(h, &len) != nullptr;
}

bool valid_nonempty_hstring(HSTRING h)
{
    if (!h) return false;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(h, &len);
    return buf != nullptr && len > 0;
}

bool valid_hstring_array(const HSTRING *arr, size_t count)
{
    if (!count) return true;
    if (!arr || count > SIZE_MAX / sizeof(HSTRING)) return false;
    if (!tt_mem_readable(arr, count * sizeof(HSTRING))) return false;
    for (size_t i = 0; i < count; i++) {
        HSTRING h = nullptr;
        memcpy(&h, arr + i, sizeof(HSTRING));
        if (!valid_hstring(h)) return false;
    }
    return true;
}

HRESULT enqueue_ui(const pending_ui &item)
{
    tt::SysvScopedLock l(g_ui_lock);
    if (!g_pending) {
        if (!tt::try_alloc_probe(sizeof(std::deque<pending_ui>) + 512u + 32u * sizeof(void *)))
            return E_OUTOFMEMORY;
        g_pending = new (std::nothrow) std::deque<pending_ui>();
        if (!g_pending) return E_OUTOFMEMORY;
    }
    if (!tt::try_deque_push_ok(*g_pending)) return E_OUTOFMEMORY;
    g_pending->push_back(item);
    return S_OK;
}

void invoke_ui(const pending_ui &item, HRESULT hr)
{
    if (item.is_picker) {
        if (item.picker_cb && tt_code_callable((const void *)item.picker_cb)) {
            tt::AppCall app;
            item.picker_cb(hr, item.context, nullptr, 0);
        }
    } else {
        if (item.game_cb && tt_code_callable((const void *)item.game_cb)) {
            tt::AppCall app;
            item.game_cb(hr, item.context);
        }
    }
}

} // namespace

static WINAPI HRESULT tt_ProcessPendingGameUI(BOOL waitForCompletion)
{
    size_t budget = 0;
    {
        tt::SysvScopedLock l(g_ui_lock);
        if (!g_pending || g_pending->empty()) return S_OK;
        budget = g_pending->size();
    }
    for (size_t done = 0; waitForCompletion || done < budget; done++) {
        pending_ui item{};
        {
            tt::SysvScopedLock l(g_ui_lock);
            if (!g_pending || g_pending->empty()) break;
            item = g_pending->front();
            g_pending->pop_front();
        }
        invoke_ui(item, item.result);
    }
    return S_OK;
}

static WINAPI HRESULT tt_TryCancelPendingGameUI(void)
{
    std::deque<pending_ui> *cancelled = nullptr;
    {
        tt::SysvScopedLock l(g_ui_lock);
        if (g_pending && !g_pending->empty()) {
            cancelled = g_pending;
            g_pending = nullptr;
        }
    }
    if (!cancelled) return S_OK;
    tt::UnwindUndo undo(cancelled, [](void *p) { delete static_cast<std::deque<pending_ui> *>(p); });
    for (const auto &item : *cancelled)
        invoke_ui(item, (HRESULT)0x80004004u /* E_ABORT */);
    undo.end();
    delete cancelled;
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

    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ true, completionRoutine, nullptr, context, S_OK });
    }
    return S_OK;
}

static WINAPI HRESULT tt_ShowPlayerPickerUIForUser(void *user, HSTRING promptDisplayText,
                                                   const HSTRING *xuids, size_t xuidCount,
                                                   const HSTRING *preselectedXuids, size_t preselectedXuidCount,
                                                   size_t minSelectionCount, size_t maxSelectionCount,
                                                   PlayerPickerUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowPlayerPickerUI(promptDisplayText, xuids, xuidCount, preselectedXuids, preselectedXuidCount,
                                 minSelectionCount, maxSelectionCount, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowProfileCardUI(HSTRING targetUserXuid,
                                           GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(targetUserXuid)) return E_INVALIDARG;

    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}

static WINAPI HRESULT tt_ShowProfileCardUIForUser(void *user, HSTRING targetUserXuid,
                                                  GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowProfileCardUI(targetUserXuid, completionRoutine, context);
}

static WINAPI HRESULT tt_CheckGamingPrivilegeSilently(UINT32 privilegeId, HSTRING scope, HSTRING policy, BOOL *hasPrivilege)
{
    (void)privilegeId;
    if (!valid_nonempty_hstring(scope) || !valid_nonempty_hstring(policy)) return E_INVALIDARG;
    if (!hasPrivilege || !tt_mem_writable(hasPrivilege, sizeof(BOOL))) return E_POINTER;
    BOOL granted = FALSE;
    memcpy(hasPrivilege, &granted, sizeof(BOOL));
    return S_OK;
}

static WINAPI HRESULT tt_CheckGamingPrivilegeSilentlyForUser(void *user, UINT32 privilegeId, HSTRING scope, HSTRING policy, BOOL *hasPrivilege)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_CheckGamingPrivilegeSilently(privilegeId, scope, policy, hasPrivilege);
}

static WINAPI HRESULT tt_CheckGamingPrivilegeWithUI(UINT32 privilegeId, HSTRING scope, HSTRING policy, HSTRING friendlyMessage,
                                                    GameUICompletionRoutine completionRoutine, void *context)
{
    (void)privilegeId;
    if (!valid_hstring(scope) || !valid_hstring(policy) || !valid_hstring(friendlyMessage)) return E_INVALIDARG;
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, (HRESULT)0x80070005u /* E_ACCESSDENIED */ });
    }
    return S_OK;
}

static WINAPI HRESULT tt_CheckGamingPrivilegeWithUIForUser(void *user, UINT32 privilegeId, HSTRING scope, HSTRING policy,
                                                           HSTRING friendlyMessage, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_CheckGamingPrivilegeWithUI(privilegeId, scope, policy, friendlyMessage, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowChangeFriendRelationshipUI(HSTRING targetUserXuid, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(targetUserXuid)) return E_INVALIDARG;
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowChangeFriendRelationshipUIForUser(void *user, HSTRING targetUserXuid, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowChangeFriendRelationshipUI(targetUserXuid, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowCustomizeUserProfileUI(GameUICompletionRoutine completionRoutine, void *context)
{
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowCustomizeUserProfileUIForUser(void *user, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowCustomizeUserProfileUI(completionRoutine, context);
}

static WINAPI HRESULT tt_ShowFindFriendsUI(GameUICompletionRoutine completionRoutine, void *context)
{
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowFindFriendsUIForUser(void *user, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowFindFriendsUI(completionRoutine, context);
}

static WINAPI HRESULT tt_ShowGameInfoUI(UINT32 titleId, GameUICompletionRoutine completionRoutine, void *context)
{
    (void)titleId;
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowGameInfoUIForUser(void *user, UINT32 titleId, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowGameInfoUI(titleId, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowGameInviteUI(HSTRING scid, HSTRING sessionTemplate, HSTRING sessionId, HSTRING invitationText,
                                          GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(scid) || !valid_hstring(sessionTemplate) || !valid_hstring(sessionId) || !valid_hstring(invitationText))
        return E_INVALIDARG;
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowGameInviteUIForUser(void *user, HSTRING scid, HSTRING sessionTemplate, HSTRING sessionId, HSTRING invitationText,
                                                 GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowGameInviteUI(scid, sessionTemplate, sessionId, invitationText, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowGameInviteUIWithContext(HSTRING scid, HSTRING sessionTemplate, HSTRING sessionId, HSTRING invitationText,
                                                     HSTRING customActivationContext, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_hstring(customActivationContext)) return E_INVALIDARG;
    return tt_ShowGameInviteUI(scid, sessionTemplate, sessionId, invitationText, completionRoutine, context);
}
static WINAPI HRESULT tt_ShowGameInviteUIWithContextForUser(void *user, HSTRING scid, HSTRING sessionTemplate, HSTRING sessionId,
                                                            HSTRING invitationText, HSTRING customActivationContext,
                                                            GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowGameInviteUIWithContext(scid, sessionTemplate, sessionId, invitationText, customActivationContext, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowTitleAchievementsUI(UINT32 titleId, GameUICompletionRoutine completionRoutine, void *context)
{
    (void)titleId;
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowTitleAchievementsUIForUser(void *user, UINT32 titleId, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowTitleAchievementsUI(titleId, completionRoutine, context);
}

static WINAPI HRESULT tt_ShowUserSettingsUI(GameUICompletionRoutine completionRoutine, void *context)
{
    if (completionRoutine) {
        if (!tt_code_callable((const void *)completionRoutine)) return E_INVALIDARG;
        return enqueue_ui({ false, nullptr, completionRoutine, context, S_OK });
    }
    return S_OK;
}
static WINAPI HRESULT tt_ShowUserSettingsUIForUser(void *user, GameUICompletionRoutine completionRoutine, void *context)
{
    if (!valid_user(user)) return E_INVALIDARG;
    return tt_ShowUserSettingsUI(completionRoutine, context);
}

TT_EXPORTS("gamingtcui", gamingtcui,
    TT_X(CheckGamingPrivilegeSilently),
    TT_X(CheckGamingPrivilegeSilentlyForUser),
    TT_X(CheckGamingPrivilegeWithUI),
    TT_X(CheckGamingPrivilegeWithUIForUser),
    TT_X(ProcessPendingGameUI),
    TT_X(ShowChangeFriendRelationshipUI),
    TT_X(ShowChangeFriendRelationshipUIForUser),
    TT_X(ShowCustomizeUserProfileUI),
    TT_X(ShowCustomizeUserProfileUIForUser),
    TT_X(ShowFindFriendsUI),
    TT_X(ShowFindFriendsUIForUser),
    TT_X(ShowGameInfoUI),
    TT_X(ShowGameInfoUIForUser),
    TT_X(ShowGameInviteUI),
    TT_X(ShowGameInviteUIForUser),
    TT_X(ShowGameInviteUIWithContext),
    TT_X(ShowGameInviteUIWithContextForUser),
    TT_X(ShowPlayerPickerUI),
    TT_X(ShowPlayerPickerUIForUser),
    TT_X(ShowProfileCardUI),
    TT_X(ShowProfileCardUIForUser),
    TT_X(ShowTitleAchievementsUI),
    TT_X(ShowTitleAchievementsUIForUser),
    TT_X(ShowUserSettingsUI),
    TT_X(ShowUserSettingsUIForUser),
    TT_X(TryCancelPendingGameUI))

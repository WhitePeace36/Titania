/*
 * Kernel Transaction Manager (ktmw32): transaction objects for the transacted file and registry
 * APIs. Operations inside a transaction are applied immediately (Titania has no transactional
 * storage), so CommitTransaction succeeds and RollbackTransaction reports that nothing can be
 * undone (ERROR_NOT_SUPPORTED). Programs such as the Discord game SDK only need the handles.
 */
#include "titania.h"

namespace {
struct tx_state { DWORD state; };   /* 0 active, 1 committed, 2 rolled back */
}
static void tx_destroy(void *p) { delete (tx_state *)p; }
static tx_state *tx_get(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'T' || r->u.custom.destroy != tx_destroy) return nullptr;
    return (tx_state *)r->u.custom.data;
}
/* Returns 0 (active), 1 (committed), 2 (rolled back), or -1 (not a KTM transaction handle). */
int tt_ktm_tx_state(HANDLE h)
{
    tx_state *t = tx_get(h);
    return t ? (int)t->state : -1;
}
static WINAPI HANDLE tt_CreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    (void)uow; (void)opts; (void)iso; (void)isof; (void)timeout; (void)desc;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = 'T'; o->u.custom.data = new tx_state{ 0 }; o->u.custom.destroy = tx_destroy;
    return tt_handle_alloc_sa(o, sa);
}
static WINAPI BOOL tt_CommitTransaction(HANDLE h)
{
    tx_state *t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (t->state == 2) { tt_set_last_error(6702 /* ERROR_TRANSACTION_ALREADY_ABORTED */); return FALSE; }
    t->state = 1;
    return TRUE;
}
static WINAPI BOOL tt_CommitTransactionAsync(HANDLE h) { return tt_CommitTransaction(h); }
static WINAPI BOOL tt_RollbackTransaction(HANDLE h)
{
    tx_state *t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (t->state == 1) { tt_set_last_error(6703 /* ERROR_TRANSACTION_ALREADY_COMMITTED */); return FALSE; }
    t->state = 2;
    tt_set_last_error(50 /* ERROR_NOT_SUPPORTED: the changes were applied immediately */);
    return FALSE;
}
static WINAPI BOOL tt_RollbackTransactionAsync(HANDLE h) { return tt_RollbackTransaction(h); }
/* TRANSACTION_OUTCOME: 1 undetermined, 2 committed, 3 aborted */
static WINAPI BOOL tt_GetTransactionInformation(HANDLE h, DWORD *outcome, DWORD *iso, DWORD *isof, DWORD *timeout, DWORD n, LPWSTR desc)
{
    tx_state *t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (outcome) *outcome = t->state == 1 ? 2 : t->state == 2 ? 3 : 1;
    if (iso) *iso = 0;
    if (isof) *isof = 0;
    if (timeout) *timeout = 0;
    if (desc && n) desc[0] = 0;
    return TRUE;
}

TT_EXPORTS("ktmw32", ktm,
    TT_X(CreateTransaction), TT_X(CommitTransaction), TT_X(CommitTransactionAsync), TT_X(RollbackTransaction),
    TT_X(RollbackTransactionAsync), TT_X(GetTransactionInformation))

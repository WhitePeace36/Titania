#pragma once
/* Titania's own work inside a call of a thread that impersonates: done as the process, the thread's token comes back
 * at the end (Windows components use RevertToSelf and SetThreadToken so). Costs a load when the thread does not. */
#include "titania.h"
void *tt_impersonation_suspend(tt_thread *t);          /* src/security.cpp */
void tt_impersonation_resume(tt_thread *t, void *k);

namespace tt {
class AsProcess {
    tt_thread *t = tt_current();
    void *k = t && __atomic_load_n(&t->imp_token, __ATOMIC_ACQUIRE) ? tt_impersonation_suspend(t) : nullptr;
public:
    AsProcess() = default;
    AsProcess(const AsProcess &) = delete;
    AsProcess &operator=(const AsProcess &) = delete;
    ~AsProcess() { if (k) tt_impersonation_resume(t, k); }
};
}

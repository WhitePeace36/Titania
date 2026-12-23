#pragma once
/* Titania's own work inside a call of a thread that impersonates: done as the process (Windows components use RevertToSelf
 * and SetThreadToken so). The thread keeps its token, so what other threads see of it or set meanwhile is right. */
extern __thread unsigned tt_as_process;   /* src/security.cpp: thread_token() of the thread itself gives none */

namespace tt {
struct AsProcess {
    AsProcess() { tt_as_process++; }
    AsProcess(const AsProcess &) = delete;
    AsProcess &operator=(const AsProcess &) = delete;
    ~AsProcess() { tt_as_process--; }
};
}

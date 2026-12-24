/* rmt.h - shared by the starter, the program whose thread ends and its DLL: only fixed-width members, the programs are of both kinds */
#include <windows.h>
#include <stdint.h>
typedef struct { volatile LONG tid, go, ended, spin; volatile int64_t t_end, t_detach, t_detached, t_lock; volatile LONG pid, lock, unlock, ready; } Rmt;
static __inline int64_t now_(void) { LARGE_INTEGER i; QueryPerformanceCounter(&i); return i.QuadPart; }

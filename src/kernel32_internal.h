/* kernel32_internal.h: declarations shared by the kernel32.cpp group (kernel32, kernel32_vm, kernel32_heap,
 * kernel32_sysinfo; see kernel32.cpp) */
#pragma once

#include "titania.h"
#include "codepage.h"
#include "fingerprint.h"
#include <emmintrin.h>
#include <vector>
#include <string>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/personality.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <cpuid.h>
#include <wctype.h>
#include <ctype.h>
#include <strings.h>
#include <malloc.h>
#include <sys/time.h>

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000
#define MEM_DECOMMIT 0x4000
#define MEM_RELEASE 0x8000
#define MEM_FREE    0x10000
#define MEM_PRIVATE 0x20000
#define MEM_MAPPED  0x40000
#define MEM_RESET   0x80000
#define MEM_TOP_DOWN 0x100000
#define MEM_IMAGE   0x1000000
#define MEM_LARGE_PAGES 0x20000000

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
constexpr uintptr_t VM_HOST_LO = (uintptr_t)(0x60000000000ull), VM_HOST_HI = (uintptr_t)(0x80000000000ull);
uintptr_t tt_max_app_address(void);
/* one host mapping, from the kernel (kernel32_vm.cpp, PROCMAP_QUERY without the name): file = a private mapping of
 * a file (not a memfd, anything under /dev/ or an anonymous inode; decided once per device); memfd = /memfd:*;
 * vdso = [vdso], [vvar*], or host [heap] */
struct tt_host_vma_info { uintptr_t lo, hi; int prot; bool shared, file, memfd, vdso; uint64_t ino, dev; };
int tt_host_vma(uintptr_t a, bool next, tt_host_vma_info *v);

/* defined in one file of the group, declared nowhere else */
extern bool tt_vm_low;

namespace tt_k32 {
/* defined in one file of the kernel32.cpp group and used by the others */
WINAPI void *tt_VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD prot);
WINAPI BOOL tt_VirtualFree(void *addr, SIZE_T size, DWORD type);
void *tt_virtual_alloc_slab(SIZE_T size, DWORD type, DWORD prot, DWORD *err);
extern uint64_t vm_free_bytes;
} // namespace tt_k32
using namespace tt_k32;

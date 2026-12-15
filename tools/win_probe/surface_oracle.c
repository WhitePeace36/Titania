/*
 * surface_oracle.c -- Oracle Layer 2: Windows vs Titania Surface Prober
 *
 * Compiles cleanly under:
 *   - MSVC:  cl /nologo /O2 /std:c11 surface_oracle.c ole32.lib ...
 *   - MinGW: x86_64-w64-mingw32-gcc / i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror
 *
 * Emits deterministic 4-column TSV:
 *   <kind>\t<key>\t<status>\t<detail>
 *
 * Phases (all 4 run by default in order A -> B -> C -> D):
 *   A: Builtin DLLs & PE EAT (exports + ordinals, DONT_RESOLVE_DLL_REFERENCES)
 *   B: API-Set Schema v6 (PEB->ApiSetMap + ntdll!ApiSetQueryApiSetPresence)
 *   C: COM CLSID activation + 10-IID QI + DllGetClassObject (STA + MTA, isolated workers)
 *   D: WinRT ActivatableClassIds (RoGetActivationFactory + RoActivateInstance, isolated workers)
 */
#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#include <intrin.h>
#else
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#include "oracle_surface_table.h"

/* ------------------------------------------------------------------ common helpers */

static int ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static void copy_lower_sanitized_n(char *dst, size_t dst_sz, const char *src, size_t max_src)
{
    size_t j = 0;
    for (size_t i = 0; src && i < max_src && src[i] && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20 || c >= 0x7f) c = '?';
        dst[j++] = (char)ascii_tolower((int)c);
    }
    dst[j] = '\0';
}

static uintptr_t read_teb_ptr(size_t off)
{
#if defined(_MSC_VER)
#  if defined(_WIN64)
    return (uintptr_t)__readgsqword((unsigned long)off);
#  else
    return (uintptr_t)__readfsdword((unsigned long)off);
#  endif
#else
#  if defined(_WIN64)
    uintptr_t v = 0;
    __asm__ __volatile__("movq %%gs:(%1), %0" : "=r"(v) : "r"(off));
    return v;
#  else
    uintptr_t v = 0;
    __asm__ __volatile__("movl %%fs:(%1), %0" : "=r"(v) : "r"(off));
    return v;
#  endif
#endif
}

static GUID make_guid(const surface_com_t *c)
{
    GUID g;
    g.Data1 = c->d1;
    g.Data2 = c->d2;
    g.Data3 = c->d3;
    memcpy(g.Data4, c->d4, 8);
    return g;
}

#ifndef _MSC_VER
static volatile int g_veh_armed = 0;
static jmp_buf g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK surface_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION ||
            c == EXCEPTION_IN_PAGE_ERROR ||
            c == EXCEPTION_DATATYPE_MISALIGNMENT ||
            c == EXCEPTION_ILLEGAL_INSTRUCTION ||
            c == EXCEPTION_INT_DIVIDE_BY_ZERO ||
            c == EXCEPTION_PRIV_INSTRUCTION ||
            c == EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

/* Ensure crashing worker children exit immediately with exact exception code (no WER dialog stall). */
static LONG WINAPI child_unhandled_exc(EXCEPTION_POINTERS *ep)
{
    DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0xC0000005u;
    TerminateProcess(GetCurrentProcess(), code);
    return EXCEPTION_EXECUTE_HANDLER;
}

/* ------------------------------------------------------------------ Phase A: PE EAT walk */

static void classify_rva(
    const uint8_t *base,
    uint32_t img_size,
    const IMAGE_SECTION_HEADER *secs,
    uint16_t nsecs,
    uint32_t exp_rva,
    uint32_t exp_size,
    uint32_t rva,
    char *status_buf,
    size_t status_sz)
{
    if (rva == 0 || rva >= img_size) {
        snprintf(status_buf, status_sz, "MISSING_EXPORT");
        return;
    }
    if (rva >= exp_rva && rva < exp_rva + exp_size) {
        char fwd[160];
        copy_lower_sanitized_n(fwd, sizeof(fwd), (const char *)(base + rva), (size_t)(exp_rva + exp_size - rva));
        snprintf(status_buf, status_sz, "FORWARDED_TO=%s", fwd);
        return;
    }
    for (uint16_t i = 0; i < nsecs; i++) {
        uint32_t va = secs[i].VirtualAddress;
        uint32_t vsz = secs[i].Misc.VirtualSize;
        if (secs[i].SizeOfRawData > vsz) vsz = secs[i].SizeOfRawData;
        if (rva >= va && vsz > 0 && (rva - va) < vsz) {
            if (secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
                snprintf(status_buf, status_sz, "PRESENT");
            else
                snprintf(status_buf, status_sz, "DATA");
            return;
        }
    }
    snprintf(status_buf, status_sz, "PRESENT");
}

static int find_export_name_idx(
    const uint8_t *base,
    uint32_t img_size,
    const uint32_t *names,
    uint32_t nnames,
    int is_sorted,
    const char *target)
{
    if (!names || nnames == 0) return -1;
    if (is_sorted) {
        uint32_t lo = 0, hi = nnames;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (names[mid] >= img_size) return -1;
            const char *s = (const char *)(base + names[mid]);
            int c = strcmp(s, target);
            if (c == 0) return (int)mid;
            if (c < 0) lo = mid + 1;
            else hi = mid;
        }
        return -1;
    }
    for (uint32_t i = 0; i < nnames; i++) {
        if (names[i] >= img_size) continue;
        if (strcmp((const char *)(base + names[i]), target) == 0) return (int)i;
    }
    return -1;
}

static void walk_pe_eat_raw(const surface_dll_t *d, HMODULE h)
{
    const uint8_t *base = (const uint8_t *)((uintptr_t)h & ~(uintptr_t)3u);
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || (uint32_t)dos->e_lfanew >= 0x100000u) {
        printf("DLL\t%s\tBAD_PE\treason=dos\n", d->dll);
        return;
    }
    uint32_t lfanew = (uint32_t)dos->e_lfanew;
    const IMAGE_NT_HEADERS32 *nt32 = (const IMAGE_NT_HEADERS32 *)(base + lfanew);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) {
        printf("DLL\t%s\tBAD_PE\treason=nt\n", d->dll);
        return;
    }
    uint32_t exp_rva = 0, exp_size = 0, img_size = 0;
    uint16_t magic = nt32->OptionalHeader.Magic;
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        img_size = nt32->OptionalHeader.SizeOfImage;
        if (nt32->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exp_rva = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            exp_size = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const IMAGE_NT_HEADERS64 *nt64 = (const IMAGE_NT_HEADERS64 *)(base + lfanew);
        img_size = nt64->OptionalHeader.SizeOfImage;
        if (nt64->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exp_rva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            exp_size = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
    } else {
        printf("DLL\t%s\tBAD_PE\treason=magic_0x%x\n", d->dll, (unsigned)magic);
        return;
    }

    uint32_t sec_off = lfanew + (uint32_t)offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                       (uint32_t)nt32->FileHeader.SizeOfOptionalHeader;
    uint16_t nsecs = nt32->FileHeader.NumberOfSections;
    if (img_size < sec_off || (uint32_t)nsecs > (img_size - sec_off) / (uint32_t)sizeof(IMAGE_SECTION_HEADER)) {
        printf("DLL\t%s\tBAD_PE\treason=sections\n", d->dll);
        return;
    }
    const IMAGE_SECTION_HEADER *secs = (const IMAGE_SECTION_HEADER *)(base + sec_off);

    if (exp_rva == 0 || exp_size == 0) {
        printf("DLL\t%s\tPRESENT\tnfuncs=0;nnames=0\n", d->dll);
        for (uint32_t i = 0; i < d->name_cnt; i++)
            printf("EXP\t%s!%s\tMISSING_EXPORT\t-\n", d->dll, g_surface_export_names[d->name_off + i]);
        for (uint32_t i = 0; i < d->ord_cnt; i++)
            printf("ORD\t%s#%u\tMISSING_EXPORT\t-\n", d->dll, (unsigned)g_surface_export_ords[d->ord_off + i]);
        return;
    }
    if (exp_rva >= img_size || exp_size < sizeof(IMAGE_EXPORT_DIRECTORY) || exp_size > img_size - exp_rva) {
        printf("DLL\t%s\tBAD_PE\treason=expdir\n", d->dll);
        return;
    }

    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
    uint32_t nfuncs = ed->NumberOfFunctions;
    uint32_t nnames = ed->NumberOfNames;
    uint32_t ord_base = ed->Base;
    printf("DLL\t%s\tPRESENT\tnfuncs=%lu;nnames=%lu\n",
           d->dll, (unsigned long)nfuncs, (unsigned long)nnames);

    const uint32_t *funcs = NULL;
    if (ed->AddressOfFunctions && ed->AddressOfFunctions < img_size &&
        nfuncs <= (img_size - ed->AddressOfFunctions) / (uint32_t)sizeof(uint32_t)) {
        funcs = (const uint32_t *)(base + ed->AddressOfFunctions);
    }
    const uint32_t *names = NULL;
    if (ed->AddressOfNames && ed->AddressOfNames < img_size &&
        nnames <= (img_size - ed->AddressOfNames) / (uint32_t)sizeof(uint32_t)) {
        names = (const uint32_t *)(base + ed->AddressOfNames);
    }
    const uint16_t *name_ords = NULL;
    if (ed->AddressOfNameOrdinals && ed->AddressOfNameOrdinals < img_size &&
        nnames <= (img_size - ed->AddressOfNameOrdinals) / (uint32_t)sizeof(uint16_t)) {
        name_ords = (const uint16_t *)(base + ed->AddressOfNameOrdinals);
    }

    int is_sorted = 1;
    if (names && nnames > 1) {
        for (uint32_t i = 1; i < nnames; i++) {
            if (names[i - 1] >= img_size || names[i] >= img_size ||
                strcmp((const char *)(base + names[i - 1]), (const char *)(base + names[i])) > 0) {
                is_sorted = 0;
                break;
            }
        }
    }

    char status[200];
    for (uint32_t i = 0; i < d->name_cnt; i++) {
        const char *nm = g_surface_export_names[d->name_off + i];
        int idx = find_export_name_idx(base, img_size, names, nnames, is_sorted, nm);
        if (idx >= 0 && name_ords && funcs && (uint32_t)name_ords[idx] < nfuncs) {
            classify_rva(base, img_size, secs, nsecs, exp_rva, exp_size, funcs[name_ords[idx]], status, sizeof(status));
        } else {
            snprintf(status, sizeof(status), "MISSING_EXPORT");
        }
        printf("EXP\t%s!%s\t%s\t-\n", d->dll, nm, status);
    }

    for (uint32_t i = 0; i < d->ord_cnt; i++) {
        uint16_t ord = g_surface_export_ords[d->ord_off + i];
        if (funcs && ord >= ord_base && (uint32_t)(ord - ord_base) < nfuncs) {
            classify_rva(base, img_size, secs, nsecs, exp_rva, exp_size, funcs[ord - ord_base], status, sizeof(status));
        } else {
            snprintf(status, sizeof(status), "MISSING_EXPORT");
        }
        printf("ORD\t%s#%u\t%s\t-\n", d->dll, (unsigned)ord, status);
    }
}

static void walk_pe_eat_guarded(const surface_dll_t *d, HMODULE h)
{
#ifdef _MSC_VER
    __try {
        walk_pe_eat_raw(d, h);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("DLL\t%s\tEXC\tcode=0x%08lx\n", d->dll, (unsigned long)GetExceptionCode());
    }
#else
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        walk_pe_eat_raw(d, h);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
        printf("DLL\t%s\tEXC\tcode=0x%08lx\n", d->dll, (unsigned long)g_veh_code);
    }
#endif
}

static void run_phase_a(void)
{
    for (uint32_t i = 0; i < SURFACE_DLL_COUNT; i++) {
        const surface_dll_t *d = &g_surface_dlls[i];
        SetLastError(0);
        HMODULE h = LoadLibraryExA(d->dll, NULL, DONT_RESOLVE_DLL_REFERENCES);
        if (!h) {
            DWORD gle = GetLastError();
            printf("DLL\t%s\tMISSING_DLL\tgle=0x%lx\n", d->dll, (unsigned long)gle);
            continue;
        }
        walk_pe_eat_guarded(d, h);
        FreeLibrary(h);
    }
    fflush(stdout);
}

/* ------------------------------------------------------------------ Phase B: API-Set Schema v6 */

typedef LONG NTSTATUS_T;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct {
    ULONG Version;
    ULONG Size;
    ULONG Flags;
    ULONG Count;
    ULONG EntryOffset;
    ULONG HashOffset;
    ULONG HashFactor;
} API_SET_NAMESPACE_V6;

typedef struct {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG HashedLength;
    ULONG ValueOffset;
    ULONG ValueCount;
} API_SET_NAMESPACE_ENTRY_V6;

typedef struct {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG ValueOffset;
    ULONG ValueLength;
} API_SET_VALUE_ENTRY_V6;

typedef struct {
    ULONG Hash;
    ULONG Index;
} API_SET_HASH_ENTRY_V6;

typedef struct {
    PVOID Reserved1;
    PVOID PebBaseAddress;
    PVOID Reserved2[2];
    ULONG_PTR UniqueProcessId;
    PVOID Reserved3;
} PROCESS_BASIC_INFO_T;

typedef NTSTATUS_T (WINAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_T (WINAPI *PFN_ApiSetQueryApiSetPresence)(const UNICODE_STRING_T *, BOOLEAN *);

static const uint8_t *get_peb_apiset_map(void)
{
    const uint8_t *peb = NULL;
#if defined(_WIN64)
    peb = (const uint8_t *)read_teb_ptr(0x60);
#else
    peb = (const uint8_t *)read_teb_ptr(0x30);
#endif
    if (!peb) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        if (nt) {
            PFN_NtQueryInformationProcess pQip =
                (PFN_NtQueryInformationProcess)(uintptr_t)GetProcAddress(nt, "NtQueryInformationProcess");
            if (pQip) {
                PROCESS_BASIC_INFO_T pbi;
                memset(&pbi, 0, sizeof(pbi));
                if (pQip(GetCurrentProcess(), 0, &pbi, (ULONG)sizeof(pbi), NULL) >= 0)
                    peb = (const uint8_t *)pbi.PebBaseAddress;
            }
        }
    }
    if (!peb) return NULL;
#if defined(_WIN64)
    return *(const uint8_t *const *)(peb + 0x68);
#else
    return *(const uint8_t *const *)(peb + 0x38);
#endif
}

static int parse_utf16_rev(const WCHAR *s, size_t nchars, unsigned long *out_rev)
{
    size_t dash = nchars;
    for (size_t i = nchars; i > 0; i--) {
        if (s[i - 1] == L'-') { dash = i - 1; break; }
    }
    if (dash + 1 >= nchars) return 0;
    unsigned long v = 0;
    for (size_t i = dash + 1; i < nchars; i++) {
        if (s[i] < L'0' || s[i] > L'9') return 0;
        v = v * 10u + (unsigned long)(s[i] - L'0');
    }
    *out_rev = v;
    return 1;
}

static const char *lookup_apiset_v6(
    const uint8_t *map_base,
    const char *contract,
    char *host_out,
    size_t host_sz)
{
    host_out[0] = '\0';
    if (!map_base) return "ABSENT";
    const API_SET_NAMESPACE_V6 *hdr = (const API_SET_NAMESPACE_V6 *)map_base;
    if (hdr->Version != 6 || hdr->Count == 0) return "ABSENT";

    const char *dash = strrchr(contract, '-');
    size_t plen = dash ? (size_t)(dash - contract) : strlen(contract);
    unsigned long req_rev = 0;
    int has_req_rev = 0;
    if (dash && dash[1] >= '0' && dash[1] <= '9') {
        char *ep = NULL;
        req_rev = strtoul(dash + 1, &ep, 10);
        if (ep && *ep == '\0') has_req_rev = 1;
    }

    ULONG hash = 0;
    for (size_t i = 0; i < plen; i++) {
        hash = hash * hdr->HashFactor + (ULONG)(unsigned char)ascii_tolower((unsigned char)contract[i]);
    }

    const API_SET_HASH_ENTRY_V6 *hashes = (const API_SET_HASH_ENTRY_V6 *)(map_base + hdr->HashOffset);
    const API_SET_NAMESPACE_ENTRY_V6 *entries = (const API_SET_NAMESPACE_ENTRY_V6 *)(map_base + hdr->EntryOffset);

    /* Lower-bound binary search on Hash so we inspect all entries matching `hash`. */
    ULONG lo = 0, hi = hdr->Count;
    while (lo < hi) {
        ULONG mid = lo + (hi - lo) / 2;
        if (hashes[mid].Hash < hash) lo = mid + 1;
        else hi = mid;
    }

    for (ULONG idx = lo; idx < hdr->Count && hashes[idx].Hash == hash; idx++) {
        ULONG ei = hashes[idx].Index;
        if (ei >= hdr->Count) continue;
        const API_SET_NAMESPACE_ENTRY_V6 *e = &entries[ei];
        size_t hchars = e->HashedLength / sizeof(WCHAR);
        size_t nchars = e->NameLength / sizeof(WCHAR);
        if (hchars != plen) continue;
        const WCHAR *en = (const WCHAR *)(map_base + e->NameOffset);
        int eq = 1;
        for (size_t k = 0; k < plen; k++) {
            WCHAR wc = en[k];
            if (wc >= L'A' && wc <= L'Z') wc = (WCHAR)(wc + (L'a' - L'A'));
            if (wc != (WCHAR)(unsigned char)ascii_tolower((unsigned char)contract[k])) {
                eq = 0;
                break;
            }
        }
        if (!eq) continue;

        if (has_req_rev) {
            unsigned long ent_rev = 0;
            if (parse_utf16_rev(en, nchars, &ent_rev) && req_rev > ent_rev)
                return "ABSENT";
        }

        if (e->ValueCount == 0) return "UNHOSTED";
        const API_SET_VALUE_ENTRY_V6 *vals = (const API_SET_VALUE_ENTRY_V6 *)(map_base + e->ValueOffset);
        const API_SET_VALUE_ENTRY_V6 *chosen = &vals[0];
        for (ULONG v = 0; v < e->ValueCount; v++) {
            if (vals[v].NameLength == 0) {
                chosen = &vals[v];
                break;
            }
        }
        if (chosen->ValueLength == 0) return "UNHOSTED";
        const WCHAR *hv = (const WCHAR *)(map_base + chosen->ValueOffset);
        size_t hlen = chosen->ValueLength / sizeof(WCHAR);
        size_t j = 0;
        for (size_t k = 0; k < hlen && j + 1 < host_sz; k++) {
            WCHAR wc = hv[k];
            char ch = (wc < 0x80) ? (char)ascii_tolower((int)wc) : '?';
            if ((unsigned char)ch < 0x20) ch = '?';
            host_out[j++] = ch;
        }
        host_out[j] = '\0';
        return "PRESENT";
    }
    return "ABSENT";
}

static void run_phase_b(void)
{
    const uint8_t *map_base = get_peb_apiset_map();
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_ApiSetQueryApiSetPresence pQuery = nt
        ? (PFN_ApiSetQueryApiSetPresence)(uintptr_t)GetProcAddress(nt, "ApiSetQueryApiSetPresence")
        : NULL;

    for (uint32_t i = 0; i < SURFACE_APISET_COUNT; i++) {
        const char *contract = g_surface_apisets[i];
        char host[128];
        const char *st = lookup_apiset_v6(map_base, contract, host, sizeof(host));

        int present = -1;
        if (pQuery) {
            WCHAR wbuf[160];
            size_t len = strlen(contract);
            if (len < 159) {
                for (size_t k = 0; k < len; k++) wbuf[k] = (WCHAR)(unsigned char)contract[k];
                wbuf[len] = 0;
                UNICODE_STRING_T us;
                us.Length = (USHORT)(len * sizeof(WCHAR));
                us.MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
                us.Buffer = wbuf;
                BOOLEAN pres = FALSE;
                NTSTATUS_T nts = pQuery(&us, &pres);
                if (nts >= 0) present = pres ? 1 : 0;
            }
        }
        printf("APISET\t%s\t%s\thost=%s;present=%d\n", contract, st, host, present);
    }
    fflush(stdout);
}

/* ------------------------------------------------------------------ Shared SHM & Watchdog Pool */

#define SURFACE_MAX_WORKERS  4
#define SURFACE_COM_BATCH    24u
#define SURFACE_WINRT_BATCH  16u
#define SURFACE_WATCHDOG_MS  1500u
#define SURFACE_SPAWN_MS     4000u

typedef struct {
    volatile LONG idx;
    volatile LONG step;
    volatile LONG heartbeat;
    volatile LONG done;
} surface_shm_t;

typedef enum {
    JOB_COM_STA = 0,
    JOB_COM_MTA = 1,
    JOB_WINRT   = 2
} job_kind_t;

static const char *job_item_key(job_kind_t kind, uint32_t idx)
{
    if (kind == JOB_WINRT) return g_surface_winrt_classes[idx];
    return g_surface_coms[idx].guid_str;
}

static const char *job_kind_label(job_kind_t kind)
{
    if (kind == JOB_COM_STA) return "COM_STA";
    if (kind == JOB_COM_MTA) return "COM_MTA";
    return "WINRT";
}

static const char *job_child_flag(job_kind_t kind)
{
    if (kind == JOB_COM_STA) return "--child-com-sta";
    if (kind == JOB_COM_MTA) return "--child-com-mta";
    return "--child-winrt";
}

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static void harvest_worker_file(const char *path, char **rows, uint32_t total_count)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return;
    char line[1024];
    while (fgets(line, (int)sizeof(line), fp)) {
        size_t len = strlen(line);
        /* Reject torn/truncated lines that lack a complete newline terminator. */
        if (len == 0 || line[len - 1] != '\n') continue;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        char *ep = NULL;
        unsigned long idx = strtoul(line, &ep, 10);
        if (ep == line || *ep != '\0') continue;
        if (idx < total_count && !rows[idx])
            rows[idx] = dup_str(tab + 1);
    }
    fclose(fp);
}

typedef struct {
    int active;
    uint32_t cur_s;
    uint32_t end_e;
    HANDLE hMap;
    surface_shm_t *shm;
    HANDLE hProc;
    HANDLE hJob;
    char shm_name[64];
    char out_path[MAX_PATH];
    LONG last_hb;
    LONG last_idx;
    DWORD last_tick;
} worker_slot_t;

static void close_slot_handles(worker_slot_t *slot)
{
    if (slot->hProc) { CloseHandle(slot->hProc); slot->hProc = NULL; }
    if (slot->hJob) { CloseHandle(slot->hJob); slot->hJob = NULL; }
    if (slot->shm) { UnmapViewOfFile((const void *)slot->shm); slot->shm = NULL; }
    if (slot->hMap) { CloseHandle(slot->hMap); slot->hMap = NULL; }
}

static int launch_slot(
    worker_slot_t *slot,
    const char *self_exe,
    const char *temp_dir,
    job_kind_t kind,
    uint32_t cur_s,
    uint32_t end_e,
    uint32_t seq)
{
    memset(slot, 0, sizeof(*slot));
    slot->cur_s = cur_s;
    slot->end_e = end_e;

    DWORD pid = GetCurrentProcessId();
    snprintf(slot->shm_name, sizeof(slot->shm_name), "Local\\tt_so_%lu_%lu",
             (unsigned long)pid, (unsigned long)seq);
    snprintf(slot->out_path, sizeof(slot->out_path), "%stt_so_%lu_%lu.tsv",
             temp_dir, (unsigned long)pid, (unsigned long)seq);

    slot->hMap = CreateFileMappingA(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)sizeof(surface_shm_t), slot->shm_name);
    if (!slot->hMap) return 0;
    slot->shm = (surface_shm_t *)MapViewOfFile(slot->hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(surface_shm_t));
    if (!slot->shm) {
        CloseHandle(slot->hMap);
        slot->hMap = NULL;
        return 0;
    }
    slot->shm->idx = (LONG)cur_s;
    slot->shm->step = 0;
    slot->shm->heartbeat = 0;
    slot->shm->done = 0;

    slot->hJob = CreateJobObjectA(NULL, NULL);
    if (slot->hJob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(slot->hJob, JobObjectExtendedLimitInformation, &jeli, (DWORD)sizeof(jeli))) {
            CloseHandle(slot->hJob);
            slot->hJob = NULL;
        }
    }

    char cmd[MAX_PATH * 3];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s=%lu,%lu --shm=%s --out=\"%s\"",
             self_exe, job_child_flag(kind),
             (unsigned long)cur_s, (unsigned long)end_e,
             slot->shm_name, slot->out_path);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    memset(&pi, 0, sizeof(pi));

    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        close_slot_handles(slot);
        return 0;
    }
    if (slot->hJob && !AssignProcessToJobObject(slot->hJob, pi.hProcess)) {
        CloseHandle(slot->hJob);
        slot->hJob = NULL;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    slot->hProc = pi.hProcess;
    slot->last_hb = 0;
    slot->last_idx = (LONG)cur_s;
    slot->last_tick = GetTickCount();
    slot->active = 1;
    return 1;
}

static uint32_t find_failed_idx(const worker_slot_t *slot, char *const *rows)
{
    for (uint32_t i = slot->cur_s; i < slot->end_e; i++) {
        if (!rows[i]) return i;
    }
    return slot->end_e;
}

static void run_worker_pool(job_kind_t kind, uint32_t total_count, uint32_t batch_size)
{
    if (total_count == 0) return;

    char self_exe[MAX_PATH];
    DWORD nexe = GetModuleFileNameA(NULL, self_exe, (DWORD)sizeof(self_exe));
    if (nexe == 0 || nexe >= sizeof(self_exe)) return;

    char temp_dir[MAX_PATH];
    DWORD ntmp = GetTempPathA((DWORD)sizeof(temp_dir), temp_dir);
    if (ntmp == 0 || ntmp >= sizeof(temp_dir)) snprintf(temp_dir, sizeof(temp_dir), ".\\");

    char **rows = (char **)calloc(total_count, sizeof(char *));
    if (!rows) return;

    worker_slot_t slots[SURFACE_MAX_WORKERS];
    memset(slots, 0, sizeof(slots));

    uint32_t next_start = 0;
    uint32_t seq = 1;
    const char *label = job_kind_label(kind);

    for (;;) {
        /* Fill idle worker slots */
        for (int w = 0; w < SURFACE_MAX_WORKERS && next_start < total_count; w++) {
            if (slots[w].active) continue;
            uint32_t s = next_start;
            uint32_t e = s + batch_size;
            if (e > total_count) e = total_count;
            next_start = e;
            if (!launch_slot(&slots[w], self_exe, temp_dir, kind, s, e, seq++)) {
                for (uint32_t k = s; k < e; k++) {
                    char buf[256];
                    snprintf(buf, sizeof(buf), "%s\t%s\tSPAWN_FAIL\t-", label, job_item_key(kind, k));
                    rows[k] = dup_str(buf);
                }
            }
        }

        int any_active = 0;
        for (int w = 0; w < SURFACE_MAX_WORKERS; w++) {
            worker_slot_t *sl = &slots[w];
            if (!sl->active) continue;
            any_active = 1;

            DWORD wr = WaitForSingleObject(sl->hProc, 0);
            if (wr == WAIT_OBJECT_0) {
                DWORD exit_code = 0;
                GetExitCodeProcess(sl->hProc, &exit_code);
                LONG done = InterlockedCompareExchange(&sl->shm->done, 0, 0);
                LONG step = InterlockedCompareExchange(&sl->shm->step, 0, 0);
                uint32_t end_e = sl->end_e;

                harvest_worker_file(sl->out_path, rows, total_count);
                DeleteFileA(sl->out_path);
                close_slot_handles(sl);
                sl->active = 0;

                if (done != 1) {
                    uint32_t fi = find_failed_idx(sl, rows);
                    if (fi < end_e) {
                        char buf[256];
                        snprintf(buf, sizeof(buf), "%s\t%s\tCRASH\texit=0x%08lx;step=%ld",
                                 label, job_item_key(kind, fi),
                                 (unsigned long)exit_code, (long)step);
                        rows[fi] = dup_str(buf);
                        if (fi + 1 < end_e) {
                            if (!launch_slot(sl, self_exe, temp_dir, kind, fi + 1, end_e, seq++)) {
                                for (uint32_t k = fi + 1; k < end_e; k++) {
                                    if (!rows[k]) {
                                        snprintf(buf, sizeof(buf), "%s\t%s\tSPAWN_FAIL\t-", label, job_item_key(kind, k));
                                        rows[k] = dup_str(buf);
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                LONG hb = InterlockedCompareExchange(&sl->shm->heartbeat, 0, 0);
                LONG cur_idx = InterlockedCompareExchange(&sl->shm->idx, 0, 0);
                LONG step = InterlockedCompareExchange(&sl->shm->step, 0, 0);
                DWORD now = GetTickCount();
                if (hb != sl->last_hb || cur_idx != sl->last_idx) {
                    sl->last_hb = hb;
                    sl->last_idx = cur_idx;
                    sl->last_tick = now;
                } else {
                    DWORD limit = (step == 0) ? SURFACE_SPAWN_MS : SURFACE_WATCHDOG_MS;
                    if ((DWORD)(now - sl->last_tick) >= limit) {
                        if (sl->hJob) TerminateJobObject(sl->hJob, 0xDEAD0001u);
                        TerminateProcess(sl->hProc, 0xDEAD0001u);
                        WaitForSingleObject(sl->hProc, 2000);
                        step = InterlockedCompareExchange(&sl->shm->step, 0, 0);
                        uint32_t end_e = sl->end_e;

                        harvest_worker_file(sl->out_path, rows, total_count);
                        DeleteFileA(sl->out_path);
                        close_slot_handles(sl);
                        sl->active = 0;

                        uint32_t ti = find_failed_idx(sl, rows);
                        if (ti < end_e) {
                            char buf[256];
                            snprintf(buf, sizeof(buf), "%s\t%s\tTIMEOUT\tstep=%ld",
                                     label, job_item_key(kind, ti), (long)step);
                            rows[ti] = dup_str(buf);
                            if (ti + 1 < end_e) {
                                if (!launch_slot(sl, self_exe, temp_dir, kind, ti + 1, end_e, seq++)) {
                                    for (uint32_t k = ti + 1; k < end_e; k++) {
                                        if (!rows[k]) {
                                            snprintf(buf, sizeof(buf), "%s\t%s\tSPAWN_FAIL\t-", label, job_item_key(kind, k));
                                            rows[k] = dup_str(buf);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (!any_active && next_start >= total_count) break;
        Sleep(20);
    }

    for (uint32_t i = 0; i < total_count; i++) {
        if (rows[i]) {
            printf("%s\n", rows[i]);
            free(rows[i]);
        } else {
            printf("%s\t%s\tMISSING_ROW\t-\n", label, job_item_key(kind, i));
        }
    }
    fflush(stdout);
    free(rows);
}

/* ------------------------------------------------------------------ Phase C: COM child worker */

static const GUID k_com_qi_iids[10] = {
    /* 0: IUnknown */       { 0x00000000u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 1: IDispatch */      { 0x00020400u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 2: IClassFactory */  { 0x00000001u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 3: IPersist */       { 0x0000010Cu, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 4: IPersistStream */ { 0x00000109u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 5: IPersistFile */   { 0x0000010Bu, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 6: IOleObject */     { 0x00000112u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 7: IMarshal */       { 0x00000003u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 8: IAgileObject */   { 0x94EA2B94u, 0xE9CCu, 0x49E0u, { 0xC0u, 0xFFu, 0xEEu, 0x64u, 0xCAu, 0x8Fu, 0x5Bu, 0x90u } },
    /* 9: BogusIID */       { 0xDEADBEEFu, 0xCAFEu, 0xBABEu, { 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0xBCu, 0xDEu, 0xF0u } },
};

typedef HRESULT (STDAPICALLTYPE *PFN_DllGetClassObject)(REFCLSID, REFIID, LPVOID *);

static int run_child_com(int is_sta, uint32_t s, uint32_t e, const char *shm_name, const char *out_path)
{
    SetUnhandledExceptionFilter(child_unhandled_exc);

    HANDLE hMap = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, shm_name);
    if (!hMap) return 2;
    surface_shm_t *shm = (surface_shm_t *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(surface_shm_t));
    if (!shm) { CloseHandle(hMap); return 3; }

    FILE *fp = fopen(out_path, "wb");
    if (!fp) { UnmapViewOfFile((const void *)shm); CloseHandle(hMap); return 4; }

    InterlockedExchange(&shm->step, 1);
    InterlockedIncrement(&shm->heartbeat);
    CoInitializeEx(NULL, is_sta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);

    const char *label = is_sta ? "COM_STA" : "COM_MTA";
    for (uint32_t i = s; i < e && i < SURFACE_COM_COUNT; i++) {
        const surface_com_t *c = &g_surface_coms[i];
        GUID clsid = make_guid(c);

        InterlockedExchange(&shm->idx, (LONG)i);
        InterlockedExchange(&shm->step, 1);
        InterlockedIncrement(&shm->heartbeat);

        void *cf = NULL;
        HRESULT cf_hr = CoGetClassObject(&clsid, CLSCTX_INPROC_SERVER, NULL, &k_com_qi_iids[2], &cf);
        if (SUCCEEDED(cf_hr) && cf) {
            IUnknown_Release((IUnknown *)cf);
        }

        InterlockedExchange(&shm->step, 2);
        InterlockedIncrement(&shm->heartbeat);

        IUnknown *unk = NULL;
        HRESULT ci_hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &k_com_qi_iids[0], (void **)&unk);

        uint32_t qi_mask = 0;
        if (SUCCEEDED(ci_hr) && unk) {
            InterlockedExchange(&shm->step, 3);
            InterlockedIncrement(&shm->heartbeat);
            for (unsigned b = 0; b < 10; b++) {
                void *p = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(unk, &k_com_qi_iids[b], &p)) && p) {
                    qi_mask |= (1u << b);
                    IUnknown_Release((IUnknown *)p);
                }
            }
            IUnknown_Release(unk);
        }

        char dgc_buf[32];
        if (c->dll[0] == '\0') {
            snprintf(dgc_buf, sizeof(dgc_buf), "NONE");
        } else {
            InterlockedExchange(&shm->step, 4);
            InterlockedIncrement(&shm->heartbeat);
            HMODULE m = LoadLibraryA(c->dll);
            if (!m) {
                snprintf(dgc_buf, sizeof(dgc_buf), "NODLL");
            } else {
                PFN_DllGetClassObject pDgc =
                    (PFN_DllGetClassObject)(uintptr_t)GetProcAddress(m, "DllGetClassObject");
                if (!pDgc) {
                    snprintf(dgc_buf, sizeof(dgc_buf), "NOEXP");
                } else {
                    void *dcf = NULL;
                    HRESULT dgc_hr = pDgc(&clsid, &k_com_qi_iids[2], &dcf);
                    if (SUCCEEDED(dgc_hr) && dcf) IUnknown_Release((IUnknown *)dcf);
                    snprintf(dgc_buf, sizeof(dgc_buf), "0x%08lx", (unsigned long)(uint32_t)dgc_hr);
                }
            }
        }

        fprintf(fp, "%lu\t%s\t%s\tOK\tname=%s;cf=0x%08lx;ci=0x%08lx;qi=0x%03lx;dgc=%s\n",
                (unsigned long)i, label, c->guid_str, c->name,
                (unsigned long)(uint32_t)cf_hr,
                (unsigned long)(uint32_t)ci_hr,
                (unsigned long)qi_mask,
                dgc_buf);
        fflush(fp);
    }

    fclose(fp);
    InterlockedExchange(&shm->done, 1);
    InterlockedIncrement(&shm->heartbeat);
    UnmapViewOfFile((const void *)shm);
    CloseHandle(hMap);
    /* Terminate directly to skip DllMain(DLL_PROCESS_DETACH) deadlocks on loaded COM servers. */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

/* ------------------------------------------------------------------ Phase D: WinRT child worker */

typedef struct SurfaceInspectable SurfaceInspectable;
typedef struct SurfaceInspectableVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(SurfaceInspectable *This, const GUID *riid, void **ppv);
    ULONG   (STDMETHODCALLTYPE *AddRef)(SurfaceInspectable *This);
    ULONG   (STDMETHODCALLTYPE *Release)(SurfaceInspectable *This);
    HRESULT (STDMETHODCALLTYPE *GetIids)(SurfaceInspectable *This, ULONG *iidCount, GUID **iids);
    HRESULT (STDMETHODCALLTYPE *GetRuntimeClassName)(SurfaceInspectable *This, void **className);
    HRESULT (STDMETHODCALLTYPE *GetTrustLevel)(SurfaceInspectable *This, int *trustLevel);
} SurfaceInspectableVtbl;
struct SurfaceInspectable {
    const SurfaceInspectableVtbl *lpVtbl;
};

static const GUID k_winrt_af_iids[5] = {
    /* 0: IUnknown */           { 0x00000000u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 1: IInspectable */       { 0xAF86E2E0u, 0xB12Du, 0x4C6Au, { 0x9Cu, 0x5Au, 0xD7u, 0xAAu, 0x65u, 0x10u, 0x1Eu, 0x90u } },
    /* 2: IActivationFactory */ { 0x00000035u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 3: IAgileObject */       { 0x94EA2B94u, 0xE9CCu, 0x49E0u, { 0xC0u, 0xFFu, 0xEEu, 0x64u, 0xCAu, 0x8Fu, 0x5Bu, 0x90u } },
    /* 4: BogusIID */           { 0xDEADBEEFu, 0xCAFEu, 0xBABEu, { 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0xBCu, 0xDEu, 0xF0u } },
};

static const GUID k_winrt_ai_iids[4] = {
    /* 0: IUnknown */     { 0x00000000u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } },
    /* 1: IInspectable */ { 0xAF86E2E0u, 0xB12Du, 0x4C6Au, { 0x9Cu, 0x5Au, 0xD7u, 0xAAu, 0x65u, 0x10u, 0x1Eu, 0x90u } },
    /* 2: IAgileObject */ { 0x94EA2B94u, 0xE9CCu, 0x49E0u, { 0xC0u, 0xFFu, 0xEEu, 0x64u, 0xCAu, 0x8Fu, 0x5Bu, 0x90u } },
    /* 3: BogusIID */     { 0xDEADBEEFu, 0xCAFEu, 0xBABEu, { 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0xBCu, 0xDEu, 0xF0u } },
};

typedef HRESULT (WINAPI *PFN_RoInitialize)(int);
typedef HRESULT (WINAPI *PFN_WindowsCreateString)(const WCHAR *, UINT32, void **);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(void *);
typedef HRESULT (WINAPI *PFN_RoGetActivationFactory)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *PFN_RoActivateInstance)(void *, void **);

static int query_trust_level(IUnknown *unk)
{
    SurfaceInspectable *insp = NULL;
    if (FAILED(IUnknown_QueryInterface(unk, &k_winrt_af_iids[1], (void **)&insp)) || !insp)
        return -1;
    int tl = -1;
    HRESULT hr = insp->lpVtbl->GetTrustLevel(insp, &tl);
    insp->lpVtbl->Release(insp);
    return SUCCEEDED(hr) ? tl : -1;
}

static int run_child_winrt(uint32_t s, uint32_t e, const char *shm_name, const char *out_path)
{
    SetUnhandledExceptionFilter(child_unhandled_exc);

    HANDLE hMap = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, shm_name);
    if (!hMap) return 2;
    surface_shm_t *shm = (surface_shm_t *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(surface_shm_t));
    if (!shm) { CloseHandle(hMap); return 3; }

    FILE *fp = fopen(out_path, "wb");
    if (!fp) { UnmapViewOfFile((const void *)shm); CloseHandle(hMap); return 4; }

    InterlockedExchange(&shm->step, 1);
    InterlockedIncrement(&shm->heartbeat);

    HMODULE cb = LoadLibraryA("combase.dll");
    PFN_RoInitialize pRoInit = cb ? (PFN_RoInitialize)(uintptr_t)GetProcAddress(cb, "RoInitialize") : NULL;
    PFN_WindowsCreateString pWcs = cb ? (PFN_WindowsCreateString)(uintptr_t)GetProcAddress(cb, "WindowsCreateString") : NULL;
    PFN_WindowsDeleteString pWds = cb ? (PFN_WindowsDeleteString)(uintptr_t)GetProcAddress(cb, "WindowsDeleteString") : NULL;
    PFN_RoGetActivationFactory pRoAf = cb ? (PFN_RoGetActivationFactory)(uintptr_t)GetProcAddress(cb, "RoGetActivationFactory") : NULL;
    PFN_RoActivateInstance pRoAi = cb ? (PFN_RoActivateInstance)(uintptr_t)GetProcAddress(cb, "RoActivateInstance") : NULL;

    if (!pRoInit || !pWcs || !pWds || !pRoAf || !pRoAi) {
        for (uint32_t i = s; i < e && i < SURFACE_WINRT_COUNT; i++) {
            fprintf(fp, "%lu\tWINRT\t%s\tMISSING_COMBASE\t-\n",
                    (unsigned long)i, g_surface_winrt_classes[i]);
        }
        fflush(fp);
        fclose(fp);
        InterlockedExchange(&shm->done, 1);
        InterlockedIncrement(&shm->heartbeat);
        UnmapViewOfFile((const void *)shm);
        CloseHandle(hMap);
        TerminateProcess(GetCurrentProcess(), 0);
    }

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    for (uint32_t i = s; i < e && i < SURFACE_WINRT_COUNT; i++) {
        const char *cls = g_surface_winrt_classes[i];
        WCHAR wbuf[256];
        size_t len = strlen(cls);
        if (len >= 255) len = 255;
        for (size_t k = 0; k < len; k++) wbuf[k] = (WCHAR)(unsigned char)cls[k];
        wbuf[len] = 0;

        InterlockedExchange(&shm->idx, (LONG)i);
        InterlockedExchange(&shm->step, 1);
        InterlockedIncrement(&shm->heartbeat);

        void *hs = NULL;
        HRESULT hs_hr = pWcs(wbuf, (UINT32)len, &hs);
        if (FAILED(hs_hr) || !hs) {
            fprintf(fp, "%lu\tWINRT\t%s\tHSTRING_FAIL\thr=0x%08lx\n",
                    (unsigned long)i, cls, (unsigned long)(uint32_t)hs_hr);
            fflush(fp);
            continue;
        }

        IUnknown *af = NULL;
        HRESULT af_hr = pRoAf(hs, &k_winrt_af_iids[2], (void **)&af);
        uint32_t af_qi = 0;
        int af_tl = -1;
        if (SUCCEEDED(af_hr) && af) {
            InterlockedExchange(&shm->step, 2);
            InterlockedIncrement(&shm->heartbeat);
            for (unsigned b = 0; b < 5; b++) {
                void *p = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(af, &k_winrt_af_iids[b], &p)) && p) {
                    af_qi |= (1u << b);
                    IUnknown_Release((IUnknown *)p);
                }
            }
            af_tl = query_trust_level(af);
            IUnknown_Release(af);
        }

        InterlockedExchange(&shm->step, 3);
        InterlockedIncrement(&shm->heartbeat);

        IUnknown *inst = NULL;
        HRESULT ai_hr = pRoAi(hs, (void **)&inst);
        uint32_t ai_qi = 0;
        int ai_tl = -1;
        if (SUCCEEDED(ai_hr) && inst) {
            InterlockedExchange(&shm->step, 4);
            InterlockedIncrement(&shm->heartbeat);
            for (unsigned b = 0; b < 4; b++) {
                void *p = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(inst, &k_winrt_ai_iids[b], &p)) && p) {
                    ai_qi |= (1u << b);
                    IUnknown_Release((IUnknown *)p);
                }
            }
            ai_tl = query_trust_level(inst);
            IUnknown_Release(inst);
        }

        pWds(hs);

        fprintf(fp, "%lu\tWINRT\t%s\tOK\taf=0x%08lx;af_qi=0x%02lx;af_tl=%d;ai=0x%08lx;ai_qi=0x%02lx;ai_tl=%d\n",
                (unsigned long)i, cls,
                (unsigned long)(uint32_t)af_hr, (unsigned long)af_qi, af_tl,
                (unsigned long)(uint32_t)ai_hr, (unsigned long)ai_qi, ai_tl);
        fflush(fp);
    }

    fclose(fp);
    InterlockedExchange(&shm->done, 1);
    InterlockedIncrement(&shm->heartbeat);
    UnmapViewOfFile((const void *)shm);
    CloseHandle(hMap);
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

/* ------------------------------------------------------------------ CLI & entry point */

static int parse_range(const char *s, uint32_t *out_s, uint32_t *out_e)
{
    char *comma = NULL;
    unsigned long a = strtoul(s, &comma, 10);
    if (!comma || *comma != ',') return 0;
    char *endp = NULL;
    unsigned long b = strtoul(comma + 1, &endp, 10);
    if (!endp || *endp != '\0' || b < a) return 0;
    *out_s = (uint32_t)a;
    *out_e = (uint32_t)b;
    return 1;
}

int main(int argc, char **argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, surface_veh);
#endif

    int child_mode = -1; /* 0=com-sta, 1=com-mta, 2=winrt */
    uint32_t child_s = 0, child_e = 0;
    const char *shm_name = NULL;
    const char *out_path = NULL;

    int phase_mask = 0; /* bit0=A, bit1=B, bit2=C, bit3=D */
    uint32_t com_limit = SURFACE_COM_COUNT;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strncmp(a, "--child-com-sta=", 16) == 0) {
            if (!parse_range(a + 16, &child_s, &child_e)) return 10;
            child_mode = 0;
        } else if (strncmp(a, "--child-com-mta=", 16) == 0) {
            if (!parse_range(a + 16, &child_s, &child_e)) return 10;
            child_mode = 1;
        } else if (strncmp(a, "--child-winrt=", 14) == 0) {
            if (!parse_range(a + 14, &child_s, &child_e)) return 10;
            child_mode = 2;
        } else if (strncmp(a, "--shm=", 6) == 0) {
            shm_name = a + 6;
        } else if (strncmp(a, "--out=", 6) == 0) {
            out_path = a + 6;
        } else if (strncmp(a, "--phase=", 8) == 0) {
            for (const char *p = a + 8; *p; p++) {
                int c = ascii_tolower((unsigned char)*p);
                if (c == 'a') phase_mask |= 1;
                else if (c == 'b') phase_mask |= 2;
                else if (c == 'c') phase_mask |= 4;
                else if (c == 'd') phase_mask |= 8;
            }
        } else if (strncmp(a, "--com-limit=", 12) == 0) {
            unsigned long lim = strtoul(a + 12, NULL, 10);
            if (lim < com_limit) com_limit = (uint32_t)lim;
        }
    }

    if (child_mode >= 0) {
        if (!shm_name || !out_path) return 11;
        if (child_mode == 0) return run_child_com(1, child_s, child_e, shm_name, out_path);
        if (child_mode == 1) return run_child_com(0, child_s, child_e, shm_name, out_path);
        return run_child_winrt(child_s, child_e, shm_name, out_path);
    }

    if (phase_mask == 0) phase_mask = 0xF;

    if (phase_mask & 1) run_phase_a();
    if (phase_mask & 2) run_phase_b();
    if (phase_mask & 4) {
        run_worker_pool(JOB_COM_STA, com_limit, SURFACE_COM_BATCH);
        run_worker_pool(JOB_COM_MTA, com_limit, SURFACE_COM_BATCH);
    }
    if (phase_mask & 8) {
        run_worker_pool(JOB_WINRT, SURFACE_WINRT_COUNT, SURFACE_WINRT_BATCH);
    }
    return 0;
}

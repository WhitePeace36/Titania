/*
 * Regression tests for Hunt-15 P6A Satellites Fix Worker A:
 *   H15N-1, H15N-2   (src/p3_adsldpc.cpp)
 *   H15N-3, H15N-7   (src/ntdll_csr.cpp)
 *   H15N-5, H15N-6, H15N-24 (src/kernelbase_p3_ext.cpp)
 *   H15N-8           (src/snmp_net_ext.cpp)
 *   H15N-9           (src/winsqlite3.cpp)
 *   H15N-10          (src/licensing.cpp)
 *   H15N-11, H15N-27 (src/file.cpp)
 *   H15N-12          (src/ansi_compat.cpp)
 *   H15N-23          (src/ntdll_ktm_syscalls.cpp)
 *   H15N-25          (src/resutils.cpp)
 *   H15N-26          (src/hnetcfg.cpp)
 */
#define WIN32_LEAN_AND_MEAN
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

/* Dual-arch SEH harness for unwind-leak regression tests */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PSTR Buffer;
} ASTR_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

/* ================================================================== H15N-1 & H15N-2: adsldpc */
#ifdef _WIN64
#define ADS_THISCALL WINAPI
#define CLEXER_CTOR "??0CLexer@@QEAA@XZ"
#define CLEXER_DTOR "??1CLexer@@QEAA@XZ"
#define CLEXER_INIT "?InitializePath@CLexer@@QEAAJPEAG@Z"
#else
#define ADS_THISCALL __attribute__((thiscall))
#define CLEXER_CTOR "??0CLexer@@QAE@XZ"
#define CLEXER_DTOR "??1CLexer@@QAE@XZ"
#define CLEXER_INIT "?InitializePath@CLexer@@QAEJPAG@Z"
#endif

typedef struct {
    WCHAR *ptr;
    WCHAR *buf;
    DWORD last_token;
    DWORD last_token_len;
    DWORD end_of_string;
    BOOL at_disabled;
    BOOL excl_disabled;
    BOOL fslash_disabled;
} CLEXER_OBJ;

typedef struct {
    WCHAR *szComponent;
    WCHAR *szValue;
} ADS_COMP;

typedef struct {
    WCHAR *ProviderName;
    WCHAR *TreeName;
    WCHAR *DisplayTreeName;
    DWORD dwPathType;
    DWORD NumComponents;
    DWORD MaxComponents;
    DWORD PortNumber;
    ADS_COMP *ComponentArray;
    ADS_COMP *DisplayComponentArray;
    WCHAR *NamespaceName;
} ADS_OBJINFO;

typedef struct {
    ULONG bv_len;
    char *bv_val;
} BERVAL_T;

typedef struct {
    union {
        WCHAR *strVal;
        BERVAL_T bvVal;
    };
} LDAPOBJECT_T;

typedef struct {
    BOOL fIsString;
    DWORD dwCount;
    LDAPOBJECT_T *pLdapObjects;
} LDAPOBJECTARRAY_T;

typedef struct {
    DWORD dwLength;
    BYTE *lpValue;
} ADS_OCTET_T;

typedef struct __attribute__((aligned(8))) {
    DWORD dwType;
    union __attribute__((aligned(8))) {
        WCHAR *DNString;
        ADS_OCTET_T OctetString;
        int64_t LargeInteger;
    };
} ADSVALUE_T;

static void test_h15n_1_2_adsldpc(void)
{
    HMODULE m = LoadLibraryA("adsldpc.dll");
    CHECK(m != NULL, "LoadLibrary(adsldpc.dll)");
    if (!m) return;

    /* H15N-1: Component() with >512 WCHAR key & value must not overflow host stack */
    typedef CLEXER_OBJ *(ADS_THISCALL *ctor_t)(CLEXER_OBJ *);
    typedef void (ADS_THISCALL *dtor_t)(CLEXER_OBJ *);
    typedef HRESULT (ADS_THISCALL *init_t)(CLEXER_OBJ *, WCHAR *);
    typedef HRESULT (WINAPI *comp_t)(CLEXER_OBJ *, ADS_OBJINFO *);
    typedef void (WINAPI *freeoi_t)(ADS_OBJINFO *);

    ctor_t pCtor = (ctor_t)(void *)GetProcAddress(m, CLEXER_CTOR);
    dtor_t pDtor = (dtor_t)(void *)GetProcAddress(m, CLEXER_DTOR);
    init_t pInit = (init_t)(void *)GetProcAddress(m, CLEXER_INIT);
    comp_t pComp = (comp_t)(void *)GetProcAddress(m, "Component");
    freeoi_t pFreeOI = (freeoi_t)(void *)GetProcAddress(m, "FreeObjectInfo");
    CHECK(pCtor && pDtor && pInit && pComp && pFreeOI, "adsldpc CLexer/Component procs");
    if (pCtor && pDtor && pInit && pComp && pFreeOI) {
        WCHAR long_path[2200];
        for (int i = 0; i < 1000; i++) long_path[i] = L'A';
        long_path[1000] = L'=';
        for (int i = 0; i < 1000; i++) long_path[1001 + i] = L'B';
        long_path[2001] = 0;

        CLEXER_OBJ lex;
        memset(&lex, 0, sizeof(lex));
        pCtor(&lex);
        HRESULT hr = pInit(&lex, long_path);
        CHECK(hr == S_OK, "CLexer::InitializePath hr=0x%08lx", (unsigned long)hr);

        ADS_OBJINFO oi;
        memset(&oi, 0, sizeof(oi));
        hr = pComp(&lex, &oi);
        CHECK(hr == S_OK, "Component(long >512) hr=0x%08lx", (unsigned long)hr);
        CHECK(oi.NumComponents == 1, "Component NumComponents=%lu", (unsigned long)oi.NumComponents);
        if (oi.NumComponents == 1 && oi.ComponentArray) {
            CHECK(oi.ComponentArray[0].szComponent && wcslen(oi.ComponentArray[0].szComponent) == 1000,
                  "Component key len=%zu", oi.ComponentArray[0].szComponent ? wcslen(oi.ComponentArray[0].szComponent) : 0);
            CHECK(oi.ComponentArray[0].szValue && wcslen(oi.ComponentArray[0].szValue) == 1000,
                  "Component val len=%zu", oi.ComponentArray[0].szValue ? wcslen(oi.ComponentArray[0].szValue) : 0);
        }
        pFreeOI(&oi);
        pDtor(&lex);
    }

    /* H15N-2: LdapTypeToAdsTypeCopyConstruct union type confusion (both mismatch directions) */
    typedef HRESULT (WINAPI *l2a_t)(const LDAPOBJECTARRAY_T *, DWORD, ADSVALUE_T **, DWORD *, DWORD *, const WCHAR *, DWORD);
    typedef void (WINAPI *freeads_t)(ADSVALUE_T *, DWORD);
    l2a_t pL2A = (l2a_t)(void *)GetProcAddress(m, "LdapTypeToAdsTypeCopyConstruct");
    freeads_t pFreeAds = (freeads_t)(void *)GetProcAddress(m, "AdsTypeFreeAdsObjects");
    CHECK(pL2A && pFreeAds, "adsldpc LdapTypeToAdsTypeCopyConstruct procs");
    if (pL2A && pFreeAds) {
        /* Case A: fIsString=FALSE + string syntax (LDAPTYPE_CASEIGNORESTRING=3) -> must tag as ADSTYPE_OCTET_STRING(8) */
        char raw_bytes[4] = { (char)0xDE, (char)0xAD, (char)0xBE, (char)0xEF };
        LDAPOBJECT_T objA;
        memset(&objA, 0, sizeof(objA));
        objA.bvVal.bv_len = 4;
        objA.bvVal.bv_val = raw_bytes;
        LDAPOBJECTARRAY_T arrA = { FALSE, 1, &objA };
        ADSVALUE_T *outA = NULL;
        DWORD nA = 0, typeA = 0;
        HRESULT hrA = pL2A(&arrA, 3 /* LDAPTYPE_CASEIGNORESTRING */, &outA, &nA, &typeA, NULL, 389);
        CHECK(hrA == S_OK && outA != NULL && nA == 1, "H15N-2A hr=0x%08lx n=%lu", (unsigned long)hrA, (unsigned long)nA);
        if (outA) {
            CHECK(outA[0].dwType == 8 /* ADSTYPE_OCTET_STRING */, "H15N-2A dwType=%lu (want 8)", (unsigned long)outA[0].dwType);
            CHECK(typeA == 8, "H15N-2A *pdwAdsType=%lu (want 8)", (unsigned long)typeA);
            CHECK(outA[0].OctetString.dwLength == 4 && outA[0].OctetString.lpValue &&
                  memcmp(outA[0].OctetString.lpValue, raw_bytes, 4) == 0, "H15N-2A octet payload");
            pFreeAds(outA, nA); /* Before fix: crashes calling free((void*)4)! */
        }

        /* Case B: fIsString=TRUE + octet syntax (LDAPTYPE_OCTETSTRING=8) -> must read strVal, not bvVal */
        WCHAR str_val[] = L"hello";
        LDAPOBJECT_T objB;
        memset(&objB, 0, sizeof(objB));
        objB.strVal = str_val;
        LDAPOBJECTARRAY_T arrB = { TRUE, 1, &objB };
        ADSVALUE_T *outB = NULL;
        DWORD nB = 0, typeB = 0;
        HRESULT hrB = pL2A(&arrB, 8 /* LDAPTYPE_OCTETSTRING */, &outB, &nB, &typeB, NULL, 389);
        CHECK(hrB == S_OK && outB != NULL && nB == 1, "H15N-2B hr=0x%08lx n=%lu", (unsigned long)hrB, (unsigned long)nB);
        if (outB) {
            CHECK(outB[0].dwType == 8, "H15N-2B dwType=%lu", (unsigned long)outB[0].dwType);
            CHECK(outB[0].OctetString.dwLength == 5 && outB[0].OctetString.lpValue &&
                  memcmp(outB[0].OctetString.lpValue, "hello", 5) == 0, "H15N-2B encoded bytes len=%lu",
                  (unsigned long)outB[0].OctetString.dwLength);
            pFreeAds(outB, nB);
        }
    }
}

/* ================================================================== H15N-3 & H15N-7: ntdll_csr */
typedef struct {
    ULONG Size;
    void *PreviousCaptureBuffer;
    ULONG PointerCount;
    void *BufferEnd;
    ULONG_PTR PointerOffsetsArray[1];
} CSR_CAPTURE_BUF_;

static volatile LONG g_csr_stop = 0;
static void *volatile *g_csr_target_slot = NULL;
static void *g_csr_noaccess = NULL;

static DWORD WINAPI csr_mutator_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_csr_stop, 0, 0)) {
        void *volatile *slot = g_csr_target_slot;
        if (slot) *slot = g_csr_noaccess;
    }
    return 0;
}

typedef NTSTATUS (WINAPI *nt_qip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static nt_qip_t g_orig_qip = NULL;
static BYTE *g_fn_qip = NULL;
static BYTE g_saved_qip[16];
static size_t g_len_qip = 0;
static BYTE *g_tramp_qip = NULL;
static volatile LONG g_qip_cls18_hits = 0;
static volatile LONG g_qip_cls18_bad_addr = 0;

static size_t qip_head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void qip_put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
#endif
}

static NTSTATUS WINAPI hook_qip(HANDLE h, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    if (cls == 18 /* ProcessPriorityClass */) {
        InterlockedIncrement(&g_qip_cls18_hits);
#ifndef _WIN64
        if ((uintptr_t)buf > 0x7FFEFFFFu)
            InterlockedIncrement(&g_qip_cls18_bad_addr);
#endif
    }
    return g_orig_qip(h, cls, buf, len, ret);
}

static void test_h15n_3_7_ntdll_csr(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;

    /* H15N-3: CsrCaptureMessage* must not re-read guest slot after allocation */
    typedef CSR_CAPTURE_BUF_ *(WINAPI *alloc_cb_t)(ULONG, ULONG);
    typedef void (WINAPI *free_cb_t)(CSR_CAPTURE_BUF_ *);
    typedef void (WINAPI *cap_buf_t)(CSR_CAPTURE_BUF_ *, const void *, ULONG, void **);
    typedef void (WINAPI *cap_str_t)(CSR_CAPTURE_BUF_ *, const char *, ULONG, ULONG, ASTR_ *);
    typedef NTSTATUS (WINAPI *cap_multi_t)(CSR_CAPTURE_BUF_ **, ULONG, USTR_ *const *);

    alloc_cb_t pAlloc = (alloc_cb_t)(void *)GetProcAddress(nt, "CsrAllocateCaptureBuffer");
    free_cb_t pFree = (free_cb_t)(void *)GetProcAddress(nt, "CsrFreeCaptureBuffer");
    cap_buf_t pCapBuf = (cap_buf_t)(void *)GetProcAddress(nt, "CsrCaptureMessageBuffer");
    cap_str_t pCapStr = (cap_str_t)(void *)GetProcAddress(nt, "CsrCaptureMessageString");
    cap_multi_t pCapMulti = (cap_multi_t)(void *)GetProcAddress(nt, "CsrCaptureMessageMultiUnicodeStringsInPlace");
    CHECK(pAlloc && pFree && pCapBuf && pCapStr && pCapMulti, "CSR capture procs");
    if (pAlloc && pFree && pCapBuf && pCapStr && pCapMulti) {
        /* Basic functional check */
        CSR_CAPTURE_BUF_ *cb = pAlloc(4, 256);
        CHECK(cb != NULL, "CsrAllocateCaptureBuffer");
        if (cb) {
            void *out_ptr = NULL;
            pCapBuf(cb, "hello", 5, &out_ptr);
            CHECK(out_ptr != NULL && memcmp(out_ptr, "hello", 5) == 0, "CsrCaptureMessageBuffer");

            ASTR_ astr = { 0, 0, NULL };
            pCapStr(cb, "world", 5, 6, &astr);
            CHECK(astr.Buffer != NULL && astr.Length == 5 && memcmp(astr.Buffer, "world", 6) == 0,
                  "CsrCaptureMessageString");

            WCHAR ws_src[] = L"multi";
            USTR_ us = { 10, 12, ws_src };
            USTR_ *arr[1] = { &us };
            CSR_CAPTURE_BUF_ *cb2 = cb;
            NTSTATUS mst = pCapMulti(&cb2, 1, arr);
            CHECK(mst == 0 && us.Buffer != NULL && us.Buffer != ws_src && memcmp(us.Buffer, L"multi", 12) == 0,
                  "CsrCaptureMessageMultiUnicodeStringsInPlace st=0x%08lx", (unsigned long)mst);
            pFree(cb);
        }

        /* Concurrent guest-slot overwrite stress (TOCTOU): mutator overwrites slot with PAGE_NOACCESS */
        g_csr_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(g_csr_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS for H15N-3");
        if (g_csr_noaccess) {
            void *volatile cap_slot = NULL;
            ASTR_ astr_race = { 0, 0, NULL };
            WCHAR ws_race[] = L"race_str";
            USTR_ us_race = { 16, 18, ws_race };
            USTR_ *us_arr[1] = { &us_race };

            g_csr_stop = 0;
            g_csr_target_slot = &cap_slot;
            HANDLE th = CreateThread(NULL, 0, csr_mutator_thread, NULL, 0, NULL);
            CHECK(th != NULL, "CreateThread csr_mutator");
            if (th) {
                char payload[32] = "0123456789abcdef0123456789abcde";
                for (int i = 0; i < 400; i++) {
                    CSR_CAPTURE_BUF_ *rcb = pAlloc(4, 128);
                    if (!rcb) break;
                    g_csr_target_slot = &cap_slot;
                    pCapBuf(rcb, payload, 31, (void **)&cap_slot);

                    g_csr_target_slot = (void *volatile *)&astr_race.Buffer;
                    pCapStr(rcb, payload, 16, 20, &astr_race);
                    pCapStr(rcb, NULL, 0, 16, &astr_race);

                    us_race.Length = 16;
                    us_race.MaximumLength = 18;
                    us_race.Buffer = ws_race;
                    g_csr_target_slot = (void *volatile *)&us_race.Buffer;
                    CSR_CAPTURE_BUF_ *rcb2 = rcb;
                    pCapMulti(&rcb2, 1, us_arr);
                    pFree(rcb);
                }
                InterlockedExchange(&g_csr_stop, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            VirtualFree(g_csr_noaccess, 0, MEM_RELEASE);
            g_csr_noaccess = NULL;
        }
    }

    /* H15N-7: CsrSetPriorityClass under hooked NtQueryInformationProcess must pass guest-addressable ppc */
    typedef NTSTATUS (WINAPI *csr_prio_t)(HANDLE, PULONG);
    csr_prio_t pCsrPrio = (csr_prio_t)(void *)GetProcAddress(nt, "CsrSetPriorityClass");
    g_fn_qip = (BYTE *)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(pCsrPrio && g_fn_qip, "CsrSetPriorityClass & NtQueryInformationProcess");
    if (pCsrPrio && g_fn_qip) {
        size_t need = sizeof(void *) == 8 ? 14 : 5;
        g_len_qip = qip_head_len(g_fn_qip, need);
        if (g_len_qip > 0) {
            g_tramp_qip = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (g_tramp_qip) {
                memcpy(g_saved_qip, g_fn_qip, g_len_qip);
                memcpy(g_tramp_qip, g_fn_qip, g_len_qip);
                qip_put_jmp(g_tramp_qip + g_len_qip, g_fn_qip + g_len_qip);
                g_orig_qip = (nt_qip_t)(void *)g_tramp_qip;

                DWORD oldp = 0;
                if (VirtualProtect(g_fn_qip, g_len_qip, PAGE_EXECUTE_READWRITE, &oldp)) {
                    qip_put_jmp(g_fn_qip, (const void *)(uintptr_t)hook_qip);
                    VirtualProtect(g_fn_qip, g_len_qip, oldp, &oldp);

                    g_qip_cls18_hits = 0;
                    g_qip_cls18_bad_addr = 0;
                    ULONG prio = 0;
                    NTSTATUS st1 = pCsrPrio(GetCurrentProcess(), &prio);
                    CHECK(st1 == 0 && prio != 0, "H15N-7 hooked CsrSetPriorityClass query st=0x%08lx prio=%lu",
                          (unsigned long)st1, (unsigned long)prio);
                    ULONG set_prio = prio ? prio : 2;
                    NTSTATUS st2 = pCsrPrio(GetCurrentProcess(), &set_prio);
                    CHECK(st2 == 0, "H15N-7 hooked CsrSetPriorityClass set st=0x%08lx", (unsigned long)st2);
                    CHECK(g_qip_cls18_hits >= 2, "H15N-7 hooked QIP cls=18 hits=%ld", (long)g_qip_cls18_hits);
                    CHECK(g_qip_cls18_bad_addr == 0, "H15N-7 QIP received >0x7FFEFFFF host addr (%ld)",
                          (long)g_qip_cls18_bad_addr);

                    if (VirtualProtect(g_fn_qip, g_len_qip, PAGE_EXECUTE_READWRITE, &oldp)) {
                        memcpy(g_fn_qip, g_saved_qip, g_len_qip);
                        VirtualProtect(g_fn_qip, g_len_qip, oldp, &oldp);
                    }
                }
                VirtualFree(g_tramp_qip, 0, MEM_RELEASE);
            }
        }
    }
}

/* ================================================================== H15N-5, H15N-6, H15N-24: kernelbase_p3_ext */
typedef struct {
    DWORD cb;
    SIZE_T cbAllocated;
    SIZE_T cbCommitted;
    SIZE_T cbReserved;
    SIZE_T cbMaxReserve;
} HEAP_SUMMARY_T;

typedef struct {
    PVOID AllocationBase;
    ULONG AllocationProtect;
    ULONG Flags;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
} WIN32_MEM_REGION_INFO_T;

static int g_enum_cb_count = 0;
static BOOL WINAPI test_lgl_cb_w(DWORD lgrpid, DWORD lcid, LPWSTR s, LONG_PTR lp)
{
    (void)lgrpid; (void)lcid; (void)s; (void)lp;
    g_enum_cb_count++;
    return FALSE;
}
static BOOL WINAPI test_cp_cb_w(LPWSTR s)
{
    (void)s;
    g_enum_cb_count++;
    return FALSE;
}
static BOOL WINAPI test_ui_cb_w(LPWSTR s, LONG_PTR lp)
{
    (void)s; (void)lp;
    g_enum_cb_count++;
    return TRUE;
}

static void test_h15n_5_6_24_kernelbase(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL && k32 != NULL, "kernelbase/kernel32 handle");
    if (!kb) return;

    /* H15N-5: HeapSummary must succeed on non-LAA i386 (and x64) */
    typedef BOOL (WINAPI *heap_sum_t)(HANDLE, DWORD, HEAP_SUMMARY_T *);
    heap_sum_t pHeapSum = (heap_sum_t)(void *)GetProcAddress(kb, "HeapSummary");
    if (!pHeapSum && k32) pHeapSum = (heap_sum_t)(void *)GetProcAddress(k32, "HeapSummary");
    CHECK(pHeapSum != NULL, "GetProcAddress(HeapSummary)");
    if (pHeapSum) {
        HANDLE h = HeapCreate(0, 65536, 0);
        CHECK(h != NULL, "HeapCreate");
        if (h) {
            void *blk = HeapAlloc(h, 0, 128);
            CHECK(blk != NULL, "HeapAlloc");
            HEAP_SUMMARY_T hs;
            memset(&hs, 0, sizeof(hs));
            hs.cb = sizeof(hs);
            SetLastError(0);
            BOOL ok = pHeapSum(h, 0, &hs);
            CHECK(ok && hs.cbAllocated >= 128, "H15N-5 HeapSummary ok=%d gle=%lu alloc=%zu",
                  (int)ok, (unsigned long)GetLastError(), (size_t)hs.cbAllocated);
            HeapFree(h, 0, blk);
            HeapDestroy(h);
        }
    }

    /* H15N-6: QueryVirtualMemoryInformation must succeed on non-LAA i386 (and x64) */
    typedef BOOL (WINAPI *qvmi_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    qvmi_t pQVMI = (qvmi_t)(void *)GetProcAddress(kb, "QueryVirtualMemoryInformation");
    CHECK(pQVMI != NULL, "GetProcAddress(QueryVirtualMemoryInformation)");
    if (pQVMI) {
        void *mem = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc for H15N-6");
        if (mem) {
            WIN32_MEM_REGION_INFO_T mri;
            memset(&mri, 0, sizeof(mri));
            SIZE_T ret_sz = 0;
            SetLastError(0);
            BOOL ok = pQVMI(GetCurrentProcess(), mem, 0 /* MemoryRegionInfo */, &mri, sizeof(mri), &ret_sz);
            CHECK(ok && mri.AllocationBase == mem && mri.RegionSize >= 65536 && mri.CommitSize >= 65536,
                  "H15N-6 QueryVirtualMemoryInformation ok=%d gle=%lu base=%p sz=%zu",
                  (int)ok, (unsigned long)GetLastError(), mri.AllocationBase, (size_t)mri.RegionSize);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* H15N-24: EnumLanguageGroupLocales / EnumSystemCodePages / EnumUILanguages reject NX pointers */
    typedef BOOL (WINAPI *elgl_w_t)(void *, DWORD, DWORD, LONG_PTR);
    typedef BOOL (WINAPI *escp_w_t)(void *, DWORD);
    typedef BOOL (WINAPI *euil_w_t)(void *, DWORD, LONG_PTR);
    elgl_w_t pELGLW = (elgl_w_t)(void *)GetProcAddress(kb, "EnumLanguageGroupLocalesW");
    elgl_w_t pELGLA = (elgl_w_t)(void *)GetProcAddress(kb, "EnumLanguageGroupLocalesA");
    escp_w_t pESCPW = (escp_w_t)(void *)GetProcAddress(kb, "EnumSystemCodePagesW");
    escp_w_t pESCPA = (escp_w_t)(void *)GetProcAddress(kb, "EnumSystemCodePagesA");
    euil_w_t pEUILW = (euil_w_t)(void *)GetProcAddress(kb, "EnumUILanguagesW");
    euil_w_t pEUILA = (euil_w_t)(void *)GetProcAddress(kb, "EnumUILanguagesA");

    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc NX page for H15N-24");
    if (nx_page) {
        if (pELGLW) {
            SetLastError(0);
            BOOL r = pELGLW(nx_page, 1, 0, 0);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumLanguageGroupLocalesW NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
            g_enum_cb_count = 0;
            CHECK(pELGLW((void *)(uintptr_t)test_lgl_cb_w, 1, 0, 0) && g_enum_cb_count == 1, "EnumLanguageGroupLocalesW valid");
        }
        if (pELGLA) {
            SetLastError(0);
            BOOL r = pELGLA(nx_page, 1, 0, 0);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumLanguageGroupLocalesA NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
        }
        if (pESCPW) {
            SetLastError(0);
            BOOL r = pESCPW(nx_page, 1);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumSystemCodePagesW NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
            g_enum_cb_count = 0;
            CHECK(pESCPW((void *)(uintptr_t)test_cp_cb_w, 1) && g_enum_cb_count == 1, "EnumSystemCodePagesW valid");
        }
        if (pESCPA) {
            SetLastError(0);
            BOOL r = pESCPA(nx_page, 1);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumSystemCodePagesA NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
        }
        if (pEUILW) {
            SetLastError(0);
            BOOL r = pEUILW(nx_page, 0x8, 0);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumUILanguagesW NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
            g_enum_cb_count = 0;
            CHECK(pEUILW((void *)(uintptr_t)test_ui_cb_w, 0x8, 0) && g_enum_cb_count == 1, "EnumUILanguagesW valid");
        }
        if (pEUILA) {
            SetLastError(0);
            BOOL r = pEUILA(nx_page, 0x8, 0);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "H15N-24 EnumUILanguagesA NX r=%d gle=%lu", (int)r, (unsigned long)GetLastError());
        }
        VirtualFree(nx_page, 0, MEM_RELEASE);
    }
}

/* ================================================================== H15N-8: snmp_net_ext (wsdapi) */
typedef struct WsdNotifyVtbl_ WsdNotifyVtbl_;
typedef struct WsdNotifyObj_ {
    const WsdNotifyVtbl_ *lpVtbl;
    LONG refs;
    void *volatile pub_to_release;
    HANDLE done_ev;
    LONG probe_hits;
} WsdNotifyObj_;

struct WsdNotifyVtbl_ {
    HRESULT (WINAPI *QueryInterface)(WsdNotifyObj_ *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(WsdNotifyObj_ *);
    ULONG (WINAPI *Release)(WsdNotifyObj_ *);
    HRESULT (WINAPI *ProbeHandler)(WsdNotifyObj_ *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(WsdNotifyObj_ *, const void *, void *);
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
} WsdPubVtbl_;

typedef struct { const WsdPubVtbl_ *lpVtbl; } WsdPubObj_;

static HRESULT WINAPI wsd_sink_qi(WsdNotifyObj_ *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI wsd_sink_addref(WsdNotifyObj_ *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI wsd_sink_release(WsdNotifyObj_ *self)
{
    HANDLE ev = self->done_ev;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    /* Signal done_ev only once ~WsdDiscoveryPublisherImpl() actually releases sink on the listener thread. */
    if (r == 1 && ev) SetEvent(ev);
    return r;
}
static HRESULT WINAPI wsd_sink_probe(WsdNotifyObj_ *self, const void *soap, void *params)
{
    (void)soap; (void)params;
    InterlockedIncrement(&self->probe_hits);
    /* Drop the last external reference to publisher ON the listener thread -> before fix: self-deadlock! */
    WsdPubObj_ *pub = (WsdPubObj_ *)InterlockedExchangePointer(&self->pub_to_release, NULL);
    if (pub) pub->lpVtbl->Release(pub);
    return S_OK;
}
static HRESULT WINAPI wsd_sink_resolve(WsdNotifyObj_ *self, const void *soap, void *params)
{
    (void)self; (void)soap; (void)params;
    return S_OK;
}

static const WsdNotifyVtbl_ g_wsd_sink_vtbl = {
    wsd_sink_qi, wsd_sink_addref, wsd_sink_release, wsd_sink_probe, wsd_sink_resolve
};

static void test_h15n_8_wsdapi(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(m != NULL && ws2 != NULL, "LoadLibrary(wsdapi/ws2_32)");
    if (!m || !ws2) return;

    typedef HRESULT (WINAPI *create_pub_t)(void *, void **);
    typedef HRESULT (WINAPI *create_prov_t)(void *, void **);
    create_pub_t pCreatePub = (create_pub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    create_prov_t pCreateProv = (create_prov_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryProvider");
    CHECK(pCreatePub && pCreateProv, "WSDCreateDiscovery*");
    if (!pCreatePub || !pCreateProv) return;

    /* Verify provider creation with NULL context works cleanly */
    WsdPubObj_ *prov = NULL;
    CHECK(pCreateProv(NULL, (void **)&prov) == S_OK && prov != NULL, "WSDCreateDiscoveryProvider(NULL)");
    if (prov) prov->lpVtbl->Release(prov);

    WsdPubObj_ *pub = NULL;
    CHECK(pCreatePub(NULL, (void **)&pub) == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher(NULL)");
    if (!pub) return;

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    WsdNotifyObj_ sink = { &g_wsd_sink_vtbl, 1, pub, ev, 0 };
    HRESULT hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink);
    CHECK(hr == S_OK, "RegisterNotificationSink hr=0x%08lx", (unsigned long)hr);

    /* Send WS-Discovery Probe UDP datagram to 127.0.0.1:3702 */
    typedef int (WINAPI *wsastartup_t)(WORD, void *);
    typedef UINT_PTR (WINAPI *socket_t)(int, int, int);
    typedef int (WINAPI *sendto_t)(UINT_PTR, const char *, int, int, const void *, int);
    typedef int (WINAPI *closesock_t)(UINT_PTR);
    wsastartup_t pWSA = (wsastartup_t)(void *)GetProcAddress(ws2, "WSAStartup");
    socket_t pSock = (socket_t)(void *)GetProcAddress(ws2, "socket");
    sendto_t pSendTo = (sendto_t)(void *)GetProcAddress(ws2, "sendto");
    closesock_t pCloseSock = (closesock_t)(void *)GetProcAddress(ws2, "closesocket");
    if (pWSA && pSock && pSendTo && pCloseSock) {
        BYTE wsa_data[512];
        pWSA(0x0202, wsa_data);
        UINT_PTR s = pSock(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 17 /* IPPROTO_UDP */);
        if (s != (UINT_PTR)-1) {
            struct {
                short sin_family;
                unsigned short sin_port;
                unsigned long sin_addr;
                char sin_zero[8];
            } dst;
            memset(&dst, 0, sizeof(dst));
            dst.sin_family = 2;
            dst.sin_port = (unsigned short)((3702u >> 8) | ((3702u & 0xFFu) << 8));
            dst.sin_addr = 0x0100007Fu; /* 127.0.0.1 */
            const char *probe_xml =
                "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
                "xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
                "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
                "<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
                "<a:MessageID>urn:uuid:11111111-1111-1111-1111-111111111111</a:MessageID>"
                "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header>"
                "<s:Body><d:Probe/></s:Body></s:Envelope>";
            for (int tries = 0; tries < 20; tries++) {
                pSendTo(s, probe_xml, (int)strlen(probe_xml), 0, &dst, sizeof(dst));
                if (WaitForSingleObject(ev, 50) == WAIT_OBJECT_0) break;
            }
            pCloseSock(s);
        }
    }

    DWORD wr = WaitForSingleObject(ev, 2000);
    CHECK(wr == WAIT_OBJECT_0 && sink.probe_hits >= 1,
          "H15N-8 ProbeHandler re-entrant Release must not self-deadlock (wr=%lu hits=%ld)",
          (unsigned long)wr, (long)sink.probe_hits);
    /* If somehow ProbeHandler never fired, clean up pub */
    WsdPubObj_ *rem = (WsdPubObj_ *)InterlockedExchangePointer(&sink.pub_to_release, NULL);
    if (rem) rem->lpVtbl->Release(rem);
    CloseHandle(ev);
}

/* ================================================================== H15N-9: winsqlite3 */
static void test_h15n_9_winsqlite3(void)
{
    HMODULE m = LoadLibraryA("winsqlite3.dll");
    CHECK(m != NULL, "LoadLibrary(winsqlite3.dll)");
    if (!m) return;

    typedef char *(WINAPI *mprintf_t)(const char *, ...);
    typedef void (WINAPI *sqfree_t)(void *);
    mprintf_t pMprintf = (mprintf_t)(void *)GetProcAddress(m, "sqlite3_mprintf");
    sqfree_t pFree = (sqfree_t)(void *)GetProcAddress(m, "sqlite3_free");
    CHECK(pMprintf && pFree, "winsqlite3 mprintf/free");
    if (!pMprintf || !pFree) return;

    /* 2 pages: page 1 RW, page 2 NOACCESS; place non-NUL-terminated "ABCDE" at the very end of page 1 */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages for H15N-9");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");

    char *slice = (char *)(pages + 4096 - 5);
    memcpy(slice, "ABCDE", 5);
    char *guard = (char *)(pages + 4096);

    char *res = pMprintf("%.*s|%.*q|%.*Q|%.*w|%.0s|%.0Q", 5, slice, 5, slice, 5, slice, 5, slice, guard, guard);
    CHECK(res != NULL, "H15N-9 sqlite3_mprintf non-NULL");
    if (res) {
        CHECK(strcmp(res, "ABCDE|ABCDE|'ABCDE'|ABCDE||''") == 0,
              "H15N-9 bounded precision got='%s'", res);
        pFree(res);
    }

    /* Also test %.*q with embedded quote at boundary */
    memcpy(slice, "A'B\"C", 5);
    char *res2 = pMprintf("%.*q|%.*Q|%.*w", 5, slice, 5, slice, 5, slice);
    CHECK(res2 != NULL, "H15N-9 quotes non-NULL");
    if (res2) {
        CHECK(strcmp(res2, "A''B\"C|'A''B\"C'|A'B\"\"C") == 0,
              "H15N-9 bounded quotes got='%s'", res2);
        pFree(res2);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H15N-10: licensing */
static void test_h15n_10_licensing(void)
{
    HMODULE slc = LoadLibraryA("slc.dll");
    HMODULE sppc = LoadLibraryA("sppc.dll");
    CHECK(slc != NULL && sppc != NULL, "LoadLibrary(slc/sppc)");
    if (!slc || !sppc) return;

    typedef HRESULT (WINAPI *sl_open_t)(HANDLE *);
    typedef HRESULT (WINAPI *sl_close_t)(HANDLE);
    typedef HRESULT (WINAPI *sl_inst_t)(HANDLE, LPCWSTR, LPCWSTR, UINT, const BYTE *, GUID *);
    typedef HRESULT (WINAPI *sl_uninst_t)(HANDLE, const GUID *);
    typedef HRESULT (WINAPI *sl_isdef_t)(HANDLE, const GUID *, BOOL *);

    sl_open_t pOpen = (sl_open_t)(void *)GetProcAddress(slc, "SLOpen");
    sl_close_t pClose = (sl_close_t)(void *)GetProcAddress(slc, "SLClose");
    sl_inst_t pInst = (sl_inst_t)(void *)GetProcAddress(slc, "SLInstallProofOfPurchase");
    sl_uninst_t pUninst = (sl_uninst_t)(void *)GetProcAddress(slc, "SLUninstallProofOfPurchase");
    sl_isdef_t pIsDef = (sl_isdef_t)(void *)GetProcAddress(sppc, "SLpIsCurrentInstalledProductKeyDefaultKey");
    CHECK(pOpen && pClose && pInst && pUninst && pIsDef, "SL* exports");
    if (!pOpen || !pClose || !pInst || !pUninst || !pIsDef) return;

    static const GUID WIN_APP_ID = { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
    HANDLE hslc = NULL;
    CHECK(pOpen(&hslc) == S_OK && hslc != NULL, "SLOpen");
    if (!hslc) return;

    BOOL is_def = FALSE;
    CHECK(pIsDef(hslc, &WIN_APP_ID, &is_def) == S_OK && is_def == TRUE,
          "H15N-10 initial default key is_def=%d", (int)is_def);

    GUID pkid;
    memset(&pkid, 0, sizeof(pkid));
    HRESULT hr = pInst(hslc, L"msft:rm/algorithm/pkey/2009", L"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", 0, NULL, &pkid);
    CHECK(hr == S_OK, "SLInstallProofOfPurchase hr=0x%08lx", (unsigned long)hr);

    is_def = TRUE;
    hr = pIsDef(hslc, &WIN_APP_ID, &is_def);
    CHECK(hr == S_OK && is_def == FALSE,
          "H15N-10 after installing custom key must report is_def=FALSE (got %d hr=0x%08lx)",
          (int)is_def, (unsigned long)hr);

    pUninst(hslc, &pkid);
    is_def = FALSE;
    hr = pIsDef(hslc, &WIN_APP_ID, &is_def);
    CHECK(hr == S_OK && is_def == TRUE, "H15N-10 after uninstall back to default is_def=%d", (int)is_def);
    pClose(hslc);
}

/* ================================================================== H15N-11 & H15N-27: file.cpp */
typedef NTSTATUS (WINAPI *nt_read_t)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, LARGE_INTEGER *, PULONG);
typedef NTSTATUS (WINAPI *nt_write_t)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, LARGE_INTEGER *, PULONG);

typedef struct {
    nt_read_t pRead;
    nt_write_t pWrite;
    HANDLE h;
    IOSB_ *iosb;
    BYTE *buf;
    ULONG len;
    HANDLE started_ev;
    NTSTATUS result;
} FileIoArgs;

static DWORD WINAPI blocked_ntread_thread(void *arg)
{
    FileIoArgs *a = (FileIoArgs *)arg;
    SetEvent(a->started_ev);
    a->result = a->pRead(a->h, NULL, NULL, NULL, a->iosb, a->buf, a->len, NULL, NULL);
    return 0;
}

static DWORD WINAPI blocked_ntwrite_thread(void *arg)
{
    FileIoArgs *a = (FileIoArgs *)arg;
    SetEvent(a->started_ev);
    a->result = a->pWrite(a->h, NULL, NULL, NULL, a->iosb, a->buf, a->len, NULL, NULL);
    return 0;
}

static void test_h15n_11_27_file(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_read_t pNtRead = (nt_read_t)(void *)GetProcAddress(nt, "NtReadFile");
    nt_write_t pNtWrite = (nt_write_t)(void *)GetProcAddress(nt, "NtWriteFile");
    CHECK(pNtRead && pNtWrite, "NtReadFile/NtWriteFile");

    /* H15N-11a: NtReadFile post-block unmapped/noaccess IO_STATUS_BLOCK -> STATUS_ACCESS_VIOLATION (no crash) */
    if (pNtRead) {
        HANDLE hr = NULL, hw = NULL;
        CHECK(CreatePipe(&hr, &hw, NULL, 4096), "CreatePipe for H15N-11a");
        IOSB_ *io_page = (IOSB_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(io_page != NULL, "VirtualAlloc io_page for H15N-11a");
        if (hr && hw && io_page) {
            BYTE rbuf[16];
            FileIoArgs a = { pNtRead, NULL, hr, io_page, rbuf, 4, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
            HANDLE th = CreateThread(NULL, 0, blocked_ntread_thread, &a, 0, NULL);
            WaitForSingleObject(a.started_ev, 1000);
            Sleep(30); /* let NtReadFile enter blocking read */
            DWORD oldp = 0;
            CHECK(VirtualProtect(io_page, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect io_page NOACCESS");
            DWORD wr = 0;
            WriteFile(hw, "TEST", 4, &wr, NULL);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H15N-11a reader finished");
            CHECK(a.result == (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */,
                  "H15N-11a NtReadFile st=0x%08lx (want 0xC0000005)", (unsigned long)a.result);
            CloseHandle(th);
            CloseHandle(a.started_ev);
        }
        if (io_page) VirtualFree(io_page, 0, MEM_RELEASE);
        if (hr) CloseHandle(hr);
        if (hw) CloseHandle(hw);
    }

    /* H15N-11b: NtWriteFile post-block noaccess IO_STATUS_BLOCK -> STATUS_ACCESS_VIOLATION (no crash) */
    if (pNtWrite) {
        HANDLE hr = NULL, hw = NULL;
        CHECK(CreatePipe(&hr, &hw, NULL, 4096), "CreatePipe for H15N-11b");
        IOSB_ *io_page = (IOSB_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        /* 256 KiB exceeds Linux default 64 KiB pipe buffer so NtWriteFile blocks until reader drains */
        BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, 262144, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (hr && hw && io_page && wbuf) {
            memset(wbuf, 'W', 262144);
            FileIoArgs a = { NULL, pNtWrite, hw, io_page, wbuf, 262144, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
            HANDLE th = CreateThread(NULL, 0, blocked_ntwrite_thread, &a, 0, NULL);
            WaitForSingleObject(a.started_ev, 1000);
            Sleep(30); /* let NtWriteFile block on full pipe */
            DWORD oldp = 0;
            CHECK(VirtualProtect(io_page, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect io_page NOACCESS (write)");
            /* Drain pipe so NtWriteFile completes */
            BYTE drain[8192];
            DWORD total = 0;
            while (total < 262144) {
                DWORD got = 0;
                if (!ReadFile(hr, drain, sizeof(drain), &got, NULL) || got == 0) break;
                total += got;
            }
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H15N-11b writer finished");
            CHECK(a.result == (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */,
                  "H15N-11b NtWriteFile st=0x%08lx (want 0xC0000005)", (unsigned long)a.result);
            CloseHandle(th);
            CloseHandle(a.started_ev);
        }
        if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);
        if (io_page) VirtualFree(io_page, 0, MEM_RELEASE);
        if (hr) CloseHandle(hr);
        if (hw) CloseHandle(hw);
    }

    /* H15N-27: GetFileType sanity on disk, pipe, and invalid handles */
    HANDLE hr2 = NULL, hw2 = NULL;
    if (CreatePipe(&hr2, &hw2, NULL, 0)) {
        CHECK(GetFileType(hr2) == FILE_TYPE_PIPE, "GetFileType(pipe)");
        CloseHandle(hr2);
        CloseHandle(hw2);
    }
    SetLastError(0);
    CHECK(GetFileType(INVALID_HANDLE_VALUE) == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE,
          "GetFileType(INVALID_HANDLE_VALUE)");
}

/* ================================================================== H15N-12: ansi_compat */
static void test_h15n_12_shortpath(void)
{
    char tmp_dir[MAX_PATH] = { 0 };
    DWORD dn = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    CHECK(dn > 0 && dn < MAX_PATH, "GetTempPathA");
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%sh15n12_long_filename_test_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA for H15N-12");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        DWORD need = GetShortPathNameA(path, NULL, 0);
        CHECK(need > 1, "H15N-12 GetShortPathNameA size query=%lu", (unsigned long)need);
        char out[MAX_PATH] = { 0 };
        DWORD got = GetShortPathNameA(path, out, sizeof(out));
        CHECK(got > 0 && got + 1 == need && strlen(out) == got,
              "H15N-12 GetShortPathNameA got=%lu need=%lu out='%s'", (unsigned long)got, (unsigned long)need, out);
        /* Too-small buffer returns required size including NUL */
        DWORD small_r = GetShortPathNameA(path, out, 2);
        CHECK(small_r == need, "H15N-12 small buffer=%lu (want %lu)", (unsigned long)small_r, (unsigned long)need);
        DeleteFileA(path);
    }
}

/* ================================================================== H15N-23: ntdll_ktm_syscalls */
typedef struct {
    HANDLE tm;
    HANDLE tx;
    USTR_ *name;
    volatile LONG stop;
} KtmRaceArgs;

typedef NTSTATUS (WINAPI *nt_open_tx_t)(HANDLE *, ACCESS_MASK, OA_ *, GUID *, HANDLE);
typedef NTSTATUS (WINAPI *nt_set_tx_t)(HANDLE, ULONG, PVOID, ULONG);

static DWORD WINAPI ktm_open_worker(void *arg)
{
    KtmRaceArgs *a = (KtmRaceArgs *)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_open_tx_t pOpenTx = (nt_open_tx_t)(void *)GetProcAddress(nt, "NtOpenTransaction");
    if (!pOpenTx) return 0;
    OA_ oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = a->name;
    for (int i = 0; i < 200 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        HANDLE h = NULL;
        NTSTATUS st = pOpenTx(&h, 0x00120001 /* TRANSACTION_QUERY_INFORMATION */, &oa, NULL, a->tm);
        if (st == 0 && h) CloseHandle(h);
    }
    return 0;
}

static void test_h15n_23_ktm(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nt_create_tm_t)(HANDLE *, ACCESS_MASK, OA_ *, USTR_ *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *nt_create_tx_t)(HANDLE *, ACCESS_MASK, OA_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, USTR_ *);
    nt_create_tm_t pCreateTm = (nt_create_tm_t)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    NTSTATUS (WINAPI *pRecoverTm)(HANDLE) = (NTSTATUS (WINAPI *)(HANDLE))(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    nt_create_tx_t pCreateTx = (nt_create_tx_t)(void *)GetProcAddress(nt, "NtCreateTransaction");
    nt_open_tx_t pOpenTx = (nt_open_tx_t)(void *)GetProcAddress(nt, "NtOpenTransaction");
    nt_set_tx_t pSetTx = (nt_set_tx_t)(void *)GetProcAddress(nt, "NtSetInformationTransaction");
    CHECK(pCreateTm && pRecoverTm && pCreateTx && pOpenTx && pSetTx, "KTM syscalls");
    if (!pCreateTm || !pRecoverTm || !pCreateTx || !pOpenTx || !pSetTx) return;

    HANDLE tm = NULL, tx = NULL;
    OA_ oa_tm;
    memset(&oa_tm, 0, sizeof(oa_tm));
    oa_tm.Length = sizeof(oa_tm);
    NTSTATUS st = pCreateTm(&tm, 0x001F003F, &oa_tm, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(st == 0 && tm != NULL, "NtCreateTransactionManager st=0x%08lx", (unsigned long)st);
    if (!tm) return;
    CHECK(pRecoverTm(tm) == 0, "NtRecoverTransactionManager");

    WCHAR tx_name_buf[64];
    swprintf(tx_name_buf, 64, L"\\BaseNamedObjects\\H15N23Tx_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ tx_name = { (USHORT)(wcslen(tx_name_buf) * 2), (USHORT)((wcslen(tx_name_buf) + 1) * 2), tx_name_buf };
    OA_ oa_tx;
    memset(&oa_tx, 0, sizeof(oa_tx));
    oa_tx.Length = sizeof(oa_tx);
    oa_tx.ObjectName = &tx_name;
    st = pCreateTx(&tx, 0x001F003F, &oa_tx, NULL, tm, 0, 0, 0, NULL, NULL);
    CHECK(st == 0 && tx != NULL, "NtCreateTransaction(named) st=0x%08lx", (unsigned long)st);
    if (tx) {
        KtmRaceArgs ra = { tm, tx, &tx_name, 0 };
        HANDLE th = CreateThread(NULL, 0, ktm_open_worker, &ra, 0, NULL);
        for (int i = 0; i < 100; i++) {
            HANDLE bind_tm = tm;
            pSetTx(tx, 4 /* TransactionBindInformation */, &bind_tm, sizeof(bind_tm));
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

        HANDLE opened = NULL;
        st = pOpenTx(&opened, 0x00120001, &oa_tx, NULL, tm);
        CHECK(st == 0 && opened != NULL, "H15N-23 NtOpenTransaction(named+tm) st=0x%08lx", (unsigned long)st);
        if (opened) CloseHandle(opened);
        CloseHandle(tx);
    }
    CloseHandle(tm);
}

/* ================================================================== H15N-25: resutils */
typedef struct {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD Format;
    ULONG_PTR DefaultPtr;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
} RESUTIL_PROP_ITEM_T;

typedef struct {
    WCHAR *Str1;
    DWORD KnownDw;
    DWORD RoDw;
} RESUTIL_PARAMS_T;

static void append_u32_buf(BYTE *buf, DWORD *pos, DWORD v)
{
    memcpy(buf + *pos, &v, 4);
    *pos += 4;
}

static void append_prop_buf(BYTE *buf, DWORD *pos, const WCHAR *name, DWORD fmt, const void *data, DWORD cb)
{
    DWORD nbytes = (DWORD)((wcslen(name) + 1) * sizeof(WCHAR));
    DWORD naligned = (nbytes + 3u) & ~3u;
    DWORD valigned = (cb + 3u) & ~3u;
    append_u32_buf(buf, pos, (0x0004u << 16) | 3u /* CLUSPROP_SYNTAX_NAME */);
    append_u32_buf(buf, pos, nbytes);
    memset(buf + *pos, 0, naligned);
    memcpy(buf + *pos, name, nbytes);
    *pos += naligned;
    append_u32_buf(buf, pos, (0x0001u << 16) | (fmt & 0xFFFFu));
    append_u32_buf(buf, pos, cb);
    memset(buf + *pos, 0, valigned);
    if (cb) memcpy(buf + *pos, data, cb);
    *pos += valigned;
    append_u32_buf(buf, pos, 0 /* CLUSPROP_SYNTAX_ENDMARK */);
}

static void test_h15n_25_resutils(void)
{
    HMODULE m = LoadLibraryA("resutils.dll");
    CHECK(m != NULL, "LoadLibrary(resutils.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *add_unk_t)(HKEY, const RESUTIL_PROP_ITEM_T *, void *, DWORD, DWORD *, DWORD *);
    typedef DWORD (WINAPI *set_tbl_ex_t)(HKEY, const RESUTIL_PROP_ITEM_T *, void *, BOOL, const void *, DWORD, BOOL, BYTE *);
    typedef DWORD (WINAPI *ver_tbl_t)(const RESUTIL_PROP_ITEM_T *, void *, BOOL, const void *, DWORD, BYTE *);
    typedef DWORD (WINAPI *find_dw_t)(const void *, DWORD, const WCHAR *, DWORD *);
    typedef DWORD (WINAPI *find_sz_t)(const void *, DWORD, const WCHAR *, WCHAR **);

    add_unk_t pAddUnk = (add_unk_t)(void *)GetProcAddress(m, "ResUtilAddUnknownProperties");
    set_tbl_ex_t pSetTblEx = (set_tbl_ex_t)(void *)GetProcAddress(m, "ResUtilSetPropertyTableEx");
    ver_tbl_t pVerTbl = (ver_tbl_t)(void *)GetProcAddress(m, "ResUtilVerifyPropertyTable");
    find_dw_t pFindDw = (find_dw_t)(void *)GetProcAddress(m, "ResUtilFindDwordProperty");
    find_sz_t pFindSz = (find_sz_t)(void *)GetProcAddress(m, "ResUtilFindSzProperty");
    CHECK(pAddUnk && pSetTblEx && pVerTbl && pFindDw && pFindSz, "resutils procs");
    if (!pAddUnk || !pSetTblEx || !pVerTbl || !pFindDw || !pFindSz) return;

    static WCHAR nmStr1[] = L"Str1";
    static WCHAR nmKnown[] = L"KnownDw";
    static WCHAR nmRo[] = L"RoDw";
    RESUTIL_PROP_ITEM_T tbl[4] = {
        { nmStr1, NULL, 3 /* SZ */, 0, 0, 0, 0, (DWORD)offsetof(RESUTIL_PARAMS_T, Str1) },
        { nmKnown, NULL, 2 /* DWORD */, 10, 1, 100, 0, (DWORD)offsetof(RESUTIL_PARAMS_T, KnownDw) },
        { nmRo, NULL, 2 /* DWORD */, 7, 0, 1000, 1 /* READ_ONLY */, (DWORD)offsetof(RESUTIL_PARAMS_T, RoDw) },
        { NULL, NULL, 0, 0, 0, 0, 0, 0 }
    };

    /* 25c: ResUtilVerifyPropertyTable must NOT mutate pOutParams or leak Str1 when later prop fails */
    BYTE plist_bad[512];
    DWORD pos = 0;
    append_u32_buf(plist_bad, &pos, 2);
    append_prop_buf(plist_bad, &pos, L"Str1", 3 /* SZ */, L"leaked_if_buggy", (DWORD)(16 * sizeof(WCHAR)));
    DWORD oob_val = 9999; /* > Maximum=100 */
    append_prop_buf(plist_bad, &pos, L"KnownDw", 2 /* DWORD */, &oob_val, sizeof(DWORD));

    RESUTIL_PARAMS_T params;
    params.Str1 = (WCHAR *)(uintptr_t)0x1234;
    params.KnownDw = 0x5555;
    params.RoDw = 0x6666;
    DWORD verr = pVerTbl(tbl, NULL, FALSE, plist_bad, pos, (BYTE *)&params);
    CHECK(verr == ERROR_INVALID_PARAMETER, "H15N-25c VerifyPropertyTable err=%lu", (unsigned long)verr);
    CHECK(params.Str1 == (WCHAR *)(uintptr_t)0x1234 && params.KnownDw == 0x5555,
          "H15N-25c pOutParams must remain untouched on validation failure (Str1=%p)", (void *)params.Str1);

    /* Registry key for 25a & 25b */
    HKEY hk = NULL;
    WCHAR subkey[96];
    swprintf(subkey, 96, L"Software\\TitaniaTestH15N25_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW H15N-25");
    if (hk) {
        DWORD vKnown = 42, vRo = 100;
        RegSetValueExW(hk, L"KnownDw", 0, REG_DWORD, (const BYTE *)&vKnown, sizeof(vKnown));
        RegSetValueExW(hk, L"RoDw", 0, REG_DWORD, (const BYTE *)&vRo, sizeof(vRo));
        RegSetValueExW(hk, L"ExtraUnk", 0, REG_SZ, (const BYTE *)L"hello_unk", (DWORD)(10 * sizeof(WCHAR)));

        /* 25a: ResUtilAddUnknownProperties must APPEND to existing CLUSPROP_LIST, preserving CustomKeep */
        BYTE out_list[1024];
        DWORD out_pos = 0;
        DWORD vKeep = 777;
        append_u32_buf(out_list, &out_pos, 1);
        append_prop_buf(out_list, &out_pos, L"CustomKeep", 2 /* DWORD */, &vKeep, sizeof(vKeep));
        DWORD cbRet = out_pos, cbReq = 0;
        DWORD aerr = pAddUnk(hk, tbl, out_list, sizeof(out_list), &cbRet, &cbReq);
        CHECK(aerr == ERROR_SUCCESS && cbRet > out_pos, "H15N-25a AddUnknownProperties err=%lu ret=%lu orig=%lu",
              (unsigned long)aerr, (unsigned long)cbRet, (unsigned long)out_pos);
        DWORD list_cnt = 0;
        memcpy(&list_cnt, out_list, sizeof(DWORD));
        CHECK(list_cnt == 2, "H15N-25a combined count=%lu (want 2: CustomKeep + ExtraUnk)", (unsigned long)list_cnt);
        DWORD got_keep = 0;
        CHECK(pFindDw(out_list, cbRet, L"CustomKeep", &got_keep) == ERROR_SUCCESS && got_keep == 777,
              "H15N-25a existing CustomKeep preserved (got=%lu)", (unsigned long)got_keep);
        WCHAR *got_unk = NULL;
        CHECK(pFindSz(out_list, cbRet, L"ExtraUnk", &got_unk) == ERROR_SUCCESS && got_unk && wcscmp(got_unk, L"hello_unk") == 0,
              "H15N-25a ExtraUnk appended");
        if (got_unk) LocalFree(got_unk);
        /* KnownDw from table must NOT have been added by AddUnknownProperties */
        DWORD dummy_dw = 0;
        CHECK(pFindDw(out_list, cbRet, L"KnownDw", &dummy_dw) == ERROR_FILE_NOT_FOUND,
              "H15N-25a KnownDw must not be added by AddUnknownProperties");

        /* 25a-2: Standalone two-call pattern with garbage initial [out] cbReq and cbRet=0 */
        DWORD cbRet2 = 0, cbReq2 = 0xDEADBEEFu;
        DWORD qerr = pAddUnk(hk, tbl, NULL, 0, &cbRet2, &cbReq2);
        CHECK(qerr == ERROR_MORE_DATA && cbRet2 == 0 && cbReq2 > sizeof(DWORD) && cbReq2 < 512,
              "H15N-25a two-call size query err=%lu ret=%lu req=%lu",
              (unsigned long)qerr, (unsigned long)cbRet2, (unsigned long)cbReq2);
        BYTE out_list2[512];
        /* Second call WITHOUT resetting cbReq2 (still >0) must succeed and fill only ExtraUnk */
        DWORD aerr2 = pAddUnk(hk, tbl, out_list2, cbReq2, &cbRet2, &cbReq2);
        CHECK(aerr2 == ERROR_SUCCESS && cbRet2 == cbReq2,
              "H15N-25a two-call fill err=%lu ret=%lu req=%lu",
              (unsigned long)aerr2, (unsigned long)cbRet2, (unsigned long)cbReq2);
        DWORD cnt2 = 0;
        memcpy(&cnt2, out_list2, sizeof(DWORD));
        CHECK(cnt2 == 1, "H15N-25a standalone unknown count=%lu (want 1)", (unsigned long)cnt2);
        WCHAR *got_unk2 = NULL;
        CHECK(pFindSz(out_list2, cbRet2, L"ExtraUnk", &got_unk2) == ERROR_SUCCESS && got_unk2 && wcscmp(got_unk2, L"hello_unk") == 0,
              "H15N-25a standalone ExtraUnk");
        if (got_unk2) LocalFree(got_unk2);

        /* 25b: ResUtilSetPropertyTableEx must reject READ_ONLY when bForceWrite=FALSE, allow when TRUE */
        BYTE plist_ro[256];
        DWORD rpos = 0;
        DWORD new_ro = 555;
        append_u32_buf(plist_ro, &rpos, 1);
        append_prop_buf(plist_ro, &rpos, L"RoDw", 2 /* DWORD */, &new_ro, sizeof(new_ro));

        DWORD serr_no = pSetTblEx(hk, tbl, NULL, FALSE, plist_ro, rpos, FALSE, NULL);
        CHECK(serr_no == ERROR_INVALID_PARAMETER, "H15N-25b READ_ONLY with bForceWrite=FALSE err=%lu (want 87)",
              (unsigned long)serr_no);
        DWORD reg_ro = 0, rcb = sizeof(reg_ro), rtype = 0;
        RegQueryValueExW(hk, L"RoDw", NULL, &rtype, (BYTE *)&reg_ro, &rcb);
        CHECK(reg_ro == 100, "H15N-25b RoDw untouched in registry (got=%lu)", (unsigned long)reg_ro);

        DWORD serr_yes = pSetTblEx(hk, tbl, NULL, FALSE, plist_ro, rpos, TRUE, NULL);
        CHECK(serr_yes == ERROR_SUCCESS, "H15N-25b READ_ONLY with bForceWrite=TRUE err=%lu", (unsigned long)serr_yes);
        rcb = sizeof(reg_ro);
        RegQueryValueExW(hk, L"RoDw", NULL, &rtype, (BYTE *)&reg_ro, &rcb);
        CHECK(reg_ro == 555, "H15N-25b RoDw updated with bForceWrite=TRUE (got=%lu)", (unsigned long)reg_ro);

        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
    }
}

/* ================================================================== H15N-26: hnetcfg */
typedef struct NatCbVtbl_ NatCbVtbl_;
typedef struct NatCbObj_ {
    const NatCbVtbl_ *lpVtbl;
    LONG refs;
    int throw_on_release;
    LONG released;
} NatCbObj_;

struct NatCbVtbl_ {
    HRESULT (WINAPI *QueryInterface)(NatCbObj_ *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(NatCbObj_ *);
    ULONG (WINAPI *Release)(NatCbObj_ *);
};

static HRESULT WINAPI nat_cb_qi(NatCbObj_ *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI nat_cb_addref(NatCbObj_ *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI nat_cb_release(NatCbObj_ *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    InterlockedIncrement(&self->released);
    if (self->throw_on_release) {
        RaiseException(0xE0001526u, 0, 0, NULL);
    }
    return r;
}
static const NatCbVtbl_ g_nat_cb_vtbl = { nat_cb_qi, nat_cb_addref, nat_cb_release };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, LCID, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *get_StaticPortMappingCollection)(void *, void **);
    HRESULT (WINAPI *get_DynamicPortMappingCollection)(void *, void **);
    HRESULT (WINAPI *get_NATEventManager)(void *, void **);
} IUPnPNAT_Vtbl_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, LCID, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *put_ExternalIPAddressCallback)(void *, void *);
    HRESULT (WINAPI *put_NumberOfEntriesCallback)(void *, void *);
} INATEventManager_Vtbl_;

typedef struct { const IUPnPNAT_Vtbl_ *lpVtbl; } IUPnPNAT_Obj_;
typedef struct { const INATEventManager_Vtbl_ *lpVtbl; } INATEventManager_Obj_;

static void release_nat_mgr_fn(void *arg)
{
    INATEventManager_Obj_ *mgr = (INATEventManager_Obj_ *)arg;
    mgr->lpVtbl->Release(mgr);
}

static void test_h15n_26_hnetcfg(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (!ole) return;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *coci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    coinit_t pCoInit = (coinit_t)(void *)GetProcAddress(ole, "CoInitializeEx");
    couninit_t pCoUninit = (couninit_t)(void *)GetProcAddress(ole, "CoUninitialize");
    coci_t pCoCI = (coci_t)(void *)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pCoInit && pCoUninit && pCoCI, "ole32 CoCreateInstance procs");
    if (!pCoInit || !pCoUninit || !pCoCI) return;

    static const GUID CLSID_UPnPNAT_ = { 0xae1e00aa, 0x3fd5, 0x403c, { 0x8a, 0x27, 0x2b, 0xbd, 0xc3, 0x0c, 0xd0, 0xe1 } };
    static const GUID IID_IUPnPNAT_  = { 0xb171c812, 0xcc76, 0x485a, { 0x94, 0xd8, 0xb6, 0xb3, 0xa2, 0x79, 0x4e, 0x99 } };

    pCoInit(NULL, 0);
    IUPnPNAT_Obj_ *nat = NULL;
    HRESULT hr = pCoCI(&CLSID_UPnPNAT_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IUPnPNAT_, (void **)&nat);
    CHECK(hr == S_OK && nat != NULL, "CoCreateInstance(CLSID_UPnPNAT) hr=0x%08lx", (unsigned long)hr);
    if (nat) {
        INATEventManager_Obj_ *mgr = NULL;
        hr = nat->lpVtbl->get_NATEventManager(nat, (void **)&mgr);
        CHECK(hr == S_OK && mgr != NULL, "get_NATEventManager hr=0x%08lx", (unsigned long)hr);
        if (mgr) {
            NatCbObj_ cb1 = { &g_nat_cb_vtbl, 1, 1 /* throw on release */, 0 };
            NatCbObj_ cb2 = { &g_nat_cb_vtbl, 1, 0, 0 };
            CHECK(mgr->lpVtbl->put_ExternalIPAddressCallback(mgr, &cb1) == S_OK, "put_ExternalIPAddressCallback");
            CHECK(mgr->lpVtbl->put_NumberOfEntriesCallback(mgr, &cb2) == S_OK, "put_NumberOfEntriesCallback");

            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_nat_mgr_fn, mgr, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001526u,
                  "H15N-26 SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
            CHECK(cb1.released == 1 && cb2.released == 1 && cb2.refs == 1,
                  "H15N-26 NATEventManager dtor must release cb2 on cb1 SEH unwind (cb1.rel=%ld cb2.rel=%ld cb2.refs=%ld)",
                  (long)cb1.released, (long)cb2.released, (long)cb2.refs);
        }
        nat->lpVtbl->Release(nat);
    }
    pCoUninit();
}

int main(void)
{
    test_h15n_1_2_adsldpc();
    test_h15n_3_7_ntdll_csr();
    test_h15n_5_6_24_kernelbase();
    test_h15n_8_wsdapi();
    test_h15n_9_winsqlite3();
    test_h15n_10_licensing();
    test_h15n_11_27_file();
    test_h15n_12_shortpath();
    test_h15n_23_ktm();
    test_h15n_25_resutils();
    test_h15n_26_hnetcfg();

    if (g_fail) {
        printf("TEST_H15N_A_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H15N_A_1440 OK\n");
    return 0;
}

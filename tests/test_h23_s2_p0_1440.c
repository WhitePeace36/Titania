/*
 * Bug Hunt 23 Slice 2 P0 + UI/WSI regression test (test_h23_s2_p0_1440):
 *   1. vulkan.cpp: utils_tramp / report_tramp wrap guest callbacks with AppCall (+ i386 vk32_arena UnwindUndo)
 *   2. user32_window.cpp: EnumWindows / EnumThreadWindows / EnumChildWindows use BoxVec (SEH unwind safe)
 *   3. gdiplus_brush.cpp: GdipSetPathGradientSurroundColorsWithCount snapshots *n once (zero TOCTOU re-reads)
 *   4. user32_msg.cpp: broadcast_send & send_async box HWND snapshot with BoxVec (SEH / longjmp unwind safe)
 *   5. gdi_text.cpp: EnumFontFamiliesExW/A box font snapshot with BoxVec + scope filter (SEH unwind safe)
 *   6. user32_input.cpp: LoadImageW BMP loader accepts >32768 px dimensions (keeping overflow checks)
 *   7. user32_ui_ext.cpp: RegisterUserApiHook accepts >4096-byte payloads and handles huge sizes fallibly
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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

static FARPROC gp(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, name) : NULL;
}

/* ============================================================================
 * 1. Vulkan debug callbacks (utils_tramp / report_tramp AppCall + vk32_arena)
 * ============================================================================ */
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef int32_t VkResult;
typedef int32_t VkStructureType;
typedef void *VkInstance;
typedef uint64_t VkDebugUtilsMessengerEXT;
typedef uint64_t VkDebugReportCallbackEXT;

#define VK_SUCCESS 0
#define VK_FALSE 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT 1000011000
#define VK_STRUCTURE_TYPE_DEBUG_UTILS_OBJECT_NAME_INFO_EXT 1000128000
#define VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CALLBACK_DATA_EXT 1000128003
#define VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT 1000128004

typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkFlags flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_;

typedef struct {
    VkStructureType sType;
    const void *pNext;
    int32_t objectType;
    uint64_t objectHandle;
    const char *pObjectName;
} VkDebugUtilsObjectNameInfoEXT_;

typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkFlags flags;
    const char *pMessageIdName;
    int32_t messageIdNumber;
    const char *pMessage;
    uint32_t queueLabelCount;
    const void *pQueueLabels;
    uint32_t cmdBufLabelCount;
    const void *pCmdBufLabels;
    uint32_t objectCount;
    const VkDebugUtilsObjectNameInfoEXT_ *pObjects;
} VkDebugUtilsMessengerCallbackDataEXT_;

typedef VkBool32 (WINAPI *PFN_vkDebugUtilsMessengerCallbackEXT_)(
    uint32_t sev, uint32_t types, const VkDebugUtilsMessengerCallbackDataEXT_ *data, void *user);

typedef struct {
    VkStructureType sType;
    const void *pNext;
    VkFlags flags;
    uint32_t messageSeverity;
    uint32_t messageType;
    PFN_vkDebugUtilsMessengerCallbackEXT_ pfnUserCallback;
    void *pUserData;
} VkDebugUtilsMessengerCreateInfoEXT_;

typedef VkBool32 (WINAPI *PFN_vkDebugReportCallbackEXT_)(
    uint32_t flags, int32_t objType, uint64_t obj, size_t loc, int32_t code,
    const char *layer, const char *msg, void *user);

typedef struct {
    VkStructureType sType;
    const void *pNext;
    uint32_t flags;
    PFN_vkDebugReportCallbackEXT_ pfnCallback;
    void *pUserData;
} VkDebugReportCallbackCreateInfoEXT_;

typedef struct {
    char extensionName[256];
    uint32_t specVersion;
} VkExtensionProperties_;

static volatile LONG g_vk_utils_hits = 0;
static volatile LONG g_vk_report_hits = 0;
static HANDLE g_vk_in_cb_ev = NULL;
static HANDLE g_vk_go_ev = NULL;

static VkBool32 WINAPI vk_utils_cb(uint32_t sev, uint32_t types, const VkDebugUtilsMessengerCallbackDataEXT_ *d, void *u)
{
    (void)sev; (void)types;
    if (!d || d->messageIdNumber != 0x2302) return VK_FALSE;
    CHECK(u == (void *)&g_vk_utils_hits, "vk_utils_cb user data mismatch");
    CHECK(d->objectCount == 64 && d->pObjects && d->pObjects[63].objectHandle == (0x100000000ull + 63ull),
          "vk_utils_cb objectCount=%u handle=%llx", d->objectCount,
          (unsigned long long)(d->pObjects ? d->pObjects[63].objectHandle : 0));
    /* Exercise nested Win32/NT calls inside the callback (verifies tt_sys_stack_cur step-down on x64). */
    OutputDebugStringA("h23_vk_utils_cb");
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc inside vk_utils_cb failed");
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    InterlockedIncrement(&g_vk_utils_hits);
    if (g_vk_in_cb_ev && g_vk_go_ev) {
        SetEvent(g_vk_in_cb_ev);
        WaitForSingleObject(g_vk_go_ev, 2000);
    }
    return VK_FALSE;
}

static VkBool32 WINAPI vk_report_cb(uint32_t flags, int32_t ot, uint64_t obj, size_t loc, int32_t code,
                                    const char *layer, const char *msg, void *u)
{
    (void)flags; (void)ot; (void)obj; (void)loc; (void)layer;
    if (code != 0x2303) return VK_FALSE;
    CHECK(u == (void *)&g_vk_report_hits && msg && strcmp(msg, "h23_report") == 0,
          "vk_report_cb mismatch msg=%s", msg ? msg : "(null)");
    OutputDebugStringA("h23_vk_report_cb");
    InterlockedIncrement(&g_vk_report_hits);
    return VK_FALSE;
}

struct suspend_arg { HANDLE target; volatile LONG ok; };
static DWORD WINAPI suspend_helper(void *p)
{
    struct suspend_arg *a = (struct suspend_arg *)p;
    if (WaitForSingleObject(g_vk_in_cb_ev, 2000) == WAIT_OBJECT_0) {
        DWORD sr = SuspendThread(a->target);
        if (sr != (DWORD)-1) {
            ResumeThread(a->target);
            InterlockedExchange(&a->ok, 1);
        }
        SetEvent(g_vk_go_ev);
    }
    return 0;
}

static void test_vulkan_debug_callbacks(void)
{
    typedef VkResult (WINAPI *enum_ext_t)(const char *, uint32_t *, VkExtensionProperties_ *);
    typedef VkResult (WINAPI *create_inst_t)(const VkInstanceCreateInfo_ *, const void *, VkInstance *);
    typedef void (WINAPI *destroy_inst_t)(VkInstance, const void *);
    typedef void *(WINAPI *gipa_t)(VkInstance, const char *);
    typedef VkResult (WINAPI *create_du_t)(VkInstance, const VkDebugUtilsMessengerCreateInfoEXT_ *, const void *, VkDebugUtilsMessengerEXT *);
    typedef void (WINAPI *destroy_du_t)(VkInstance, VkDebugUtilsMessengerEXT, const void *);
    typedef void (WINAPI *submit_du_t)(VkInstance, uint32_t, uint32_t, const VkDebugUtilsMessengerCallbackDataEXT_ *);
    typedef VkResult (WINAPI *create_dr_t)(VkInstance, const VkDebugReportCallbackCreateInfoEXT_ *, const void *, VkDebugReportCallbackEXT *);
    typedef void (WINAPI *destroy_dr_t)(VkInstance, VkDebugReportCallbackEXT, const void *);
    typedef void (WINAPI *msg_dr_t)(VkInstance, uint32_t, int32_t, uint64_t, size_t, int32_t, const char *, const char *);

    enum_ext_t pEnum = (enum_ext_t)gp("vulkan-1", "vkEnumerateInstanceExtensionProperties");
    create_inst_t pCreate = (create_inst_t)gp("vulkan-1", "vkCreateInstance");
    destroy_inst_t pDestroy = (destroy_inst_t)gp("vulkan-1", "vkDestroyInstance");
    gipa_t pGipa = (gipa_t)gp("vulkan-1", "vkGetInstanceProcAddr");
    if (!pEnum || !pCreate || !pDestroy || !pGipa) return;

    uint32_t n = 0;
    if (pEnum(NULL, &n, NULL) != VK_SUCCESS || !n) return;
    VkExtensionProperties_ *exts = (VkExtensionProperties_ *)calloc(n, sizeof *exts);
    if (!exts || pEnum(NULL, &n, exts) != VK_SUCCESS) { free(exts); return; }
    int has_du = 0, has_dr = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!strcmp(exts[i].extensionName, "VK_EXT_debug_utils")) has_du = 1;
        if (!strcmp(exts[i].extensionName, "VK_EXT_debug_report")) has_dr = 1;
    }
    free(exts);
    if (!has_du && !has_dr) return;

    const char *en[2];
    uint32_t en_n = 0;
    if (has_du) en[en_n++] = "VK_EXT_debug_utils";
    if (has_dr) en[en_n++] = "VK_EXT_debug_report";
    VkInstanceCreateInfo_ ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, en_n, en };
    VkInstance inst = NULL;
    if (pCreate(&ici, NULL, &inst) != VK_SUCCESS || !inst) return;

    if (has_du) {
        create_du_t pCreateDU = (create_du_t)pGipa(inst, "vkCreateDebugUtilsMessengerEXT");
        destroy_du_t pDestroyDU = (destroy_du_t)pGipa(inst, "vkDestroyDebugUtilsMessengerEXT");
        submit_du_t pSubmitDU = (submit_du_t)pGipa(inst, "vkSubmitDebugUtilsMessageEXT");
        if (pCreateDU && pDestroyDU && pSubmitDU) {
            VkDebugUtilsMessengerCreateInfoEXT_ ci = {
                VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0,
                0x1111, 0x7, vk_utils_cb, (void *)&g_vk_utils_hits
            };
            VkDebugUtilsMessengerEXT m = 0;
            CHECK(pCreateDU(inst, &ci, NULL, &m) == VK_SUCCESS && m != 0, "vkCreateDebugUtilsMessengerEXT failed");
            if (m) {
                /* 64 objects forces heap chunks in i386 vk32_arena (>1024 bytes). */
                VkDebugUtilsObjectNameInfoEXT_ objs[64];
                for (int i = 0; i < 64; i++) {
                    objs[i].sType = VK_STRUCTURE_TYPE_DEBUG_UTILS_OBJECT_NAME_INFO_EXT;
                    objs[i].pNext = NULL;
                    objs[i].objectType = 9;
                    objs[i].objectHandle = 0x100000000ull + (uint64_t)i;
                    objs[i].pObjectName = "obj_name_for_vk32_arena_chunk_test";
                }
                VkDebugUtilsMessengerCallbackDataEXT_ d = {
                    VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CALLBACK_DATA_EXT, NULL, 0,
                    "h23_id", 0x2302, "h23_msg", 0, NULL, 0, NULL, 64, objs
                };
                g_vk_in_cb_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                g_vk_go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE cur = NULL;
                DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                &cur, THREAD_SUSPEND_RESUME, FALSE, 0);
                struct suspend_arg sa = { cur, 0 };
                HANDLE th = CreateThread(NULL, 0, suspend_helper, &sa, 0, NULL);
                pSubmitDU(inst, 0x10, 0x1, &d);
                if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
                if (cur) CloseHandle(cur);
                CloseHandle(g_vk_in_cb_ev); g_vk_in_cb_ev = NULL;
                CloseHandle(g_vk_go_ev); g_vk_go_ev = NULL;
                CHECK(g_vk_utils_hits == 1, "vk_utils_cb hits=%ld (want 1)", g_vk_utils_hits);
                CHECK(sa.ok == 1, "SuspendThread during vk_utils_cb failed (tt_nosuspend leaked?)");
                pDestroyDU(inst, m, NULL);
            }
        }
    }
    if (has_dr) {
        create_dr_t pCreateDR = (create_dr_t)pGipa(inst, "vkCreateDebugReportCallbackEXT");
        destroy_dr_t pDestroyDR = (destroy_dr_t)pGipa(inst, "vkDestroyDebugReportCallbackEXT");
        msg_dr_t pMsgDR = (msg_dr_t)pGipa(inst, "vkDebugReportMessageEXT");
        if (pCreateDR && pDestroyDR && pMsgDR) {
            VkDebugReportCallbackCreateInfoEXT_ ci = {
                VK_STRUCTURE_TYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT, NULL, 0x1F,
                vk_report_cb, (void *)&g_vk_report_hits
            };
            VkDebugReportCallbackEXT cb = 0;
            CHECK(pCreateDR(inst, &ci, NULL, &cb) == VK_SUCCESS && cb != 0, "vkCreateDebugReportCallbackEXT failed");
            if (cb) {
                pMsgDR(inst, 1, 0, 0, 0, 0x2303, "h23_layer", "h23_report");
                CHECK(g_vk_report_hits >= 1, "vk_report_cb hits=%ld (want >= 1)", g_vk_report_hits);
                pDestroyDR(inst, cb, NULL);
            }
        }
    }
    pDestroy(inst, NULL);
}

/* ============================================================================
 * 2. EnumWindows / EnumThreadWindows / EnumChildWindows SEH unwind safety
 * ============================================================================ */
#define H23_EX_ENUM 0xE0230001u

static BOOL CALLBACK enum_throw_cb(HWND h, LPARAM lp)
{
    (void)h;
    int *seen = (int *)lp;
    (*seen)++;
    (void)GetCurrentThreadId();
    RaiseException(H23_EX_ENUM, 0, 0, NULL);
    return TRUE;
}

static void call_enum_windows(void *arg) { EnumWindows(enum_throw_cb, (LPARAM)arg); }
static void call_enum_thread(void *arg) { EnumThreadWindows(GetCurrentThreadId(), enum_throw_cb, (LPARAM)arg); }
struct child_enum_arg { HWND parent; int seen; };
static void call_enum_child(void *arg)
{
    struct child_enum_arg *a = (struct child_enum_arg *)arg;
    EnumChildWindows(a->parent, enum_throw_cb, (LPARAM)&a->seen);
}

static void *g_enum_seh_chain = NULL;
static BOOL CALLBACK enum_chain_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
#ifdef __i386__
    CHECK((void *)__readfsdword(0) == g_enum_seh_chain, "Enum*Windows altered i386 fs:0");
#endif
    return FALSE;
}

static void test_enum_windows_unwind(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_h23_enum_unwind";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, wc.lpszClassName, L"c", WS_CHILD | WS_VISIBLE,
                                 5, 5, 100, 100, parent, NULL, wc.hInstance, NULL);
    CHECK(parent && child, "CreateWindowExW failed");

    /* Win11 Enum*Windows must not push an i386 fs:0 SEH record across WNDENUMPROC */
#ifdef __i386__
    g_enum_seh_chain = (void *)__readfsdword(0);
#endif
    int c1 = 0, c2 = 0, c3 = 0;
    EnumWindows(enum_chain_cb, (LPARAM)&c1);
    EnumThreadWindows(GetCurrentThreadId(), enum_chain_cb, (LPARAM)&c2);
    EnumChildWindows(parent, enum_chain_cb, (LPARAM)&c3);
    CHECK(c1 == 1 && c2 == 1 && c3 == 1, "enum_chain_cb counts %d %d %d", c1, c2, c3);

    /* P0-2: SEH unwind across EnumWindows / EnumThreadWindows / EnumChildWindows (100 iterations each) */
    for (int i = 0; i < 100; i++) {
        int seen = 0;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_enum_windows, &seen, &n);
        if (!caught || n.code != H23_EX_ENUM || seen != 1) {
            CHECK(0, "EnumWindows SEH iter=%d caught=%d code=0x%lx seen=%d", i, caught, n.code, seen);
            break;
        }
    }
    for (int i = 0; i < 100; i++) {
        int seen = 0;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_enum_thread, &seen, &n);
        if (!caught || n.code != H23_EX_ENUM || seen != 1) {
            CHECK(0, "EnumThreadWindows SEH iter=%d caught=%d code=0x%lx seen=%d", i, caught, n.code, seen);
            break;
        }
    }
    for (int i = 0; i < 100; i++) {
        struct child_enum_arg ca = { parent, 0 };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_enum_child, &ca, &n);
        if (!caught || n.code != H23_EX_ENUM || ca.seen != 1) {
            CHECK(0, "EnumChildWindows SEH iter=%d caught=%d code=0x%lx seen=%d", i, caught, n.code, ca.seen);
            break;
        }
    }

    DestroyWindow(parent);
}

/* ============================================================================
 * 3. GdipSetPathGradientSurroundColorsWithCount single-read *n TOCTOU
 * ============================================================================ */
typedef struct { float X, Y; } GpPointF_;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;

static volatile LONG g_gp_stop = 0;
static volatile INT g_gp_cnt = 4;

static DWORD WINAPI gp_count_flipper(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_gp_stop, 0, 0)) {
        g_gp_cnt = 4;
        g_gp_cnt = 0x100000;
        g_gp_cnt = -1;
        g_gp_cnt = 4;
    }
    return 0;
}

static void test_gdiplus_surround_toctou(void)
{
    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_pg_t)(const GpPointF_ *, INT, INT, void **);
    typedef int (WINAPI *delete_br_t)(void *);
    typedef int (WINAPI *set_sc_t)(void *, const uint32_t *, INT *);
    typedef int (WINAPI *get_sc_t)(void *, uint32_t *, INT *);

    startup_t pStart = (startup_t)gp("gdiplus", "GdiplusStartup");
    shutdown_t pStop = (shutdown_t)gp("gdiplus", "GdiplusShutdown");
    create_pg_t pCreatePG = (create_pg_t)gp("gdiplus", "GdipCreatePathGradient");
    delete_br_t pDelBr = (delete_br_t)gp("gdiplus", "GdipDeleteBrush");
    set_sc_t pSetSC = (set_sc_t)gp("gdiplus", "GdipSetPathGradientSurroundColorsWithCount");
    get_sc_t pGetSC = (get_sc_t)gp("gdiplus", "GdipGetPathGradientSurroundColorsWithCount");
    CHECK(pStart && pStop && pCreatePG && pDelBr && pSetSC && pGetSC, "gdiplus exports missing");
    if (!pStart || !pStop || !pCreatePG || !pDelBr || !pSetSC || !pGetSC) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup failed");

    GpPointF_ pts[4] = { {0, 0}, {10, 0}, {10, 10}, {0, 10} };
    void *pg = NULL;
    CHECK(pCreatePG(pts, 4, 0, &pg) == 0 && pg != NULL, "GdipCreatePathGradient failed");
    if (pg) {
        /* 2 pages: 2nd page is PAGE_NOACCESS; place 4 ARGBs right against the guard boundary. */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        CHECK(pages != NULL && VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "guard page setup failed");
        uint32_t *edge = (uint32_t *)(pages + 4096 - 4 * sizeof(uint32_t));
        edge[0] = 0xFFFF0000u; edge[1] = 0xFF00FF00u; edge[2] = 0xFF0000FFu; edge[3] = 0xFFFFFFFFu;

        /* Valid distinct colors */
        INT n = 4;
        CHECK(pSetSC(pg, edge, &n) == 0, "SetSurround distinct failed");
        uint32_t out[4] = { 0 };
        INT gn = 4;
        CHECK(pGetSC(pg, out, &gn) == 0 && gn == 4 && out[2] == 0xFF0000FFu, "GetSurround distinct mismatch");

        /* Valid identical colors -> compressed to 1 */
        uint32_t same[4] = { 0xFF112233u, 0xFF112233u, 0xFF112233u, 0xFF112233u };
        n = 4;
        CHECK(pSetSC(pg, same, &n) == 0, "SetSurround identical failed");
        gn = 4;
        CHECK(pGetSC(pg, out, &gn) == 0 && gn == 1 && out[0] == 0xFF112233u && out[3] == 0xFF112233u,
              "GetSurround identical gn=%d out0=%x", gn, out[0]);

        /* Invalid counts / pointers */
        INT bad0 = 0, badm = -1, bad5 = 5;
        CHECK(pSetSC(pg, edge, &bad0) == 2, "SetSurround n=0 should fail InvalidParameter");
        CHECK(pSetSC(pg, edge, &badm) == 2, "SetSurround n=-1 should fail InvalidParameter");
        CHECK(pSetSC(pg, edge, &bad5) == 2, "SetSurround n=5 should fail InvalidParameter");
        CHECK(pSetSC(pg, edge, NULL) == 2, "SetSurround n=NULL should fail");
        CHECK(pSetSC(pg, edge, (INT *)(pages + 4096)) == 2, "SetSurround n=NOACCESS should fail");
        n = 4;
        CHECK(pSetSC(pg, (const uint32_t *)(pages + 4096 - 8), &n) == 2, "SetSurround c crossing NOACCESS should fail");

        /* Race *n concurrently between 4, 0x100000, and -1 against the PAGE_NOACCESS boundary */
        InterlockedExchange(&g_gp_stop, 0);
        g_gp_cnt = 4;
        HANDLE th = CreateThread(NULL, 0, gp_count_flipper, NULL, 0, NULL);
        DWORD end = GetTickCount() + 80;
        int ok_cnt = 0, bad_st = 0;
        while ((LONG)(GetTickCount() - end) < 0) {
            for (int k = 0; k < 200; k++) {
                int st = pSetSC(pg, edge, (INT *)&g_gp_cnt);
                if (st == 0) ok_cnt++;
                else if (st != 2) bad_st++;
            }
        }
        InterlockedExchange(&g_gp_stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(bad_st == 0, "SetSurround TOCTOU returned unexpected status count=%d", bad_st);
        CHECK(ok_cnt > 0, "SetSurround TOCTOU never observed valid count");

        VirtualFree(pages, 0, MEM_RELEASE);
        pDelBr(pg);
    }
    pStop(tok);
}

/* ============================================================================
 * 4. broadcast_send & send_async SEH / longjmp unwind safety
 * ============================================================================ */
#define H23_EX_BCAST 0xE0230002u
static UINT g_bcast_msg = 0;
static int g_bcast_mode = 0; /* 1 = RaiseException, 2 = longjmp */
static jmp_buf g_bcast_jb;

static LRESULT CALLBACK bcast_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_bcast_msg) {
        if (g_bcast_mode == 1) RaiseException(H23_EX_BCAST, 0, 0, NULL);
        if (g_bcast_mode == 2) longjmp(g_bcast_jb, 1);
    }
    return DefWindowProcW(h, m, w, l);
}

static void call_bcast_send(void *arg)
{
    (void)arg;
    SendMessageW(HWND_BROADCAST, g_bcast_msg, 0, 0);
}

static void test_broadcast_unwind(void)
{
    g_bcast_msg = RegisterWindowMessageW(L"tt_h23_s2_bcast_unwind_msg");
    CHECK(g_bcast_msg >= 0xC000u, "RegisterWindowMessageW failed: %u", g_bcast_msg);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = bcast_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_h23_bcast_cls";
    RegisterClassW(&wc);

    HWND h1 = CreateWindowExW(0, wc.lpszClassName, L"b1", WS_POPUP, 0, 0, 20, 20, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExW(0, wc.lpszClassName, L"b2", WS_POPUP, 0, 0, 20, 20, NULL, NULL, wc.hInstance, NULL);
    CHECK(h1 && h2, "bcast windows create failed");

    /* SEH unwind through broadcast_send (SendMessageW(HWND_BROADCAST, ...)) */
    g_bcast_mode = 1;
    for (int i = 0; i < 60; i++) {
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_bcast_send, NULL, &n);
        if (!caught || n.code != H23_EX_BCAST) {
            CHECK(0, "broadcast_send SEH iter=%d caught=%d code=0x%lx", i, caught, n.code);
            break;
        }
    }

    /* longjmp unwind through send_async (SendNotifyMessageW(HWND_BROADCAST, ...)) */
    g_bcast_mode = 2;
    for (int i = 0; i < 60; i++) {
        volatile int jumped = 0;
        if (!setjmp(g_bcast_jb)) {
            SendNotifyMessageW(HWND_BROADCAST, g_bcast_msg, 0, 0);
        } else {
            jumped = 1;
        }
        if (!jumped) {
            CHECK(0, "send_async broadcast longjmp iter=%d did not jump", i);
            break;
        }
    }
    g_bcast_mode = 0;
    DestroyWindow(h1);
    DestroyWindow(h2);
}

/* ============================================================================
 * 5. EnumFontFamiliesExW / EnumFontFamiliesExA SEH unwind safety
 * ============================================================================ */
#define H23_EX_FONT 0xE0230003u

static int CALLBACK font_throw_w(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    RaiseException(H23_EX_FONT, 0, 0, NULL);
    return 1;
}

static int CALLBACK font_throw_a(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    RaiseException(H23_EX_FONT, 0, 0, NULL);
    return 1;
}

struct font_arg { HDC dc; int seen; int filtered; };
static void call_enum_fonts_w(void *p)
{
    struct font_arg *a = (struct font_arg *)p;
    LOGFONTW lf = { 0 };
    lf.lfCharSet = DEFAULT_CHARSET;
    if (a->filtered) lstrcpyW(lf.lfFaceName, L"Arial");
    EnumFontFamiliesExW(a->dc, &lf, font_throw_w, (LPARAM)&a->seen, 0);
}
static void call_enum_fonts_a(void *p)
{
    struct font_arg *a = (struct font_arg *)p;
    LOGFONTA lf = { 0 };
    lf.lfCharSet = DEFAULT_CHARSET;
    if (a->filtered) lstrcpyA(lf.lfFaceName, "Arial");
    EnumFontFamiliesExA(a->dc, &lf, font_throw_a, (LPARAM)&a->seen, 0);
}

static void test_enum_fonts_unwind(void)
{
    HDC dc = GetDC(NULL);
    CHECK(dc != NULL, "GetDC(NULL) failed");
    if (!dc) return;

    for (int f = 0; f < 2; f++) {
        for (int i = 0; i < 10; i++) {
            struct font_arg aw = { dc, 0, f };
            struct seh_node nw = { 0, 0 };
            int cw = seh_call(call_enum_fonts_w, &aw, &nw);
            if (!cw || nw.code != H23_EX_FONT || aw.seen != 1) {
                CHECK(0, "EnumFontFamiliesExW SEH f=%d i=%d caught=%d code=0x%lx seen=%d", f, i, cw, nw.code, aw.seen);
                break;
            }
            struct font_arg aa = { dc, 0, f };
            struct seh_node na = { 0, 0 };
            int ca = seh_call(call_enum_fonts_a, &aa, &na);
            if (!ca || na.code != H23_EX_FONT || aa.seen != 1) {
                CHECK(0, "EnumFontFamiliesExA SEH f=%d i=%d caught=%d code=0x%lx seen=%d", f, i, ca, na.code, aa.seen);
                break;
            }
        }
    }
    ReleaseDC(NULL, dc);
}

/* ============================================================================
 * 6 & 7. Uncapped BMP loader (>32768 px) & RegisterUserApiHook (>4096 bytes)
 * ============================================================================ */
static BOOL write_1bpp_bmp(const WCHAR *path, LONG w, LONG h, DWORD file_pixel_bytes)
{
    BYTE hdr[14 + 40 + 8];
    memset(hdr, 0, sizeof hdr);
    DWORD off = sizeof hdr;
    DWORD fsize = off + file_pixel_bytes;
    hdr[0] = 'B'; hdr[1] = 'M';
    memcpy(hdr + 2, &fsize, 4);
    memcpy(hdr + 10, &off, 4);
    DWORD biSize = 40;
    WORD planes = 1, bpp = 1;
    DWORD used = 2;
    memcpy(hdr + 14 + 0, &biSize, 4);
    memcpy(hdr + 14 + 4, &w, 4);
    memcpy(hdr + 14 + 8, &h, 4);
    memcpy(hdr + 14 + 12, &planes, 2);
    memcpy(hdr + 14 + 14, &bpp, 2);
    memcpy(hdr + 14 + 32, &used, 4);
    /* palette[1] = white */
    hdr[14 + 40 + 4] = 0xFF; hdr[14 + 40 + 5] = 0xFF; hdr[14 + 40 + 6] = 0xFF;

    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    if (ok && file_pixel_bytes) {
        BYTE *px = (BYTE *)calloc(1, file_pixel_bytes);
        if (!px) ok = FALSE;
        else {
            px[0] = 0xAA;
            ok = WriteFile(f, px, file_pixel_bytes, &wr, NULL) && wr == file_pixel_bytes;
            free(px);
        }
    }
    CloseHandle(f);
    return ok;
}

static void test_uncapped_bmp_and_apihook(void)
{
    WCHAR tmp[MAX_PATH], p_wide[MAX_PATH], p_tall[MAX_PATH], p_ovf[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    _snwprintf(p_wide, MAX_PATH, L"%ls\\h23_wide_%lu.bmp", tmp, GetCurrentProcessId());
    _snwprintf(p_tall, MAX_PATH, L"%ls\\h23_tall_%lu.bmp", tmp, GetCurrentProcessId());
    _snwprintf(p_ovf, MAX_PATH, L"%ls\\h23_ovf_%lu.bmp", tmp, GetCurrentProcessId());

    /* 33000 x 1 1-bpp BMP: stride = ((33000+31)/32)*4 = 4128 bytes */
    DWORD wide_bytes = ((33000u + 31u) / 32u) * 4u;
    CHECK(write_1bpp_bmp(p_wide, 33000, 1, wide_bytes), "write wide bmp failed");
    HBITMAP hb_w = (HBITMAP)LoadImageW(NULL, p_wide, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    BITMAP bm = { 0 };
    CHECK(hb_w != NULL && GetObjectW(hb_w, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 33000 && bm.bmHeight == 1,
          "LoadImageW 33000x1 failed hb=%p (%ldx%ld)", (void *)hb_w, bm.bmWidth, bm.bmHeight);
    if (hb_w) DeleteObject(hb_w);

    /* 1 x 33000 1-bpp BMP: stride = 4, total = 132000 bytes */
    CHECK(write_1bpp_bmp(p_tall, 1, 33000, 4u * 33000u), "write tall bmp failed");
    HBITMAP hb_t = (HBITMAP)LoadImageW(NULL, p_tall, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    memset(&bm, 0, sizeof bm);
    CHECK(hb_t != NULL && GetObjectW(hb_t, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 1 && bm.bmHeight == 33000,
          "LoadImageW 1x33000 failed hb=%p (%ldx%ld)", (void *)hb_t, bm.bmWidth, bm.bmHeight);
    if (hb_t) DeleteObject(hb_t);

    /* Truncated/overflowing BMP must still be rejected cleanly */
    CHECK(write_1bpp_bmp(p_ovf, 0x7FFFFFFF, 100, 64), "write ovf bmp failed");
    HBITMAP hb_o = (HBITMAP)LoadImageW(NULL, p_ovf, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    CHECK(hb_o == NULL, "LoadImageW truncated huge BMP unexpectedly succeeded");
    if (hb_o) DeleteObject(hb_o);

    DeleteFileW(p_wide);
    DeleteFileW(p_tall);
    DeleteFileW(p_ovf);

    /* RegisterUserApiHook > 4096 bytes + huge/impossible size fallible rejection */
    typedef BOOL (WINAPI *reg_uah_t)(const void *);
    typedef void (WINAPI *unreg_uah_t)(void);
    reg_uah_t pReg = (reg_uah_t)gp("user32", "RegisterUserApiHook");
    unreg_uah_t pUnreg = (unreg_uah_t)gp("user32", "UnregisterUserApiHook");
    CHECK(pReg != NULL && pUnreg != NULL, "RegisterUserApiHook/UnregisterUserApiHook missing");
    if (pReg && pUnreg) {
        BYTE *buf = (BYTE *)calloc(1, 8192);
        CHECK(buf != NULL, "calloc 8192 failed");
        if (buf) {
            DWORD sz = 8192;
            memcpy(buf, &sz, sizeof sz);
            buf[8191] = 0x5A;
            CHECK(pReg(buf) == TRUE, "RegisterUserApiHook(8192) failed");
            pUnreg();

            /* Size < sizeof(DWORD) rejected */
            DWORD small_sz = 2;
            memcpy(buf, &small_sz, sizeof small_sz);
            CHECK(pReg(buf) == FALSE, "RegisterUserApiHook(2) should fail");

            /* Huge unreadable size rejected cleanly without abort */
            DWORD huge_sz = 0x7FFFFFFFu;
            memcpy(buf, &huge_sz, sizeof huge_sz);
            CHECK(pReg(buf) == FALSE, "RegisterUserApiHook(0x7FFFFFFF) should fail");
            free(buf);
        }
    }
}

int main(void)
{
    test_vulkan_debug_callbacks();
    test_enum_windows_unwind();
    test_gdiplus_surround_toctou();
    test_broadcast_unwind();
    test_enum_fonts_unwind();
    test_uncapped_bmp_and_apihook();
    if (g_fails) {
        fprintf(stderr, "TEST_H23_S2_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_S2_P0_1440 OK\n");
    return 0;
}

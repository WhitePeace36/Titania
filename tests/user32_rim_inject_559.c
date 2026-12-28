/*
 * user32_rim_inject_559.c: Wave U32-2 (Topic 559) comprehensive test covering all 52 exports:
 *   - 23 RIM* Raw Input Manager exports (including #2662 RIMRegisterForInputEx, #2663 RIMOnAsyncPnpWorkNotification)
 *   - 11 Synthetic Input Injection exports (HID, Device, Pointer, Keyboard, Mouse, FeatureReport)
 *   - 18 Delegated Input / Handwriting / Inertia / InputSpace / MIT / Cursor / DManip exports
 *     (including #2505, #2551, #2695, #2800, #2801, #2802)
 *   - Real RIM + Injection round-trips, feature report IOCTL round-trip, PAGE_NOACCESS probes,
 *     and i386 ESP drift checks across all 52 stdcall exports.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG TEST_NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TEST_UNICODE_STRING;

typedef struct {
    union {
        TEST_NTSTATUS Status;
        void *Pointer;
    };
    ULONG_PTR Information;
} TEST_IO_STATUS_BLOCK;

typedef struct {
    ULONG DescriptorSize;
    BOOLEAN Polled;
    BYTE Reserved1[1];
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
} TEST_HID_COLL_INFO;

typedef struct {
    DWORD dwDeviceType;
    DWORD dwFlags;
    USHORT usUsagePage;
    USHORT usUsage;
    USHORT wVendorId;
    USHORT wProductId;
    USHORT wVersionNumber;
    USHORT wReserved;
    RECT rcPhysical;
} TEST_RIM_DEV_PROPS;

typedef struct {
    USHORT usUsagePage;
    USHORT usUsage;
    USHORT wVendorId;
    USHORT wProductId;
    USHORT wVersionNumber;
    USHORT wFlags;
    DWORD cbReportDescriptor;
} TEST_GENERIC_HID_INFO;

typedef struct {
    DWORD dwPropertyId;
    DWORD dwValue;
} TEST_EXT_PTR_PROP;

typedef struct {
    DWORD dwFlags;
    DWORD dwReserved;
} TEST_SINK_HINTS;

typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    INT32 InputData;
    DWORD dwKeyStates;
    UINT64 PerformanceCount;
    DWORD ButtonChangeType;
} TEST_POINTER_INFO;

typedef struct {
    TEST_POINTER_INFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TEST_POINTER_TOUCH_INFO;

typedef struct {
    DWORD type;
    DWORD pad_;
    TEST_POINTER_TOUCH_INFO touchInfo;
} TEST_POINTER_TYPE_INFO;

static void *find_eat_export(HMODULE mod, const char *target_name, WORD *out_ord)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, target_name) == 0) {
            WORD ord_idx = ords[i];
            if (out_ord) *out_ord = (WORD)(ed->Base + ord_idx);
            return (void *)(base + funcs[ord_idx]);
        }
    }
    return NULL;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

#ifdef __i386__
static uint32_t read_esp(void)
{
    uint32_t sp;
    __asm__ volatile("movl %%esp, %0" : "=r"(sp));
    return sp;
}
#endif

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll)");
    if (!u32) return 1;

    /* 1. Verify all 52 exports resolve via GetProcAddress and match PE EAT */
#define LOAD(ret, name, args) \
    typedef ret (WINAPI *pfn_##name) args; \
    pfn_##name fn_##name = (pfn_##name)(void *)GetProcAddress(u32, #name); \
    void *eat_##name = find_eat_export(u32, #name, NULL); \
    CHECK(fn_##name != NULL && (void *)fn_##name == eat_##name, \
          "export %s GPA=%p EAT=%p", #name, (void *)fn_##name, eat_##name)

    /* Group 1: 23 RIM* */
    LOAD(TEST_NTSTATUS, RIMAddInputObserver, (void *, DWORD, HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE *));
    LOAD(TEST_NTSTATUS, RIMAreSiblingDevices, (HANDLE, HANDLE, BOOL *));
    LOAD(TEST_NTSTATUS, RIMDeviceIoControl, (HANDLE, HANDLE, DWORD, const void *, DWORD, void *, DWORD, DWORD *, DWORD));
    LOAD(TEST_NTSTATUS, RIMFreeInputBuffer, (HANDLE, void *));
    LOAD(TEST_NTSTATUS, RIMGetDevicePreparsedData, (HANDLE, HANDLE, void *, DWORD *));
    LOAD(TEST_NTSTATUS, RIMGetDevicePreparsedDataLockfree, (HANDLE, void *, DWORD *));
    LOAD(TEST_NTSTATUS, RIMGetDeviceProperties, (HANDLE, HANDLE, void *));
    LOAD(TEST_NTSTATUS, RIMGetDevicePropertiesLockfree, (HANDLE, void *));
    LOAD(TEST_NTSTATUS, RIMGetPhysicalDeviceRect, (HANDLE, HANDLE, RECT *));
    LOAD(TEST_NTSTATUS, RIMGetSourceProcessId, (HANDLE, HANDLE, DWORD *));
    LOAD(TEST_NTSTATUS, RIMObserveNextInput, (HANDLE));
    LOAD(TEST_NTSTATUS, RIMOnAsyncPnpWorkNotification, (HANDLE));
    LOAD(TEST_NTSTATUS, RIMOnPnpNotification, (HANDLE));
    LOAD(TEST_NTSTATUS, RIMOnTimerNotification, (HANDLE, DWORD));
    LOAD(TEST_NTSTATUS, RIMQueryDevicePath, (HANDLE, TEST_UNICODE_STRING *));
    LOAD(TEST_NTSTATUS, RIMReadInput, (HANDLE, HANDLE, void *, DWORD, DWORD, DWORD *, void *));
    LOAD(TEST_NTSTATUS, RIMRegisterForInput, (DWORD, const TEST_UNICODE_STRING *, DWORD, DWORD, HANDLE, void *, void *, DWORD, DWORD, HANDLE *));
    LOAD(TEST_NTSTATUS, RIMRegisterForInputEx, (DWORD, const TEST_UNICODE_STRING *, DWORD, DWORD, HANDLE, void *, void *, DWORD, DWORD, DWORD, HANDLE *));
    LOAD(TEST_NTSTATUS, RIMRemoveInputObserver, (HANDLE));
    LOAD(TEST_NTSTATUS, RIMSetExtendedDeviceProperty, (HANDLE, const void *, DWORD));
    LOAD(TEST_NTSTATUS, RIMSetTestModeStatus, (BOOL));
    LOAD(TEST_NTSTATUS, RIMUnregisterForInput, (HANDLE));
    LOAD(TEST_NTSTATUS, RIMUpdateInputObserverRegistration, (HANDLE, DWORD, void *, DWORD));

    /* Group 2: 11 Input Injection */
    LOAD(BOOL, InitializeGenericHidInjection, (const void *, HANDLE *));
    LOAD(BOOL, InitializeInputDeviceInjection, (USHORT, USHORT, const void *, DWORD, HMONITOR, DWORD, HANDLE *));
    LOAD(BOOL, InitializePointerDeviceInjection, (DWORD, ULONG, HMONITOR, DWORD, HANDLE *));
    LOAD(BOOL, InitializePointerDeviceInjectionEx, (DWORD, ULONG, HMONITOR, DWORD, DWORD, HANDLE *));
    LOAD(BOOL, InjectDeviceInput, (HANDLE, const void *, DWORD));
    LOAD(BOOL, InjectGenericHidInput, (HANDLE, const void *, DWORD));
    LOAD(BOOL, InjectKeyboardInput, (const void *, UINT32));
    LOAD(BOOL, InjectMouseInput, (const void *, UINT32));
    LOAD(BOOL, InjectPointerInput, (HANDLE, const void *, UINT32));
    LOAD(BOOL, RemoveInjectionDevice, (HANDLE));
    LOAD(BOOL, SetFeatureReportResponse, (HANDLE, const void *, DWORD));

    /* Group 3: 18 Delegated / Handwriting / Inertia / InputSpace / MIT / Cursor / DManip */
    LOAD(BOOL, GetExtendedPointerDeviceProperty, (HANDLE, void *));
    LOAD(BOOL, GetInputLocaleInfo, (HKL, WCHAR *));
    LOAD(BOOL, HandleDelegatedInput, (HANDLE, DWORD));
    LOAD(BOOL, InitDManipHook, (void));
    LOAD(BOOL, InputSpaceRegionFromPoint, (LONG, LONG, DWORD, DWORD, RECT *));
    LOAD(HANDLE, MITGetCursorUpdateHandle, (void));
    LOAD(BOOL, MITSetLastInputRecipient, (HWND));
    LOAD(BOOL, RegisterDManipHook, (void));
    LOAD(BOOL, ReportInertia, (HWND, UINT32, DWORD, const void *, DWORD));
    LOAD(BOOL, ReportPointerDeviceInertia, (HANDLE, UINT32, DWORD, const void *, DWORD));
    LOAD(BOOL, SetCursorContents, (HCURSOR, HCURSOR));
    LOAD(BOOL, SetPointerDeviceInputSpace, (HANDLE, DWORD, DWORD));
    LOAD(BOOL, SetThreadInputBlocked, (DWORD, BOOL));
    LOAD(BOOL, ShellHandwritingDelegateInput, (HWND, DWORD, DWORD));
    LOAD(BOOL, ShellHandwritingHandleDelegatedInput, (HWND, const void *));
    LOAD(BOOL, ShellHandwritingUndelegateInput, (HWND, DWORD));
    LOAD(BOOL, ShowSystemCursor, (BOOL));
    LOAD(BOOL, UpdateWindowInputSinkHints, (HWND, const void *));

    /* 2. Verify explicit numbered ordinals match GetProcAddress(MAKEINTRESOURCEA(ord)) */
    struct { WORD ord; const char *name; void *expected; } ord_checks[] = {
        { 2505, "HandleDelegatedInput", (void *)fn_HandleDelegatedInput },
        { 2551, "ReportInertia", (void *)fn_ReportInertia },
        { 2662, "RIMRegisterForInputEx", (void *)fn_RIMRegisterForInputEx },
        { 2663, "RIMOnAsyncPnpWorkNotification", (void *)fn_RIMOnAsyncPnpWorkNotification },
        { 2695, "ReportPointerDeviceInertia", (void *)fn_ReportPointerDeviceInertia },
        { 2800, "ShellHandwritingDelegateInput", (void *)fn_ShellHandwritingDelegateInput },
        { 2801, "ShellHandwritingUndelegateInput", (void *)fn_ShellHandwritingUndelegateInput },
        { 2802, "ShellHandwritingHandleDelegatedInput", (void *)fn_ShellHandwritingHandleDelegatedInput },
    };
    for (size_t i = 0; i < sizeof(ord_checks) / sizeof(ord_checks[0]); i++) {
        WORD eat_ord = 0;
        void *eat_fn = find_eat_export(u32, ord_checks[i].name, &eat_ord);
        void *by_ord = (void *)GetProcAddress(u32, MAKEINTRESOURCEA(ord_checks[i].ord));
        CHECK(eat_ord == ord_checks[i].ord, "%s EAT ord=%u expected=%u",
              ord_checks[i].name, (unsigned)eat_ord, (unsigned)ord_checks[i].ord);
        CHECK(by_ord == ord_checks[i].expected && eat_fn == ord_checks[i].expected,
              "%s ord #%u GPA=%p expected=%p", ord_checks[i].name, (unsigned)ord_checks[i].ord,
              by_ord, ord_checks[i].expected);
    }

    /* Allocate a PAGE_NOACCESS guard page for probe checks */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc(PAGE_NOACCESS)");

    /* Create a test window */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"U32RimInjectTest559";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"U32-2 Test", WS_OVERLAPPEDWINDOW,
                                10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

#ifdef __i386__
    uint32_t esp_before = read_esp();
#endif

    /* 3. RIM Registration, Notifications, Device Queries & Observer lifecycle */
    HANDLE pnp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hRim = NULL, hRimEx = NULL;
    WCHAR filter_str[] = L"HID";
    TEST_UNICODE_STRING us_filter = { (USHORT)(3 * sizeof(WCHAR)), (USHORT)(4 * sizeof(WCHAR)), filter_str };

    TEST_NTSTATUS st = fn_RIMRegisterForInput(0xFFu, &us_filter, 0, 0, pnp_ev, NULL, NULL, 0, 0, &hRim);
    CHECK(st == 0 && hRim != NULL, "RIMRegisterForInput st=%#lx h=%p", (long)st, hRim);

    st = fn_RIMRegisterForInputEx(0xFFu, NULL, 0, 0, pnp_ev, NULL, NULL, 0, 1u, 0, &hRimEx);
    CHECK(st == 0 && hRimEx != NULL && hRimEx != hRim, "RIMRegisterForInputEx st=%#lx h=%p", (long)st, hRimEx);

    /* PnP & timer notifications */
    ResetEvent(pnp_ev);
    st = fn_RIMOnPnpNotification(hRim);
    CHECK(st == 0 && WaitForSingleObject(pnp_ev, 0) == WAIT_OBJECT_0, "RIMOnPnpNotification");
    ResetEvent(pnp_ev);
    st = fn_RIMOnAsyncPnpWorkNotification(hRimEx);
    CHECK(st == 0 && WaitForSingleObject(pnp_ev, 0) == WAIT_OBJECT_0, "RIMOnAsyncPnpWorkNotification");
    st = fn_RIMOnTimerNotification(hRim, 42u);
    CHECK(st == 0, "RIMOnTimerNotification");

    /* Device queries on mouse (HANDLE)1 & keyboard (HANDLE)2 */
    BOOL sib = FALSE;
    st = fn_RIMAreSiblingDevices((HANDLE)(uintptr_t)1, (HANDLE)(uintptr_t)1, &sib);
    CHECK(st == 0 && sib == TRUE, "RIMAreSiblingDevices(mouse,mouse)=%d", (int)sib);
    sib = TRUE;
    st = fn_RIMAreSiblingDevices((HANDLE)(uintptr_t)1, (HANDLE)(uintptr_t)2, &sib);
    CHECK(st == 0 && sib == FALSE, "RIMAreSiblingDevices(mouse,kbd)=%d", (int)sib);

    DWORD prep_sz = 0;
    st = fn_RIMGetDevicePreparsedData(hRim, (HANDLE)(uintptr_t)1, NULL, &prep_sz);
    CHECK(st == 0 && prep_sz >= 16u, "RIMGetDevicePreparsedData size=%lu", (unsigned long)prep_sz);
    BYTE prep_buf[128] = { 0 };
    DWORD prep_cap = sizeof(prep_buf);
    st = fn_RIMGetDevicePreparsedData(hRim, (HANDLE)(uintptr_t)1, prep_buf, &prep_cap);
    CHECK(st == 0 && prep_cap == prep_sz && memcmp(prep_buf, "HidP KDR", 8) == 0, "RIMGetDevicePreparsedData read");

    DWORD prep_lf_sz = sizeof(prep_buf);
    memset(prep_buf, 0, sizeof(prep_buf));
    st = fn_RIMGetDevicePreparsedDataLockfree((HANDLE)(uintptr_t)2, prep_buf, &prep_lf_sz);
    CHECK(st == 0 && prep_lf_sz >= 16u && memcmp(prep_buf, "HidP KDR", 8) == 0, "RIMGetDevicePreparsedDataLockfree");

    TEST_RIM_DEV_PROPS dprops = { 0 }, dprops_lf = { 0 };
    st = fn_RIMGetDeviceProperties(hRim, (HANDLE)(uintptr_t)1, &dprops);
    CHECK(st == 0 && dprops.dwDeviceType == 0 && dprops.usUsagePage == 1 && dprops.usUsage == 2,
          "RIMGetDeviceProperties mouse type=%lu up=%u u=%u",
          (unsigned long)dprops.dwDeviceType, (unsigned)dprops.usUsagePage, (unsigned)dprops.usUsage);
    st = fn_RIMGetDevicePropertiesLockfree((HANDLE)(uintptr_t)2, &dprops_lf);
    CHECK(st == 0 && dprops_lf.dwDeviceType == 1 && dprops_lf.usUsage == 6,
          "RIMGetDevicePropertiesLockfree kbd");

    RECT phys_rc = { 0 };
    st = fn_RIMGetPhysicalDeviceRect(hRim, (HANDLE)(uintptr_t)1, &phys_rc);
    CHECK(st == 0 && phys_rc.right > phys_rc.left && phys_rc.bottom > phys_rc.top, "RIMGetPhysicalDeviceRect");

    DWORD src_pid = 0;
    st = fn_RIMGetSourceProcessId(hRim, (HANDLE)(uintptr_t)1, &src_pid);
    CHECK(st == 0 && src_pid == GetCurrentProcessId(), "RIMGetSourceProcessId=%lu", (unsigned long)src_pid);

    WCHAR path_buf[256] = { 0 };
    TEST_UNICODE_STRING path_us = { 0, 4, path_buf };
    st = fn_RIMQueryDevicePath((HANDLE)(uintptr_t)1, &path_us);
    CHECK(st == (TEST_NTSTATUS)0xC0000023u && path_us.Length > 0, "RIMQueryDevicePath small st=%#lx len=%u",
          (long)st, (unsigned)path_us.Length);
    /* M3 regression: 2-call UNICODE_STRING query allocating exact us.Length bytes must succeed */
    USHORT exact_len = path_us.Length;
    WCHAR exact_buf[256] = { 0 };
    TEST_UNICODE_STRING exact_us = { 0, exact_len, exact_buf };
    st = fn_RIMQueryDevicePath((HANDLE)(uintptr_t)1, &exact_us);
    CHECK(st == 0 && exact_us.Length == exact_len && memcmp(exact_buf, L"\\\\?\\HID#", 8 * sizeof(WCHAR)) == 0,
          "RIMQueryDevicePath exact-length 2-call st=%#lx len=%u", (long)st, (unsigned)exact_us.Length);
    path_us.MaximumLength = (USHORT)sizeof(path_buf);
    st = fn_RIMQueryDevicePath((HANDLE)(uintptr_t)1, &path_us);
    CHECK(st == 0 && path_us.Length > 0 && wcsstr(path_buf, L"HID#") != NULL, "RIMQueryDevicePath full");

    /* Extended property round-trip */
    TEST_EXT_PTR_PROP set_prop = { 0x1234u, 0xCAFEBABEu };
    st = fn_RIMSetExtendedDeviceProperty((HANDLE)(uintptr_t)1, &set_prop, sizeof(set_prop));
    CHECK(st == 0, "RIMSetExtendedDeviceProperty");
    TEST_EXT_PTR_PROP get_prop = { 0x1234u, 0u };
    CHECK(fn_GetExtendedPointerDeviceProperty((HANDLE)(uintptr_t)1, &get_prop) && get_prop.dwValue == 0xCAFEBABEu,
          "GetExtendedPointerDeviceProperty round-trip got=%#lx", (unsigned long)get_prop.dwValue);

    CHECK(fn_RIMSetTestModeStatus(TRUE) == 0 && fn_RIMSetTestModeStatus(FALSE) == 0, "RIMSetTestModeStatus");

    /* 4. Input Injection + RIMReadInput + RIMAddInputObserver + FeatureReport IOCTL round-trips */
    HANDLE obs_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE obs_buf[64] = { 0 };
    HANDLE hObs = NULL;
    st = fn_RIMAddInputObserver(obs_buf, sizeof(obs_buf), obs_ev, 0x04u /* HID */, 0, 0, 0, &hObs);
    CHECK(st == 0 && hObs != NULL, "RIMAddInputObserver st=%#lx", (long)st);
    st = fn_RIMUpdateInputObserverRegistration(hObs, 1u, obs_buf, sizeof(obs_buf));
    CHECK(st == 0, "RIMUpdateInputObserverRegistration");
    st = fn_RIMObserveNextInput(hObs);
    CHECK(st == 0 && WaitForSingleObject(obs_ev, 0) == WAIT_TIMEOUT, "RIMObserveNextInput armed");

    TEST_GENERIC_HID_INFO hid_info = { 0xFF00u, 0x0001u, 0x1234u, 0x5678u, 0x0200u, 0, 0 };
    HANDLE hHidDev = NULL;
    CHECK(fn_InitializeGenericHidInjection(&hid_info, &hHidDev) && hHidDev != NULL, "InitializeGenericHidInjection");

    /* Feature report response -> RIMDeviceIoControl(IOCTL_HID_GET_FEATURE) round-trip */
    BYTE feat_resp[6] = { 0x07, 0xDE, 0xAD, 0xBE, 0xEF, 0x55 };
    CHECK(fn_SetFeatureReportResponse(hHidDev, feat_resp, sizeof(feat_resp)), "SetFeatureReportResponse");

    TEST_HID_COLL_INFO coll = { 0 };
    DWORD ioctl_ret = 0;
    st = fn_RIMDeviceIoControl(hRim, hHidDev, 0x000B01AAu /* IOCTL_HID_GET_COLLECTION_INFORMATION */,
                               NULL, 0, &coll, sizeof(coll), &ioctl_ret, 0);
    CHECK(st == 0 && ioctl_ret == sizeof(coll) && coll.VendorID == 0x1234u && coll.ProductID == 0x5678u,
          "RIMDeviceIoControl GET_COLLECTION_INFO vid=%#x pid=%#x", (unsigned)coll.VendorID, (unsigned)coll.ProductID);

    BYTE feat_out[16] = { 0x07, 0 };
    ioctl_ret = 0;
    st = fn_RIMDeviceIoControl(hRim, hHidDev, 0x000B0192u /* IOCTL_HID_GET_FEATURE */,
                               NULL, 0, feat_out, sizeof(feat_out), &ioctl_ret, 0);
    CHECK(st == 0 && ioctl_ret == sizeof(feat_resp) && memcmp(feat_out, feat_resp, sizeof(feat_resp)) == 0,
          "RIMDeviceIoControl GET_FEATURE round-trip ret=%lu", (unsigned long)ioctl_ret);

    /* Inject generic HID report -> received by BOTH RIMReadInput and armed RIMAddInputObserver */
    BYTE hid_rep[8] = { 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
    CHECK(fn_InjectGenericHidInput(hHidDev, hid_rep, sizeof(hid_rep)), "InjectGenericHidInput");
    CHECK(WaitForSingleObject(obs_ev, 0) == WAIT_OBJECT_0 && memcmp(obs_buf, hid_rep, sizeof(hid_rep)) == 0,
          "RIMAddInputObserver received injected HID packet");

    BYTE rim_read_buf[32] = { 0 };
    DWORD rim_read_n = 0;
    TEST_IO_STATUS_BLOCK iosb = { 0 };
    st = fn_RIMReadInput(hRim, hHidDev, rim_read_buf, sizeof(rim_read_buf), 0, &rim_read_n, &iosb);
    CHECK(st == 0 && rim_read_n == sizeof(hid_rep) && memcmp(rim_read_buf, hid_rep, sizeof(hid_rep)) == 0,
          "RIMReadInput HID packet n=%lu", (unsigned long)rim_read_n);

    /* InitializeInputDeviceInjection + InjectDeviceInput */
    BYTE dev_desc[16] = { 'H', 'i', 'd', 'P', ' ', 'K', 'D', 'R', 1, 0, 5, 0, 0, 0, 0, 0 };
    HANDLE hInDev = NULL;
    CHECK(fn_InitializeInputDeviceInjection(0x01u, 0x05u, dev_desc, sizeof(dev_desc), NULL, 0, &hInDev) && hInDev != NULL,
          "InitializeInputDeviceInjection");
    BYTE dev_pkt[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    CHECK(fn_InjectDeviceInput(hInDev, dev_pkt, sizeof(dev_pkt)), "InjectDeviceInput");
    rim_read_n = 0;
    st = fn_RIMReadInput(hRim, hInDev, rim_read_buf, sizeof(rim_read_buf), 0, &rim_read_n, NULL);
    CHECK(st == 0 && rim_read_n == sizeof(dev_pkt) && memcmp(rim_read_buf, dev_pkt, sizeof(dev_pkt)) == 0,
          "RIMReadInput InjectDeviceInput n=%lu", (unsigned long)rim_read_n);

    /* InitializePointerDeviceInjection + Ex + InjectPointerInput + RemoveInjectionDevice */
    HANDLE hPtrDev = NULL, hPtrDevEx = NULL;
    CHECK(fn_InitializePointerDeviceInjection(2u /* PT_TOUCH */, 4u, NULL, 1u /* DEFAULT */, &hPtrDev) && hPtrDev != NULL,
          "InitializePointerDeviceInjection");
    CHECK(fn_InitializePointerDeviceInjectionEx(2u /* PT_TOUCH */, 2u, NULL, 3u /* NONE */, 0x1u, &hPtrDevEx) && hPtrDevEx != NULL,
          "InitializePointerDeviceInjectionEx");

    TEST_POINTER_TYPE_INFO pti;
    memset(&pti, 0, sizeof(pti));
    pti.type = 2u; /* PT_TOUCH */
    pti.touchInfo.pointerInfo.pointerType = 2u;
    pti.touchInfo.pointerInfo.pointerId = 1u;
    pti.touchInfo.pointerInfo.pointerFlags = 0x00010007u; /* DOWN | INCONTACT | INRANGE | NEW */
    pti.touchInfo.pointerInfo.ptPixelLocation.x = 50;
    pti.touchInfo.pointerInfo.ptPixelLocation.y = 50;
    CHECK(fn_InjectPointerInput(hPtrDev, &pti, 1u), "InjectPointerInput DOWN");
    pti.touchInfo.pointerInfo.pointerFlags = 0x00040000u; /* UP */
    CHECK(fn_InjectPointerInput(hPtrDev, &pti, 1u), "InjectPointerInput UP");

    /* InjectKeyboardInput & InjectMouseInput (m6 regression: multi-item fanout to RIMReadInput) */
    KEYBDINPUT kis[2] = { 0 };
    kis[0].wVk = 'A';
    kis[1].wVk = 'B';
    kis[1].dwFlags = KEYEVENTF_KEYUP;
    CHECK(fn_InjectKeyboardInput(kis, 2u), "InjectKeyboardInput");
    {
        KEYBDINPUT kb_out[2] = { 0 };
        DWORD kb_n0 = 0, kb_n1 = 0;
        TEST_NTSTATUS s0 = fn_RIMReadInput(hRim, (HANDLE)(uintptr_t)2, &kb_out[0], sizeof(kb_out[0]), 0, &kb_n0, NULL);
        TEST_NTSTATUS s1 = fn_RIMReadInput(hRim, (HANDLE)(uintptr_t)2, &kb_out[1], sizeof(kb_out[1]), 0, &kb_n1, NULL);
        CHECK(s0 == 0 && kb_n0 == sizeof(KEYBDINPUT) && kb_out[0].wVk == 'A',
              "InjectKeyboardInput fanout[0] vk=%u", (unsigned)kb_out[0].wVk);
        CHECK(s1 == 0 && kb_n1 == sizeof(KEYBDINPUT) && kb_out[1].wVk == 'B',
              "InjectKeyboardInput fanout[1] vk=%u", (unsigned)kb_out[1].wVk);
    }

    MOUSEINPUT mis[2] = { 0 };
    mis[0].dx = 5;
    mis[0].dy = 3;
    mis[0].dwFlags = MOUSEEVENTF_MOVE;
    mis[1].dx = -2;
    mis[1].dy = 4;
    mis[1].dwFlags = MOUSEEVENTF_MOVE;
    CHECK(fn_InjectMouseInput(mis, 2u), "InjectMouseInput");
    {
        MOUSEINPUT ms_out[2] = { 0 };
        DWORD ms_n0 = 0, ms_n1 = 0;
        TEST_NTSTATUS s0 = fn_RIMReadInput(hRim, (HANDLE)(uintptr_t)1, &ms_out[0], sizeof(ms_out[0]), 0, &ms_n0, NULL);
        TEST_NTSTATUS s1 = fn_RIMReadInput(hRim, (HANDLE)(uintptr_t)1, &ms_out[1], sizeof(ms_out[1]), 0, &ms_n1, NULL);
        CHECK(s0 == 0 && ms_n0 == sizeof(MOUSEINPUT) && ms_out[0].dx == 5 && ms_out[0].dy == 3,
              "InjectMouseInput fanout[0] dx=%ld dy=%ld", (long)ms_out[0].dx, (long)ms_out[0].dy);
        CHECK(s1 == 0 && ms_n1 == sizeof(MOUSEINPUT) && ms_out[1].dx == -2 && ms_out[1].dy == 4,
              "InjectMouseInput fanout[1] dx=%ld dy=%ld", (long)ms_out[1].dx, (long)ms_out[1].dy);
    }

    /* RIMFreeInputBuffer */
    CHECK(fn_RIMFreeInputBuffer(hRim, rim_read_buf) == 0, "RIMFreeInputBuffer");

    /* 5. Group 3: Delegated / Handwriting / Inertia / InputSpace / MIT / Cursor / DManip */
    WCHAR loc_name[16] = { 0 };
    CHECK(!fn_GetInputLocaleInfo(NULL, loc_name), "GetInputLocaleInfo(NULL) fails (Win11 26100 p8r5)");
    CHECK(fn_GetInputLocaleInfo(GetKeyboardLayout(0), loc_name) && wcslen(loc_name) == 8,
          "GetInputLocaleInfo len=%u", (unsigned)wcslen(loc_name));

    CHECK(fn_HandleDelegatedInput((HANDLE)hwnd, 1u), "HandleDelegatedInput(hwnd)");
    SetLastError(0);
    CHECK(!fn_HandleDelegatedInput((HANDLE)(uintptr_t)0xDEADBEEF, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "HandleDelegatedInput invalid handle");

    CHECK(fn_InitDManipHook(), "InitDManipHook");
    CHECK(fn_RegisterDManipHook(), "RegisterDManipHook");

    RECT space_rc = { 0 };
    CHECK(fn_InputSpaceRegionFromPoint(10, 10, 0, 0, &space_rc) && space_rc.right > space_rc.left,
          "InputSpaceRegionFromPoint");
    CHECK(fn_SetPointerDeviceInputSpace(hPtrDev, 1u, 0), "SetPointerDeviceInputSpace");

    HANDLE hMitCur = fn_MITGetCursorUpdateHandle();
    CHECK(hMitCur != NULL && WaitForSingleObject(hMitCur, 0) == WAIT_TIMEOUT,
          "MITGetCursorUpdateHandle=%p", hMitCur);
    /* M2 regression: closing MIT handle + creating an unrelated event must not alias it */
    CloseHandle(hMitCur);
    HANDLE hUnrelated = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE hMitCur2 = fn_MITGetCursorUpdateHandle();
    CHECK(hMitCur2 != NULL && hMitCur2 != hUnrelated && WaitForSingleObject(hMitCur2, 0) == WAIT_TIMEOUT,
          "MITGetCursorUpdateHandle no slot-reuse aliasing h2=%p unrel=%p", hMitCur2, hUnrelated);
    CloseHandle(hUnrelated);
    CHECK(fn_MITSetLastInputRecipient(hwnd), "MITSetLastInputRecipient(hwnd)");
    CHECK(fn_MITSetLastInputRecipient(NULL), "MITSetLastInputRecipient(NULL)");
    SetLastError(0);
    CHECK(!fn_MITSetLastInputRecipient((HWND)(uintptr_t)0x123456) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "MITSetLastInputRecipient invalid hwnd");

    DWORD inertia_blob[4] = { 1, 2, 3, 4 };
    CHECK(fn_ReportInertia(hwnd, 1u, 1u, inertia_blob, sizeof(inertia_blob)), "ReportInertia");
    CHECK(fn_ReportPointerDeviceInertia(hPtrDev, 1u, 1u, inertia_blob, sizeof(inertia_blob)),
          "ReportPointerDeviceInertia");

    HCURSOR hArrow = LoadCursorA(NULL, IDC_ARROW);
    HCURSOR hWait = LoadCursorA(NULL, IDC_WAIT);
    SetCursor(hArrow);
    CHECK(fn_SetCursorContents(hArrow, hWait), "SetCursorContents(stock)");
    /* m1 regression: SetCursorContents must not overwrite current_cursor with hCurSrc */
    CHECK(GetCursor() == hArrow, "SetCursorContents preserves current_cursor");
    CHECK(fn_SetCursorContents(hArrow, hArrow), "SetCursorContents(restore)");
    SetLastError(0);
    CHECK(!fn_SetCursorContents((HCURSOR)(uintptr_t)0x1234, hArrow) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
          "SetCursorContents invalid cursor");

    /* m5 regression: ShowSystemCursor must preserve application ShowCursor() refcount */
    int sc_hidden = ShowCursor(FALSE);
    CHECK(fn_ShowSystemCursor(FALSE) && fn_ShowSystemCursor(TRUE), "ShowSystemCursor");
    int sc_after = ShowCursor(TRUE);
    CHECK(sc_after == sc_hidden + 1, "ShowSystemCursor preserves ShowCursor count (%d -> %d)", sc_hidden, sc_after);

    CHECK(fn_SetThreadInputBlocked(GetCurrentThreadId(), TRUE), "SetThreadInputBlocked(TRUE)");
    CHECK(fn_SetThreadInputBlocked(0, FALSE), "SetThreadInputBlocked(FALSE)");
    SetLastError(0);
    CHECK(!fn_SetThreadInputBlocked(0x7FFFFF00u, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetThreadInputBlocked invalid tid");

    /* Shell Handwriting delegation lifecycle */
    CHECK(fn_ShellHandwritingDelegateInput(hwnd, GetCurrentThreadId(), 1u), "ShellHandwritingDelegateInput");
    DWORD hw_pkt = 0x5A5A5A5Au;
    CHECK(fn_ShellHandwritingHandleDelegatedInput(hwnd, &hw_pkt), "ShellHandwritingHandleDelegatedInput");
    CHECK(fn_ShellHandwritingUndelegateInput(hwnd, 0), "ShellHandwritingUndelegateInput");
    SetLastError(0);
    CHECK(!fn_ShellHandwritingHandleDelegatedInput(hwnd, &hw_pkt) && GetLastError() == ERROR_NOT_FOUND,
          "ShellHandwritingHandleDelegatedInput after undelegate");
    SetLastError(0);
    CHECK(!fn_ShellHandwritingUndelegateInput(hwnd, 0) && GetLastError() == ERROR_NOT_FOUND,
          "ShellHandwritingUndelegateInput double undelegate");

    TEST_SINK_HINTS hints = { 0x3u, 0u };
    CHECK(fn_UpdateWindowInputSinkHints(hwnd, &hints), "UpdateWindowInputSinkHints");

    /* 6. Clean teardown & double-close checks */
    CHECK(fn_RemoveInjectionDevice(hHidDev), "RemoveInjectionDevice(hHidDev)");
    SetLastError(0);
    CHECK(!fn_RemoveInjectionDevice(hHidDev) && GetLastError() == ERROR_INVALID_HANDLE,
          "RemoveInjectionDevice double-close");
    CHECK(fn_RemoveInjectionDevice(hInDev), "RemoveInjectionDevice(hInDev)");
    CHECK(fn_RemoveInjectionDevice(hPtrDev), "RemoveInjectionDevice(hPtrDev)");
    CHECK(fn_RemoveInjectionDevice(hPtrDevEx), "RemoveInjectionDevice(hPtrDevEx)");

    CHECK(fn_RIMRemoveInputObserver(hObs) == 0, "RIMRemoveInputObserver");
    CHECK(fn_RIMRemoveInputObserver(hObs) == (TEST_NTSTATUS)0xC0000008u, "RIMRemoveInputObserver double-close");

    CHECK(fn_RIMUnregisterForInput(hRim) == 0, "RIMUnregisterForInput(hRim)");
    CHECK(fn_RIMUnregisterForInput(hRim) == (TEST_NTSTATUS)0xC0000008u, "RIMUnregisterForInput double-close");
    CHECK(fn_RIMUnregisterForInput(hRimEx) == 0, "RIMUnregisterForInput(hRimEx)");

    /* 7. PAGE_NOACCESS probe checks across all groups */
    if (noacc) {
        CHECK(fn_RIMRegisterForInput(1u, NULL, 0, 0, NULL, NULL, NULL, 0, 0, (HANDLE *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMRegisterForInput PAGE_NOACCESS");
        CHECK(fn_RIMAreSiblingDevices((HANDLE)(uintptr_t)1, (HANDLE)(uintptr_t)2, (BOOL *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMAreSiblingDevices PAGE_NOACCESS");
        CHECK(fn_RIMQueryDevicePath((HANDLE)(uintptr_t)1, (TEST_UNICODE_STRING *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMQueryDevicePath PAGE_NOACCESS");
        CHECK(fn_RIMGetDevicePropertiesLockfree((HANDLE)(uintptr_t)1, noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMGetDevicePropertiesLockfree PAGE_NOACCESS");
        /* m4 regression: probe-before-handle precedence on RIMGetDevicePreparsedData & Properties */
        CHECK(fn_RIMGetDevicePreparsedData((HANDLE)(uintptr_t)0xDEADBEEF, (HANDLE)(uintptr_t)1, NULL, (DWORD *)noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMGetDevicePreparsedData probe-before-handle PAGE_NOACCESS");
        CHECK(fn_RIMGetDeviceProperties((HANDLE)(uintptr_t)0xDEADBEEF, (HANDLE)(uintptr_t)1, noacc) == (TEST_NTSTATUS)0xC0000005u,
              "RIMGetDeviceProperties probe-before-handle PAGE_NOACCESS");
        CHECK(fn_RIMSetExtendedDeviceProperty((HANDLE)(uintptr_t)1, noacc, 8u) == (TEST_NTSTATUS)0xC0000005u,
              "RIMSetExtendedDeviceProperty PAGE_NOACCESS");

        SetLastError(0);
        CHECK(!fn_InitializeGenericHidInjection(noacc, &hHidDev) && GetLastError() == ERROR_NOACCESS,
              "InitializeGenericHidInjection PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_InjectKeyboardInput(noacc, 1u) && GetLastError() == ERROR_NOACCESS,
              "InjectKeyboardInput PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_InjectMouseInput(noacc, 1u) && GetLastError() == ERROR_NOACCESS,
              "InjectMouseInput PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_GetInputLocaleInfo(NULL, (WCHAR *)noacc) && GetLastError() == ERROR_NOACCESS,
              "GetInputLocaleInfo PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_InputSpaceRegionFromPoint(0, 0, 0, 0, (RECT *)noacc) && GetLastError() == ERROR_NOACCESS,
              "InputSpaceRegionFromPoint PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_ReportInertia(hwnd, 1u, 0, noacc, 16u) && GetLastError() == ERROR_NOACCESS,
              "ReportInertia PAGE_NOACCESS");
        SetLastError(0);
        CHECK(!fn_UpdateWindowInputSinkHints(hwnd, noacc) && GetLastError() == ERROR_NOACCESS,
              "UpdateWindowInputSinkHints PAGE_NOACCESS");
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

#ifdef __i386__
    uint32_t esp_after = read_esp();
    CHECK(esp_before == esp_after, "i386 ESP drift: before=%#x after=%#x", esp_before, esp_after);
#endif

    DestroyWindow(hwnd);
    CloseHandle(pnp_ev);
    CloseHandle(obs_ev);

    if (g_fails) {
        fprintf(stderr, "USER32_RIM_INJECT_559 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("USER32_RIM_INJECT_559 OK\n");
    return 0;
}

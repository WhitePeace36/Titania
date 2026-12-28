/*
 * Regression test for Pass-2 Wave R17 (#83-#86, p8r7 Win11 10.0.26100 parity):
 *   #83 netapi32_ext.cpp  - NetpwPathType / I_NetPathType ITYPE_PATH_* bits & partial *path_type on ERROR_INVALID_NAME
 *   #84 nsi.cpp           - NsiEnumerateObjectsAllParameters(Ex) NULL-module (998) & unknown-module (87)
 *   #85 bluetooth_bth.cpp - BluetoothGetRadioInfo NULL hRadio (87) vs non-NULL bad dwSize (1306),
 *                           BluetoothSdpGetElementData truncated sequence/alternative clamping (zero OOB)
 *   #86 tapi32.cpp        - lineInitializeExW/A & phoneInitializeExW/A dwTotalSize checked before lphApp == NULL
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void test_netpw_path_type(void)
{
    HMODULE hNu = LoadLibraryA("netutils.dll");
    HMODULE hNa = LoadLibraryA("netapi32.dll");
    CHECK(hNu && hNa, "load netutils/netapi32");
    if (!hNu || !hNa) return;

    typedef DWORD (WINAPI *fn_pt)(LPCWSTR, LPDWORD, DWORD);
    typedef DWORD (WINAPI *fn_ipt)(LPCWSTR, LPCWSTR, LPDWORD, DWORD);
    typedef DWORD (WINAPI *fn_pc)(LPCWSTR, LPWSTR, DWORD, LPCWSTR, LPDWORD, DWORD);
    fn_pt  pPathType  = (fn_pt)(void *)GetProcAddress(hNu, "NetpwPathType");
    fn_ipt pIPathType = (fn_ipt)(void *)GetProcAddress(hNa, "I_NetPathType");
    fn_pc  pPathCanon = (fn_pc)(void *)GetProcAddress(hNu, "NetpwPathCanonicalize");
    CHECK(pPathType && pIPathType && pPathCanon, "resolve NetpwPath* exports");
    if (!pPathType || !pIPathType || !pPathCanon) return;

    DWORD pt = 0xDEADBEEFu;
    CHECK(pPathType(L"\\\\srv\\share", &pt, 0) == 0 && pt == 0x1000u, "UNC share pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"\\\\s\\a\\b", &pt, 0) == 0 && pt == 0x1000u, "UNC subpath pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"\\\\srv\\pipe\\test", &pt, 0) == 0 && pt == 0x1400u, "UNC pipe pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"C:\\dir\\f.txt", &pt, 0) == 0 && pt == 0x2006u, "ABSD pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"C:rel\\f.txt", &pt, 0) == 0 && pt == 0x2004u, "RELD pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"\\Xxxx\\share\\file.txt", &pt, 0) == 0 && pt == 0x2002u, "ABSND pt=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"rel\\sub\\file.txt", &pt, 0) == 0 && pt == 0x2000u, "RELND pt=0x%lx", (unsigned long)pt);

    /* Partial *path_type writes on ERROR_INVALID_NAME (123) matching Win11 26100 */
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"bad::path", &pt, 0) == ERROR_INVALID_NAME && pt == 0x2000u,
          "bad::path partial pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"\\\\srv01\\share\\file.txt>bad", &pt, 0) == ERROR_INVALID_NAME && pt == 0x3000u,
          "UNC bad subpath '>' partial pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"\\\\srv01\\share\\file\x1c" L"bad", &pt, 0) == ERROR_INVALID_NAME && pt == 0x3000u,
          "UNC bad subpath ctrl partial pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"xxsJ\x16" L"bad", &pt, 0) == ERROR_INVALID_NAME && pt == 0u,
          "bad first token pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"C:\\bad>path", &pt, 0) == ERROR_INVALID_NAME && pt == 0x2006u,
          "drive bad subpath pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"\\bad>path", &pt, 0) == ERROR_INVALID_NAME && pt == 0x2002u,
          "root-rel bad subpath pt=0x%lx", (unsigned long)pt);
    pt = 0xDEADBEEFu;
    CHECK(pPathType(L"", &pt, 0) == ERROR_INVALID_NAME && pt == 0u,
          "empty path pt=0x%lx", (unsigned long)pt);

    /* Sibling I_NetPathType and NetpwPathCanonicalize */
    pt = 0;
    CHECK(pIPathType(NULL, L"C:\\dir\\f.txt", &pt, 0) == 0 && pt == 0x2006u, "I_NetPathType ABSD pt=0x%lx", (unsigned long)pt);
    CHECK(pIPathType(NULL, L"bad::path", &pt, 0) == ERROR_INVALID_NAME && pt == 0x2000u,
          "I_NetPathType partial pt=0x%lx", (unsigned long)pt);
    WCHAR canon[64] = {0};
    pt = 0;
    CHECK(pPathCanon(L"a/../b", canon, sizeof(canon), L"c:\\root", &pt, 0) == 0 &&
          wcscmp(canon, L"C:\\root\\b") == 0 && pt == 0x2006u,
          "NetpwPathCanonicalize ABSD pt=0x%lx", (unsigned long)pt);

    CHECK(pPathType(NULL, &pt, 0) == ERROR_INVALID_PARAMETER, "NetpwPathType NULL path");
    CHECK(pPathType(L"C:\\a", NULL, 0) == ERROR_INVALID_PARAMETER, "NetpwPathType NULL out");
}

typedef struct {
    USHORT Length;
    USHORT Pad;
    ULONG  Type;
    GUID   Guid;
} R17_NPI_MODULEID;

typedef struct {
    ULONG_PTR unk1, unk2;
    const R17_NPI_MODULEID *module;
    ULONG_PTR table;
    DWORD first_arg, second_arg;
    void *key_data; ULONG_PTR key_size;
    void *rw_data; ULONG_PTR rw_size;
    void *dyn_data; ULONG_PTR dyn_size;
    void *stat_data; ULONG_PTR stat_size;
    ULONG_PTR count;
} R17_NSI_ENUM_EX;

static void test_nsi_enum(void *ro_page)
{
    HMODULE hNsi = LoadLibraryA("nsi.dll");
    CHECK(hNsi != NULL, "load nsi.dll");
    if (!hNsi) return;

    typedef DWORD (WINAPI *fn_enum)(DWORD, DWORD, const R17_NPI_MODULEID *, DWORD,
                                    void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, DWORD *);
    typedef DWORD (WINAPI *fn_enum_ex)(R17_NSI_ENUM_EX *);
    typedef DWORD (WINAPI *fn_get_param)(DWORD, const R17_NPI_MODULEID *, DWORD, const void *, DWORD, DWORD, void *, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_get_all)(DWORD, const R17_NPI_MODULEID *, DWORD, const void *, DWORD,
                                       void *, DWORD, void *, DWORD, void *, DWORD);
    fn_enum      pEnum     = (fn_enum)(void *)GetProcAddress(hNsi, "NsiEnumerateObjectsAllParameters");
    fn_enum_ex   pEnumEx   = (fn_enum_ex)(void *)GetProcAddress(hNsi, "NsiEnumerateObjectsAllParametersEx");
    fn_get_param pGetParam = (fn_get_param)(void *)GetProcAddress(hNsi, "NsiGetParameter");
    fn_get_all   pGetAll   = (fn_get_all)(void *)GetProcAddress(hNsi, "NsiGetAllParameters");
    CHECK(pEnum && pEnumEx && pGetParam && pGetAll, "resolve nsi exports");
    if (!pEnum || !pEnumEx || !pGetParam || !pGetAll) return;

    static const R17_NPI_MODULEID kBogusMod = {
        sizeof(R17_NPI_MODULEID), 0, 1,
        { 0xdead7701u, 0x1440u, 0x4f77u, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 } }
    };
    static const R17_NPI_MODULEID kNdisMod = {
        sizeof(R17_NPI_MODULEID), 0, 1,
        { 0xeb004a11u, 0x9b1au, 0x11d4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
    };

    DWORD cnt = 0x55u;
    SetLastError(0x1234u);
    CHECK(pEnum(1, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &cnt) == ERROR_NOACCESS && GetLastError() == 0,
          "NsiEnum NULL module -> 998");

    cnt = 0;
    SetLastError(0x1234u);
    CHECK(pEnum(1, 0, &kBogusMod, 0xFFFF, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &cnt) == ERROR_INVALID_PARAMETER &&
          cnt == 0 && GetLastError() == 0,
          "NsiEnum bogus module -> 87");

    R17_NSI_ENUM_EX ex;
    memset(&ex, 0, sizeof(ex));
    ex.module = &kBogusMod;
    ex.table = 0xFFFF;
    ex.first_arg = 1;
    SetLastError(0x1234u);
    CHECK(pEnumEx(&ex) == ERROR_INVALID_PARAMETER && GetLastError() == 0, "NsiEnumEx bogus module -> 87");

    CHECK(pEnum(1, 0, &kNdisMod, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL) == ERROR_INVALID_PARAMETER,
          "NsiEnum NULL count -> 87");
    if (ro_page) {
        CHECK(pEnum(1, 0, &kNdisMod, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, (DWORD *)ro_page) == ERROR_NOACCESS,
              "NsiEnum ro count -> 998");
    }

    /* Sibling NsiGetParameter / NsiGetAllParameters still return ERROR_NOT_SUPPORTED (50) on bogus module */
    BYTE buf[32] = {0};
    CHECK(pGetParam(1, &kBogusMod, 0xFFFF, NULL, 0, 0, buf, sizeof(buf), 0) == ERROR_NOT_SUPPORTED,
          "NsiGetParameter bogus module -> 50");
    CHECK(pGetAll(1, &kBogusMod, 0, NULL, 0, buf, sizeof(buf), NULL, 0, NULL, 0) == ERROR_NOT_SUPPORTED,
          "NsiGetAllParameters bogus module -> 50");

    /* Valid end-to-end count query */
    cnt = 0;
    CHECK(pEnum(1, 0, &kNdisMod, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &cnt) == ERROR_SUCCESS && cnt >= 1,
          "NsiEnum valid NDIS count=%lu", (unsigned long)cnt);
}

typedef struct {
    DWORD dwSize;
    DWORD pad0;
    ULONGLONG address;
    WCHAR szName[248];
    ULONG ulClassofDevice;
    USHORT lmpSubversion;
    USHORT manufacturer;
} R17_BT_RADIO_INFO;

typedef struct {
    DWORD type;
    DWORD specificType;
    union {
        struct { BYTE *value; ULONG length; } seq;
        USHORT u16;
        ULONG  u32;
        BYTE   raw[24];
    } data;
} R17_SDP_ELEMENT_DATA;

static void test_bluetooth(BYTE *guard_base)
{
    HMODULE hBt = LoadLibraryA("bluetoothapis.dll");
    CHECK(hBt != NULL, "load bluetoothapis.dll");
    if (!hBt) return;

    typedef DWORD (WINAPI *fn_gri)(HANDLE, R17_BT_RADIO_INFO *);
    typedef DWORD (WINAPI *fn_sdp_el)(const BYTE *, ULONG, R17_SDP_ELEMENT_DATA *);
    typedef DWORD (WINAPI *fn_sdp_cont)(const BYTE *, ULONG, uintptr_t *, R17_SDP_ELEMENT_DATA *);
    fn_gri      pGRI  = (fn_gri)(void *)GetProcAddress(hBt, "BluetoothGetRadioInfo");
    fn_sdp_el   pEl   = (fn_sdp_el)(void *)GetProcAddress(hBt, "BluetoothSdpGetElementData");
    fn_sdp_cont pCont = (fn_sdp_cont)(void *)GetProcAddress(hBt, "BluetoothSdpGetContainerElementData");
    CHECK(pGRI && pEl && pCont, "resolve bluetooth exports");
    if (!pGRI || !pEl || !pCont) return;

    /* #85a: BluetoothGetRadioInfo NULL hRadio -> 87 before dwSize; non-NULL bad dwSize -> 1306; non-NULL valid dwSize -> 6 */
    R17_BT_RADIO_INFO ri;
    memset(&ri, 0, sizeof(ri));
    CHECK(pGRI(NULL, NULL) == ERROR_INVALID_PARAMETER, "BtGRI(NULL, NULL) -> 87");
    ri.dwSize = 4;
    CHECK(pGRI(NULL, &ri) == ERROR_INVALID_PARAMETER, "BtGRI(NULL, dwSize=4) -> 87");
    ri.dwSize = sizeof(ri);
    CHECK(pGRI(NULL, &ri) == ERROR_INVALID_PARAMETER, "BtGRI(NULL, valid dwSize) -> 87");
    ri.dwSize = 4;
    CHECK(pGRI((HANDLE)(uintptr_t)0xfff4, &ri) == ERROR_REVISION_MISMATCH, "BtGRI(non-NULL, bad dwSize) -> 1306");
    ri.dwSize = sizeof(ri);
    CHECK(pGRI((HANDLE)(uintptr_t)0x1234, &ri) == ERROR_INVALID_HANDLE, "BtGRI(bad non-NULL, valid dwSize) -> 6");

    /* #85b: BluetoothSdpGetElementData accepts truncated sequence/alternative headers with clamped length (zero OOB) */
    static const BYTE kTrunc4[]  = { 0x35, 0x0B, 0x19, 0x11 };
    static const BYTE kTrunc13[] = { 0x35, 0xFF, 0xFF, 0x11, 0x01, 0x09, 0x01, 0x00, 0xA5, 0xFE, 0x41, 0x42, 0x43 };
    static const BYTE kAlt4[]    = { 0x3D, 0x20, 0x09, 0x01 };
    R17_SDP_ELEMENT_DATA el;
    memset(&el, 0, sizeof(el));
    CHECK(pEl(kTrunc4, sizeof(kTrunc4), &el) == ERROR_SUCCESS &&
          el.type == 6 && el.specificType == 0 && el.data.seq.length == sizeof(kTrunc4),
          "SDP trunc seq len=4");
    memset(&el, 0, sizeof(el));
    CHECK(pEl(kTrunc13, sizeof(kTrunc13), &el) == ERROR_SUCCESS &&
          el.type == 6 && el.specificType == 0 && el.data.seq.length == sizeof(kTrunc13),
          "SDP trunc seq 0xFF len=13");
    memset(&el, 0, sizeof(el));
    CHECK(pEl(kAlt4, sizeof(kAlt4), &el) == ERROR_SUCCESS &&
          el.type == 7 && el.specificType == 0 && el.data.seq.length == sizeof(kAlt4),
          "SDP trunc alt len=4");

    /* Guard-page zero-OOB check: declared length 255 in 4-byte tail before PAGE_NOACCESS */
    if (guard_base) {
        BYTE *tail = guard_base + 4096 - 4;
        tail[0] = 0x35; tail[1] = 0xFF; tail[2] = 0x19; tail[3] = 0x11;
        memset(&el, 0, sizeof(el));
        CHECK(pEl(tail, 4, &el) == ERROR_SUCCESS && el.type == 6 && el.data.seq.length == 4,
              "SDP trunc seq before guard page zero-OOB");
    }

    /* Invalid headers & truncated primitives still rejected with ERROR_INVALID_PARAMETER (87) */
    static const BYTE kShortHdr1[] = { 0x35 };
    static const BYTE kShortHdr2[] = { 0x36, 0x00 };
    static const BYTE kShortHdr4[] = { 0x37, 0x00, 0x00, 0x00 };
    static const BYTE kBadType[]   = { 0xB5, 0x01, 0x00 };
    static const BYTE kBadNil[]    = { 0x01, 0x00 };
    static const BYTE kTruncU32[]  = { 0x0A, 0x11, 0x22 };
    CHECK(pEl(kShortHdr1, sizeof(kShortHdr1), &el) == ERROR_INVALID_PARAMETER, "SDP short hdr sdesc=5");
    CHECK(pEl(kShortHdr2, sizeof(kShortHdr2), &el) == ERROR_INVALID_PARAMETER, "SDP short hdr sdesc=6");
    CHECK(pEl(kShortHdr4, sizeof(kShortHdr4), &el) == ERROR_INVALID_PARAMETER, "SDP short hdr sdesc=7");
    CHECK(pEl(kBadType, sizeof(kBadType), &el) == ERROR_INVALID_PARAMETER, "SDP invalid type 22");
    CHECK(pEl(kBadNil, sizeof(kBadNil), &el) == ERROR_INVALID_PARAMETER, "SDP invalid NIL sdesc=1");
    CHECK(pEl(kTruncU32, sizeof(kTruncU32), &el) == ERROR_INVALID_PARAMETER, "SDP truncated UINT32");

    /* Container iterator still strictly rejects truncated sequence & iterates valid sequence */
    uintptr_t it = 0;
    CHECK(pCont(kTrunc4, sizeof(kTrunc4), &it, &el) == ERROR_INVALID_PARAMETER, "SDP container rejects truncated seq");
    static const BYTE kValidSeq[] = { 0x35, 0x03, 0x09, 0x12, 0x34 };
    memset(&el, 0, sizeof(el));
    CHECK(pEl(kValidSeq, sizeof(kValidSeq), &el) == ERROR_SUCCESS &&
          el.type == 6 && el.data.seq.length == sizeof(kValidSeq), "SDP valid seq");
    it = 0;
    R17_SDP_ELEMENT_DATA child;
    memset(&child, 0, sizeof(child));
    CHECK(pCont(el.data.seq.value, el.data.seq.length, &it, &child) == ERROR_SUCCESS &&
          child.type == 1 && child.data.u16 == 0x1234u, "SDP container child UINT16");
}

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union { HANDLE hEvent; HANDLE hCompletionPort; } Handles;
    DWORD dwCompletionKey;
} R17_LINEINITEXPARAMS;

static void test_tapi_init_precedence(void *ro_page, BYTE *guard_base)
{
    HMODULE hTapi = LoadLibraryA("tapi32.dll");
    CHECK(hTapi != NULL, "load tapi32.dll");
    if (!hTapi) return;

    typedef LONG (WINAPI *fn_line_exw)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, R17_LINEINITEXPARAMS *);
    typedef LONG (WINAPI *fn_line_exa)(DWORD *, HINSTANCE, void *, LPCSTR, DWORD *, DWORD *, R17_LINEINITEXPARAMS *);
    typedef LONG (WINAPI *fn_phone_exw)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, R17_LINEINITEXPARAMS *);
    typedef LONG (WINAPI *fn_phone_exa)(DWORD *, HINSTANCE, void *, LPCSTR, DWORD *, DWORD *, R17_LINEINITEXPARAMS *);
    typedef LONG (WINAPI *fn_shut)(DWORD);
    fn_line_exw  pLineExW  = (fn_line_exw)(void *)GetProcAddress(hTapi, "lineInitializeExW");
    fn_line_exa  pLineExA  = (fn_line_exa)(void *)GetProcAddress(hTapi, "lineInitializeExA");
    fn_phone_exw pPhoneExW = (fn_phone_exw)(void *)GetProcAddress(hTapi, "phoneInitializeExW");
    fn_phone_exa pPhoneExA = (fn_phone_exa)(void *)GetProcAddress(hTapi, "phoneInitializeExA");
    fn_shut      pLineShut = (fn_shut)(void *)GetProcAddress(hTapi, "lineShutdown");
    fn_shut      pPhoneShut = (fn_shut)(void *)GetProcAddress(hTapi, "phoneShutdown");
    CHECK(pLineExW && pLineExA && pPhoneExW && pPhoneExA && pLineShut && pPhoneShut, "resolve tapi32 exports");
    if (!pLineExW || !pLineExA || !pPhoneExW || !pPhoneExA || !pLineShut || !pPhoneShut) return;

    const LONG LINEERR_STRUCTURETOOSMALL_  = (LONG)0x8000004Du;
    const LONG LINEERR_INVALPOINTER_       = (LONG)0x80000035u;
    const LONG PHONEERR_STRUCTURETOOSMALL_ = (LONG)0x90000021u;
    const LONG PHONEERR_INVALPOINTER_      = (LONG)0x90000015u;

    DWORD nd = 0, ver = 0x00020002u;
    R17_LINEINITEXPARAMS lp;
    memset(&lp, 0, sizeof(lp));

    /* dwTotalSize < min must precede lphLineApp == NULL */
    CHECK(pLineExW(NULL, NULL, NULL, L"r17", &nd, &ver, &lp) == LINEERR_STRUCTURETOOSMALL_,
          "lineInitializeExW(NULL, dwTotalSize=0) -> STRUCTURETOOSMALL");
    lp.dwTotalSize = 4;
    CHECK(pLineExW(NULL, NULL, NULL, L"r17", &nd, &ver, &lp) == LINEERR_STRUCTURETOOSMALL_,
          "lineInitializeExW(NULL, dwTotalSize=4) -> STRUCTURETOOSMALL");
    lp.dwTotalSize = 0;
    CHECK(pLineExA(NULL, NULL, NULL, "r17", &nd, &ver, &lp) == LINEERR_STRUCTURETOOSMALL_,
          "lineInitializeExA(NULL, dwTotalSize=0) -> STRUCTURETOOSMALL");
    CHECK(pPhoneExW(NULL, NULL, NULL, L"r17", &nd, &ver, &lp) == PHONEERR_STRUCTURETOOSMALL_,
          "phoneInitializeExW(NULL, dwTotalSize=0) -> STRUCTURETOOSMALL");
    CHECK(pPhoneExA(NULL, NULL, NULL, "r17", &nd, &ver, &lp) == PHONEERR_STRUCTURETOOSMALL_,
          "phoneInitializeExA(NULL, dwTotalSize=0) -> STRUCTURETOOSMALL");

    /* Guard-page 4-byte dwTotalSize right before PAGE_NOACCESS */
    if (guard_base) {
        DWORD *small_lp = (DWORD *)(guard_base + 4096 - sizeof(DWORD));
        *small_lp = 4;
        CHECK(pLineExW(NULL, NULL, NULL, L"r17", &nd, &ver, (R17_LINEINITEXPARAMS *)small_lp) == LINEERR_STRUCTURETOOSMALL_,
              "lineInitializeExW guard-page 4B dwTotalSize -> STRUCTURETOOSMALL");
    }

    /* Valid dwTotalSize + NULL lphApp -> INVALPOINTER without mutating params */
    memset(&lp, 0, sizeof(lp));
    lp.dwTotalSize = sizeof(lp);
    lp.dwOptions = 2; /* USEEVENT */
    CHECK(pLineExW(NULL, NULL, NULL, L"r17", &nd, &ver, &lp) == LINEERR_INVALPOINTER_ &&
          lp.dwUsedSize == 0 && lp.Handles.hEvent == NULL,
          "lineInitializeExW(NULL, valid dwTotalSize) -> INVALPOINTER no side-effects");
    CHECK(pPhoneExW(NULL, NULL, NULL, L"r17", &nd, &ver, &lp) == PHONEERR_INVALPOINTER_ &&
          lp.dwUsedSize == 0 && lp.Handles.hEvent == NULL,
          "phoneInitializeExW(NULL, valid dwTotalSize) -> INVALPOINTER no side-effects");
    if (ro_page) {
        CHECK(pLineExW(NULL, NULL, NULL, L"r17", &nd, &ver, (R17_LINEINITEXPARAMS *)ro_page) == LINEERR_INVALPOINTER_,
              "lineInitializeExW(ro params) -> INVALPOINTER");
    }

    /* End-to-end valid lifecycle */
    DWORD hLine = 0, hPhone = 0;
    lp.dwTotalSize = sizeof(lp);
    lp.dwOptions = 2;
    CHECK(pLineExW(&hLine, GetModuleHandleW(NULL), NULL, L"r17", &nd, &ver, &lp) == 0 && hLine != 0 && lp.Handles.hEvent != NULL,
          "lineInitializeExW valid");
    CHECK(pLineShut(hLine) == 0, "lineShutdown valid");

    memset(&lp, 0, sizeof(lp));
    lp.dwTotalSize = sizeof(lp);
    lp.dwOptions = 1;
    ver = 0x00020002u;
    CHECK(pPhoneExW(&hPhone, GetModuleHandleW(NULL), NULL, L"r17", &nd, &ver, &lp) == 0 && hPhone != 0,
          "phoneInitializeExW valid");
    CHECK(pPhoneShut(hPhone) == 0, "phoneShutdown valid");
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro_page) {
        memset(ro_page, 0, 4096);
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }
    BYTE *guard_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (guard_base)
        VirtualProtect(guard_base + 4096, 4096, PAGE_NOACCESS, &oldp);

    test_netpw_path_type();
    test_nsi_enum(ro_page);
    test_bluetooth(guard_base);
    test_tapi_init_precedence(ro_page, guard_base);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (guard_base) VirtualFree(guard_base, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R17_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R17_1440 OK\n");
    return 0;
}

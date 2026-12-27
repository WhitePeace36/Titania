/*
 * Regression test for Sweep 124 Wave 5 (S124-OPEN-25..33, Win11 26100 parity):
 *   S124-OPEN-25 (hid.cpp):  pp_valid accepts unaligned caps_size when caps/nodes are readable
 *   S124-OPEN-26 (hid.cpp):  HidP_GetScaledUsageValue HasNull->HIDP_STATUS_NULL, no error clobber, type-before-len
 *   S124-OPEN-27 (hid.cpp):  HidP_InitializeReportForID zeroes on missing ID; SetData/GetData strict report ID
 *   S124-OPEN-28 (hid.cpp):  HidP_TranslateUsagesToI8042ScanCodes Pause 0x48 emits 3B Make / 3B Break
 *   S124-OPEN-29 (odbc32):   SQLGetEnvAttr(ODBC_VERSION) before version set fails HY010 without clobbering *Value
 *   S124-OPEN-30 (odbc32):   Unconnected DBC accepts SetConnectAttr(CONNECTION_DEAD) & GetConnectAttrW/A(CURRENT_CATALOG)
 *   S124-OPEN-31 (odbc32):   NULL buffer size queries return SQL_SUCCESS in GetDiagRec/Drivers; SQLError non-destructive
 *   S124-OPEN-32 (odbc32):   SQLGetDiagFieldW/A rejects SQL_DIAG_ROW_COUNT / CURSOR_ROW_COUNT on non-STMT handles
 *   S124-OPEN-33 (odbc32):   SQLDataSourcesW/A & SQLDriversW/A validate negative BufferLength (HY090) before SQL_NO_DATA
 */

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal HID ABI definitions matching Windows hidpi.h / hidparse ---- */
typedef USHORT HID_USAGE;
typedef LONG HID_NTSTATUS;

#define HIDP_STATUS_SUCCESS                  ((HID_NTSTATUS)0x00110000L)
#define HIDP_STATUS_NULL                     ((HID_NTSTATUS)0x80110001L)
#define HIDP_STATUS_INVALID_PREPARSED_DATA   ((HID_NTSTATUS)0xC0110001L)
#define HIDP_STATUS_INVALID_REPORT_TYPE      ((HID_NTSTATUS)0xC0110002L)
#define HIDP_STATUS_INVALID_REPORT_LENGTH    ((HID_NTSTATUS)0xC0110003L)
#define HIDP_STATUS_VALUE_OUT_OF_RANGE       ((HID_NTSTATUS)0xC0110005L)
#define HIDP_STATUS_BUFFER_TOO_SMALL         ((HID_NTSTATUS)0xC0110007L)
#define HIDP_STATUS_INCOMPATIBLE_REPORT_ID   ((HID_NTSTATUS)0xC011000AL)
#define HIDP_STATUS_REPORT_DOES_NOT_EXIST    ((HID_NTSTATUS)0xC0110010L)

typedef struct {
    USHORT usage_page;
    UCHAR  report_id;
    UCHAR  start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG  bit_field;
    USHORT end_byte, link_collection;
    HID_USAGE link_usage_page, link_usage;
    ULONG  flags;
    ULONG  unknown_tokens[8];
    HID_USAGE usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG   logical_min, logical_max;
    LONG   physical_min, physical_max;
    LONG   units, units_exp;
} PP_VALUE_CAPS;

typedef struct {
    HID_USAGE usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG  collection_type;
} PP_COLL_NODE;

typedef struct {
    char   magic[8];
    HID_USAGE usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
    PP_VALUE_CAPS caps[4];
    PP_COLL_NODE  nodes[1];
} PP_GAMEPAD;

typedef struct {
    USHORT DataIndex;
    USHORT Reserved;
    union {
        ULONG   RawValue;
        BOOLEAN On;
    };
} TEST_HIDP_DATA;

typedef struct {
    HID_USAGE LinkUsage;
    HID_USAGE LinkUsagePage;
    USHORT    Parent;
    USHORT    NumberOfChildren;
    USHORT    NextSibling;
    USHORT    FirstChild;
    ULONG     CollectionType : 8;
    ULONG     IsAlias        : 1;
    ULONG     Reserved       : 23;
    PVOID     UserContext;
} TEST_HIDP_LINK_NODE;

enum { PP_CAPS_BUTTON = 0x04, PP_CAPS_ABSOLUTE = 0x08, PP_CAPS_RANGE = 0x10 };

typedef BOOLEAN (*fn_InsertScanCodes)(PVOID ctx, PCHAR codes, ULONG len);
typedef HID_NTSTATUS (WINAPI *fn_GetCaps)(PVOID, PVOID);
typedef HID_NTSTATUS (WINAPI *fn_GetLinkNodes)(TEST_HIDP_LINK_NODE *, PULONG, PVOID);
typedef HID_NTSTATUS (WINAPI *fn_GetUsageValue)(int, HID_USAGE, USHORT, HID_USAGE, PULONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_GetScaledUsageValue)(int, HID_USAGE, USHORT, HID_USAGE, PLONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_SetUsageValue)(int, HID_USAGE, USHORT, HID_USAGE, ULONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_SetScaledUsageValue)(int, HID_USAGE, USHORT, HID_USAGE, LONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_GetUsages)(int, HID_USAGE, USHORT, HID_USAGE *, PULONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_InitReportForID)(int, UCHAR, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_GetData)(int, TEST_HIDP_DATA *, PULONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_SetData)(int, TEST_HIDP_DATA *, PULONG, PVOID, PCHAR, ULONG);
typedef HID_NTSTATUS (WINAPI *fn_TranslateScan)(HID_USAGE *, ULONG, int, PULONG, fn_InsertScanCodes, PVOID);

static void init_gamepad_pp(PP_GAMEPAD *pp)
{
    memset(pp, 0, sizeof(*pp));
    memcpy(pp->magic, "HidP KDR", 8);
    pp->usage = 0x05;
    pp->usage_page = 0x01;
    /* Input report: 8 bytes (report_id=1, 1B buttons, 2B X, 1B Hat, 1B NonNullY, 2B pad) */
    pp->r[0].start = 0;
    pp->r[0].count = 4;
    pp->r[0].end = 4;
    pp->r[0].byte_length = 8;
    pp->caps_size = (USHORT)(4 * sizeof(PP_VALUE_CAPS));
    pp->number_link_collection_nodes = 1;

    /* cap 0: buttons 1..8 at byte 1, bit 0 (data indices 0..7) */
    pp->caps[0].usage_page = 0x09;
    pp->caps[0].report_id = 1;
    pp->caps[0].start_byte = 1;
    pp->caps[0].start_bit = 0;
    pp->caps[0].bit_size = 1;
    pp->caps[0].report_count = 8;
    pp->caps[0].total_bits = 8;
    pp->caps[0].bit_field = 0x02;
    pp->caps[0].end_byte = 2;
    pp->caps[0].flags = PP_CAPS_BUTTON | PP_CAPS_ABSOLUTE | PP_CAPS_RANGE;
    pp->caps[0].usage_min = 1;
    pp->caps[0].usage_max = 8;
    pp->caps[0].data_index_min = 0;
    pp->caps[0].data_index_max = 7;

    /* cap 1: signed 16-bit X axis (0x30) at byte 2, logical -32768..32767 -> physical -1000..1000 */
    pp->caps[1].usage_page = 0x01;
    pp->caps[1].report_id = 1;
    pp->caps[1].start_byte = 2;
    pp->caps[1].start_bit = 0;
    pp->caps[1].bit_size = 16;
    pp->caps[1].report_count = 1;
    pp->caps[1].total_bits = 16;
    pp->caps[1].bit_field = 0x02;
    pp->caps[1].end_byte = 4;
    pp->caps[1].flags = PP_CAPS_ABSOLUTE;
    pp->caps[1].usage_min = 0x30;
    pp->caps[1].usage_max = 0x30;
    pp->caps[1].data_index_min = 8;
    pp->caps[1].data_index_max = 8;
    pp->caps[1].logical_min = -32768;
    pp->caps[1].logical_max = 32767;
    pp->caps[1].physical_min = -1000;
    pp->caps[1].physical_max = 1000;

    /* cap 2: Hat switch (0x39) at byte 4, 4-bit, HasNull=1 (bit_field & 0x40), logical 1..8 -> physical 0..315 */
    pp->caps[2].usage_page = 0x01;
    pp->caps[2].report_id = 1;
    pp->caps[2].start_byte = 4;
    pp->caps[2].start_bit = 0;
    pp->caps[2].bit_size = 4;
    pp->caps[2].report_count = 1;
    pp->caps[2].total_bits = 4;
    pp->caps[2].bit_field = 0x42; /* Variable | NullState */
    pp->caps[2].end_byte = 5;
    pp->caps[2].flags = PP_CAPS_ABSOLUTE;
    pp->caps[2].usage_min = 0x39;
    pp->caps[2].usage_max = 0x39;
    pp->caps[2].data_index_min = 9;
    pp->caps[2].data_index_max = 9;
    pp->caps[2].logical_min = 1;
    pp->caps[2].logical_max = 8;
    pp->caps[2].physical_min = 0;
    pp->caps[2].physical_max = 315;

    /* cap 3: Non-null 4-bit Y (0x31) at byte 5, HasNull=0, logical 1..8 -> physical 0..70 */
    pp->caps[3].usage_page = 0x01;
    pp->caps[3].report_id = 1;
    pp->caps[3].start_byte = 5;
    pp->caps[3].start_bit = 0;
    pp->caps[3].bit_size = 4;
    pp->caps[3].report_count = 1;
    pp->caps[3].total_bits = 4;
    pp->caps[3].bit_field = 0x02; /* Variable, NO NullState */
    pp->caps[3].end_byte = 6;
    pp->caps[3].flags = PP_CAPS_ABSOLUTE;
    pp->caps[3].usage_min = 0x31;
    pp->caps[3].usage_max = 0x31;
    pp->caps[3].data_index_min = 10;
    pp->caps[3].data_index_max = 10;
    pp->caps[3].logical_min = 1;
    pp->caps[3].logical_max = 8;
    pp->caps[3].physical_min = 0;
    pp->caps[3].physical_max = 70;

    pp->nodes[0].usage = 0x05;
    pp->nodes[0].usage_page = 0x01;
    pp->nodes[0].collection_type = 1;
}

typedef struct {
    BYTE  buf[32];
    ULONG n;
} SCAN_BUF;

static BOOLEAN scan_cb(PVOID ctx, PCHAR codes, ULONG len)
{
    SCAN_BUF *sb = (SCAN_BUF *)ctx;
    for (ULONG i = 0; i < len && sb->n < sizeof(sb->buf); i++)
        sb->buf[sb->n++] = (BYTE)codes[i];
    return TRUE;
}

static void test_hid(void)
{
    HMODULE h = LoadLibraryA("hid.dll");
    CHECK(h != NULL, "LoadLibrary(hid.dll)");
    if (!h) return;

    fn_GetCaps            pGetCaps   = (fn_GetCaps)(void *)GetProcAddress(h, "HidP_GetCaps");
    fn_GetLinkNodes       pGetNodes  = (fn_GetLinkNodes)(void *)GetProcAddress(h, "HidP_GetLinkCollectionNodes");
    fn_GetUsageValue      pGetVal    = (fn_GetUsageValue)(void *)GetProcAddress(h, "HidP_GetUsageValue");
    fn_GetScaledUsageValue pGetScal  = (fn_GetScaledUsageValue)(void *)GetProcAddress(h, "HidP_GetScaledUsageValue");
    fn_SetUsageValue      pSetVal    = (fn_SetUsageValue)(void *)GetProcAddress(h, "HidP_SetUsageValue");
    fn_SetScaledUsageValue pSetScal  = (fn_SetScaledUsageValue)(void *)GetProcAddress(h, "HidP_SetScaledUsageValue");
    fn_GetUsages          pGetUsg    = (fn_GetUsages)(void *)GetProcAddress(h, "HidP_GetUsages");
    fn_InitReportForID    pInitID    = (fn_InitReportForID)(void *)GetProcAddress(h, "HidP_InitializeReportForID");
    fn_GetData            pGetData   = (fn_GetData)(void *)GetProcAddress(h, "HidP_GetData");
    fn_SetData            pSetData   = (fn_SetData)(void *)GetProcAddress(h, "HidP_SetData");
    fn_TranslateScan      pXlate     = (fn_TranslateScan)(void *)GetProcAddress(h, "HidP_TranslateUsagesToI8042ScanCodes");
    CHECK(pGetCaps && pGetNodes && pGetVal && pGetScal && pSetVal && pSetScal &&
          pGetUsg && pInitID && pGetData && pSetData && pXlate, "hid.dll exports");
    if (!pGetCaps || !pGetNodes || !pGetVal || !pGetScal || !pSetVal || !pSetScal ||
        !pGetUsg || !pInitID || !pGetData || !pSetData || !pXlate) return;

    PP_GAMEPAD pp;
    init_gamepad_pp(&pp);

    /* --- S124-OPEN-25: pp_valid accepts unaligned caps_size when caps/nodes are readable --- */
    {
        BYTE caps_out[64];
        PP_GAMEPAD pp_csz = pp;
        pp_csz.caps_size = 0x10;
        HID_NTSTATUS st = pGetCaps(&pp_csz, caps_out);
        CHECK(st == HIDP_STATUS_SUCCESS, "OPEN-25: caps_size=0x10 expected 0x00110000 got 0x%08lx", (unsigned long)st);

        /* Odd unaligned caps_size + GetLinkCollectionNodes must stay alignment-safe */
        PP_GAMEPAD pp_odd = pp;
        pp_odd.caps_size = 0x11;
        TEST_HIDP_LINK_NODE lnodes[2];
        ULONG nl = 2;
        CHECK(pGetCaps(&pp_odd, caps_out) == HIDP_STATUS_SUCCESS, "OPEN-25: odd caps_size GetCaps");
        CHECK(pGetNodes(lnodes, &nl, &pp_odd) == HIDP_STATUS_SUCCESS && nl == 1, "OPEN-25: odd caps_size GetLinkNodes");

        /* Guard-page truncated caps/nodes must still fail HIDP_STATUS_INVALID_PREPARSED_DATA */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc");
        if (pg) {
            DWORD oldp = 0;
            VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
            BYTE *edge = pg + 4096 - 0x2C;
            memcpy(edge, &pp, 0x2C); /* caps[0..3] fall in PAGE_NOACCESS */
            CHECK(pGetCaps(edge, caps_out) == HIDP_STATUS_INVALID_PREPARSED_DATA,
                  "OPEN-25: guard-page truncated caps must return INVALID_PREPARSED_DATA");
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* --- S124-OPEN-26 (P0): HidP_GetScaledUsageValue HasNull, no error clobber, type precedence --- */
    {
        char rpt[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        CHECK(pSetVal(0, 0x01, 0, 0x30, 0xFF00u, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "SetUsageValue X");
        ULONG raw = 0;
        LONG scaled = 12345;
        CHECK(pGetVal(0, 0x01, 0, 0x30, &raw, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && raw == 0xFF00u,
              "GetUsageValue X raw=0x%lx", (unsigned long)raw);
        CHECK(pGetScal(0, 0x01, 0, 0x30, &scaled, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && scaled == -8,
              "GetScaledUsageValue X scaled=%ld (want -8)", (long)scaled);

        /* Hat switch: raw 3 -> 90; raw 0 / 15 -> HIDP_STATUS_NULL (0x80110001) + *val = 0 */
        CHECK(pSetVal(0, 0x01, 0, 0x39, 3, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "SetUsageValue Hat=3");
        LONG hv = 999;
        CHECK(pGetScal(0, 0x01, 0, 0x39, &hv, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && hv == 90,
              "Hat=3 scaled=%ld (want 90)", (long)hv);

        CHECK(pSetVal(0, 0x01, 0, 0x39, 0, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "SetUsageValue Hat=0");
        hv = 999;
        HID_NTSTATUS st0 = pGetScal(0, 0x01, 0, 0x39, &hv, &pp, rpt, 8);
        CHECK(st0 == HIDP_STATUS_NULL && hv == 0,
              "OPEN-26: Hat=0 expected HIDP_STATUS_NULL/0 got 0x%08lx/%ld", (unsigned long)st0, (long)hv);

        CHECK(pSetVal(0, 0x01, 0, 0x39, 15, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "SetUsageValue Hat=15");
        hv = 777;
        HID_NTSTATUS st15 = pGetScal(0, 0x01, 0, 0x39, &hv, &pp, rpt, 8);
        CHECK(st15 == HIDP_STATUS_NULL && hv == 0,
              "OPEN-26: Hat=15 expected HIDP_STATUS_NULL/0 got 0x%08lx/%ld", (unsigned long)st15, (long)hv);

        /* Non-null cap out of range must still return HIDP_STATUS_VALUE_OUT_OF_RANGE */
        CHECK(pSetVal(0, 0x01, 0, 0x31, 0, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "SetUsageValue NonNullY=0");
        LONG yv = 555;
        HID_NTSTATUS sty = pGetScal(0, 0x01, 0, 0x31, &yv, &pp, rpt, 8);
        CHECK(sty == HIDP_STATUS_VALUE_OUT_OF_RANGE,
              "OPEN-26: NonNullY=0 expected VALUE_OUT_OF_RANGE got 0x%08lx", (unsigned long)sty);

        /* Error calls MUST NOT clobber *value, and type must precede len */
        scaled = -8;
        HID_NTSTATUS st_blen = pGetScal(0, 0x01, 0, 0x30, &scaled, &pp, rpt, 4);
        CHECK(st_blen == HIDP_STATUS_INVALID_REPORT_LENGTH && scaled == -8,
              "OPEN-26: bad len st=0x%08lx scaled=%ld (must keep -8)", (unsigned long)st_blen, (long)scaled);
        HID_NTSTATUS st_bt0 = pGetScal(3, 0x01, 0, 0x30, &scaled, &pp, rpt, 0);
        CHECK(st_bt0 == HIDP_STATUS_INVALID_REPORT_TYPE && scaled == -8,
              "OPEN-26: type=3 len=0 st=0x%08lx scaled=%ld (want INVALID_REPORT_TYPE/-8)",
              (unsigned long)st_bt0, (long)scaled);

        /* Sibling type-before-len precedence */
        ULONG ucnt = 4;
        HID_USAGE usg[4];
        TEST_HIDP_DATA gd[4];
        CHECK(pGetVal(3, 0x01, 0, 0x30, &raw, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "GetUsageValue type>len");
        CHECK(pSetVal(3, 0x01, 0, 0x30, 0, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "SetUsageValue type>len");
        CHECK(pSetScal(3, 0x01, 0, 0x30, 0, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "SetScaledUsageValue type>len");
        CHECK(pGetUsg(3, 0x09, 0, usg, &ucnt, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "GetUsages type>len");
        CHECK(pInitID(3, 1, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "InitReportForID type>len");
        CHECK(pGetData(3, gd, &ucnt, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "GetData type>len");
        CHECK(pSetData(3, gd, &ucnt, &pp, rpt, 0) == HIDP_STATUS_INVALID_REPORT_TYPE, "SetData type>len");
    }

    /* --- S124-OPEN-27: HidP_InitializeReportForID, SetData, GetData report-ID semantics --- */
    {
        char rpt[8];
        memset(rpt, 0xAA, sizeof(rpt));
        CHECK(pInitID(0, 1, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && rpt[0] == 1 && rpt[1] == 0 && rpt[7] == 0,
              "OPEN-27: InitReportForID(1)");

        /* Missing ID 9 must zero report before returning REPORT_DOES_NOT_EXIST */
        rpt[1] = 0x55;
        HID_NTSTATUS st_noid = pInitID(0, 9, &pp, rpt, 8);
        CHECK(st_noid == HIDP_STATUS_REPORT_DOES_NOT_EXIST && rpt[0] == 0 && rpt[1] == 0,
              "OPEN-27: InitReportForID(9) st=0x%08lx rpt[0]=%u rpt[1]=%u",
              (unsigned long)st_noid, (unsigned)(BYTE)rpt[0], (unsigned)(BYTE)rpt[1]);

        /* With rpt[0]==0 on ReportID=1 descriptor: SetData(0) -> DOES_NOT_EXIST; SetData(2) -> INCOMPATIBLE_REPORT_ID */
        TEST_HIDP_DATA d[2];
        memset(d, 0, sizeof(d));
        d[0].DataIndex = 2; d[0].On = 1;
        d[1].DataIndex = 8; d[1].RawValue = 0x1234;
        ULONG n0 = 0, n2 = 2;
        CHECK(pSetData(0, d, &n0, &pp, rpt, 8) == HIDP_STATUS_REPORT_DOES_NOT_EXIST, "OPEN-27: SetData(n=0)");
        HID_NTSTATUS st_sd = pSetData(0, d, &n2, &pp, rpt, 8);
        CHECK(st_sd == HIDP_STATUS_INCOMPATIBLE_REPORT_ID && n2 == 0,
              "OPEN-27: SetData(rpt[0]=0) st=0x%08lx n=%lu (want C011000A/0)", (unsigned long)st_sd, (unsigned long)n2);

        /* With rpt[0]==0 on ReportID=1 descriptor: GetData returns SUCCESS with *n = 0 */
        TEST_HIDP_DATA out[16];
        ULONG ng1 = 1, ng16 = 16;
        HID_NTSTATUS st_gd1 = pGetData(0, out, &ng1, &pp, rpt, 8);
        HID_NTSTATUS st_gd16 = pGetData(0, out, &ng16, &pp, rpt, 8);
        CHECK(st_gd1 == HIDP_STATUS_SUCCESS && ng1 == 0,
              "OPEN-27: GetData(rpt[0]=0, cap=1) st=0x%08lx n=%lu", (unsigned long)st_gd1, (unsigned long)ng1);
        CHECK(st_gd16 == HIDP_STATUS_SUCCESS && ng16 == 0,
              "OPEN-27: GetData(rpt[0]=0, cap=16) st=0x%08lx n=%lu", (unsigned long)st_gd16, (unsigned long)ng16);

        /* Valid ReportID=1 SetData + GetData round-trip still works */
        CHECK(pInitID(0, 1, &pp, rpt, 8) == HIDP_STATUS_SUCCESS, "OPEN-27: re-init ID 1");
        n2 = 2;
        CHECK(pSetData(0, d, &n2, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && n2 == 2, "OPEN-27: SetData valid ID 1");
        ng1 = 1;
        CHECK(pGetData(0, out, &ng1, &pp, rpt, 8) == HIDP_STATUS_BUFFER_TOO_SMALL && ng1 == 4,
              "OPEN-27: GetData(ID=1, cap=1) got n=%lu", (unsigned long)ng1);
        ng16 = 16;
        CHECK(pGetData(0, out, &ng16, &pp, rpt, 8) == HIDP_STATUS_SUCCESS && ng16 == 4,
              "OPEN-27: GetData(ID=1, cap=16) got n=%lu", (unsigned long)ng16);
        int found_btn = 0, found_x = 0;
        for (ULONG i = 0; i < ng16; i++) {
            if (out[i].DataIndex == 2 && out[i].RawValue == 1) found_btn = 1;
            if (out[i].DataIndex == 8 && out[i].RawValue == 0x1234) found_x = 1;
        }
        CHECK(found_btn && found_x, "OPEN-27: GetData(ID=1) values btn=%d x=%d", found_btn, found_x);
    }

    /* --- S124-OPEN-28: Pause (0x48) emits 3B Make {E1,1D,45} and 3B Break {E1,9D,C5} --- */
    {
        HID_USAGE u_pause = 0x48, u_lctrl = 0xE0;
        ULONG mods = 0;
        SCAN_BUF sb;

        memset(&sb, 0, sizeof(sb));
        CHECK(pXlate(&u_pause, 1, 1 /* Make */, &mods, scan_cb, &sb) == HIDP_STATUS_SUCCESS, "Pause Make status");
        CHECK(sb.n == 3 && sb.buf[0] == 0xE1 && sb.buf[1] == 0x1D && sb.buf[2] == 0x45,
              "OPEN-28: Pause Make expected 3B E1 1D 45 got n=%lu (%02X %02X %02X)",
              (unsigned long)sb.n, sb.buf[0], sb.buf[1], sb.buf[2]);

        memset(&sb, 0, sizeof(sb));
        CHECK(pXlate(&u_pause, 1, 0 /* Break */, &mods, scan_cb, &sb) == HIDP_STATUS_SUCCESS, "Pause Break status");
        CHECK(sb.n == 3 && sb.buf[0] == 0xE1 && sb.buf[1] == 0x9D && sb.buf[2] == 0xC5,
              "OPEN-28: Pause Break expected 3B E1 9D C5 got n=%lu (%02X %02X %02X)",
              (unsigned long)sb.n, sb.buf[0], sb.buf[1], sb.buf[2]);

        /* Ctrl+Pause Break sequence preserved */
        memset(&sb, 0, sizeof(sb));
        CHECK(pXlate(&u_lctrl, 1, 1, &mods, scan_cb, &sb) == HIDP_STATUS_SUCCESS, "LCtrl Make");
        memset(&sb, 0, sizeof(sb));
        CHECK(pXlate(&u_pause, 1, 1, &mods, scan_cb, &sb) == HIDP_STATUS_SUCCESS, "Ctrl+Pause Make");
        CHECK(sb.n == 4 && sb.buf[0] == 0xE0 && sb.buf[1] == 0x46 && sb.buf[2] == 0xE0 && sb.buf[3] == 0xC6,
              "OPEN-28: Ctrl+Pause Make expected 4B E0 46 E0 C6 got n=%lu", (unsigned long)sb.n);
    }

    FreeLibrary(h);
}

/* ---- Minimal ODBC ABI definitions ---- */
typedef short      SQLRETURN;
typedef short      SQLSMALLINT;
typedef unsigned short SQLUSMALLINT;
typedef int        SQLINTEGER;
typedef unsigned int SQLUINTEGER;
typedef intptr_t   SQLLEN;
typedef void      *SQLHANDLE;
typedef void      *SQLPOINTER;

#define SQL_SUCCESS           0
#define SQL_SUCCESS_WITH_INFO 1
#define SQL_NO_DATA           100
#define SQL_ERROR             (-1)
#define SQL_NTS               (-3)
#define SQL_HANDLE_ENV        1
#define SQL_HANDLE_DBC        2
#define SQL_ATTR_ODBC_VERSION 200
#define SQL_ATTR_CURRENT_CATALOG 109
#define SQL_ATTR_CONNECTION_DEAD 1209
#define SQL_DIAG_RETURNCODE   1
#define SQL_DIAG_NUMBER       2
#define SQL_DIAG_ROW_COUNT    3
#define SQL_DIAG_CURSOR_ROW_COUNT (-1249)
#define SQL_FETCH_NEXT        1
#define SQL_FETCH_FIRST       2
#define SQL_FETCH_FIRST_USER  31

typedef SQLRETURN (WINAPI *fn_SQLAllocHandle)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
typedef SQLRETURN (WINAPI *fn_SQLFreeHandle)(SQLSMALLINT, SQLHANDLE);
typedef SQLRETURN (WINAPI *fn_SQLSetEnvAttr)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
typedef SQLRETURN (WINAPI *fn_SQLGetEnvAttr)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
typedef SQLRETURN (WINAPI *fn_SQLSetConnectAttrW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
typedef SQLRETURN (WINAPI *fn_SQLSetConnectAttrA)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
typedef SQLRETURN (WINAPI *fn_SQLGetConnectAttrW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
typedef SQLRETURN (WINAPI *fn_SQLGetConnectAttrA)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
typedef SQLRETURN (WINAPI *fn_SQLGetDiagRecW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, WCHAR *, SQLINTEGER *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLGetDiagRecA)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, char *, SQLINTEGER *, char *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLGetDiagFieldW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLGetDiagFieldA)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLErrorW)(SQLHANDLE, SQLHANDLE, SQLHANDLE, WCHAR *, SQLINTEGER *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLErrorA)(SQLHANDLE, SQLHANDLE, SQLHANDLE, char *, SQLINTEGER *, char *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLDataSourcesW)(SQLHANDLE, SQLUSMALLINT, WCHAR *, SQLSMALLINT, SQLSMALLINT *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLDataSourcesA)(SQLHANDLE, SQLUSMALLINT, char *, SQLSMALLINT, SQLSMALLINT *, char *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLDriversW)(SQLHANDLE, SQLUSMALLINT, WCHAR *, SQLSMALLINT, SQLSMALLINT *, WCHAR *, SQLSMALLINT, SQLSMALLINT *);
typedef SQLRETURN (WINAPI *fn_SQLDriversA)(SQLHANDLE, SQLUSMALLINT, char *, SQLSMALLINT, SQLSMALLINT *, char *, SQLSMALLINT, SQLSMALLINT *);

static void test_odbc(void)
{
    HMODULE m = LoadLibraryA("odbc32.dll");
    CHECK(m != NULL, "LoadLibrary(odbc32.dll)");
    if (!m) return;

    fn_SQLAllocHandle     pAlloc    = (fn_SQLAllocHandle)(void *)GetProcAddress(m, "SQLAllocHandle");
    fn_SQLFreeHandle      pFree     = (fn_SQLFreeHandle)(void *)GetProcAddress(m, "SQLFreeHandle");
    fn_SQLSetEnvAttr      pSetEnv   = (fn_SQLSetEnvAttr)(void *)GetProcAddress(m, "SQLSetEnvAttr");
    fn_SQLGetEnvAttr      pGetEnv   = (fn_SQLGetEnvAttr)(void *)GetProcAddress(m, "SQLGetEnvAttr");
    fn_SQLSetConnectAttrW pSetConnW = (fn_SQLSetConnectAttrW)(void *)GetProcAddress(m, "SQLSetConnectAttrW");
    fn_SQLSetConnectAttrA pSetConnA = (fn_SQLSetConnectAttrA)(void *)GetProcAddress(m, "SQLSetConnectAttrA");
    fn_SQLGetConnectAttrW pGetConnW = (fn_SQLGetConnectAttrW)(void *)GetProcAddress(m, "SQLGetConnectAttrW");
    fn_SQLGetConnectAttrA pGetConnA = (fn_SQLGetConnectAttrA)(void *)GetProcAddress(m, "SQLGetConnectAttrA");
    fn_SQLGetDiagRecW     pDiagRecW = (fn_SQLGetDiagRecW)(void *)GetProcAddress(m, "SQLGetDiagRecW");
    fn_SQLGetDiagRecA     pDiagRecA = (fn_SQLGetDiagRecA)(void *)GetProcAddress(m, "SQLGetDiagRecA");
    fn_SQLGetDiagFieldW   pDiagFldW = (fn_SQLGetDiagFieldW)(void *)GetProcAddress(m, "SQLGetDiagFieldW");
    fn_SQLGetDiagFieldA   pDiagFldA = (fn_SQLGetDiagFieldA)(void *)GetProcAddress(m, "SQLGetDiagFieldA");
    fn_SQLErrorW          pErrW     = (fn_SQLErrorW)(void *)GetProcAddress(m, "SQLErrorW");
    fn_SQLErrorA          pErrA     = (fn_SQLErrorA)(void *)GetProcAddress(m, "SQLError");
    fn_SQLDataSourcesW    pDsnW     = (fn_SQLDataSourcesW)(void *)GetProcAddress(m, "SQLDataSourcesW");
    fn_SQLDataSourcesA    pDsnA     = (fn_SQLDataSourcesA)(void *)GetProcAddress(m, "SQLDataSourcesA");
    fn_SQLDriversW        pDrvW     = (fn_SQLDriversW)(void *)GetProcAddress(m, "SQLDriversW");
    fn_SQLDriversA        pDrvA     = (fn_SQLDriversA)(void *)GetProcAddress(m, "SQLDriversA");
    CHECK(pAlloc && pFree && pSetEnv && pGetEnv && pSetConnW && pSetConnA && pGetConnW && pGetConnA &&
          pDiagRecW && pDiagRecA && pDiagFldW && pDiagFldA && pErrW && pErrA &&
          pDsnW && pDsnA && pDrvW && pDrvA, "odbc32 exports");
    if (!pAlloc || !pFree || !pSetEnv || !pGetEnv || !pSetConnW || !pSetConnA || !pGetConnW || !pGetConnA ||
        !pDiagRecW || !pDiagRecA || !pDiagFldW || !pDiagFldA || !pErrW || !pErrA ||
        !pDsnW || !pDsnA || !pDrvW || !pDrvA) return;

    SQLHANDLE env = NULL, dbc = NULL;
    WCHAR st[8] = {0}, msg[256] = {0};
    char  sta[8] = {0}, msga[256] = {0};
    SQLINTEGER nat = 0;
    SQLSMALLINT tl = 0;

    CHECK(pAlloc(SQL_HANDLE_ENV, NULL, &env) == SQL_SUCCESS && env, "AllocHandle(ENV)");

    /* --- S124-OPEN-29: SQLGetEnvAttr(ODBC_VERSION) before version set -> SQL_ERROR + HY010 --- */
    {
        SQLUINTEGER v = 99;
        SQLINTEGER sl = -1;
        SQLRETURN rc = pGetEnv(env, SQL_ATTR_ODBC_VERSION, &v, 0, &sl);
        CHECK(rc == SQL_ERROR && v == 99 && sl == -1,
              "OPEN-29: GetEnvAttr(ODBC_VERSION) before set rc=%d v=%u sl=%d (want -1/99/-1)", rc, v, sl);
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0,
              "OPEN-29: expected HY010 got %ls", st);
    }

    /* --- S124-OPEN-31 & OPEN-32 on ENV with active HY010 diag --- */
    {
        /* NULL MessageText size query -> SQL_SUCCESS (not SQL_SUCCESS_WITH_INFO) */
        tl = 0;
        SQLRETURN rc_nw = pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, NULL, 0, &tl);
        CHECK(rc_nw == SQL_SUCCESS && tl > 0, "OPEN-31: GetDiagRecW(NULL,0) rc=%d tl=%d (want 0/>0)", rc_nw, tl);
        SQLSMALLINT tla = 0;
        SQLRETURN rc_na = pDiagRecA(SQL_HANDLE_ENV, env, 1, sta, &nat, NULL, 0, &tla);
        CHECK(rc_na == SQL_SUCCESS && tla > 0, "OPEN-31: GetDiagRecA(NULL,0) rc=%d tl=%d (want 0/>0)", rc_na, tla);

        /* Non-NULL tiny buffer -> SQL_SUCCESS_WITH_INFO + NUL terminated */
        WCHAR sm[4] = { 0x55, 0x55, 0x55, 0x55 };
        SQLSMALLINT tl_sm = 0;
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, sm, 4, &tl_sm) == SQL_SUCCESS_WITH_INFO &&
              tl_sm == tl && sm[3] == 0, "OPEN-31: GetDiagRecW tiny buffer");

        /* SQLErrorW reads record 1 without removing it from SQLGetDiagRecW, then advances cursor */
        CHECK(pErrW(env, NULL, NULL, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0,
              "OPEN-31: SQLErrorW #1");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY010") == 0,
              "OPEN-31: SQLGetDiagRecW after SQLErrorW must still return SQL_SUCCESS");
        CHECK(pErrW(env, NULL, NULL, st, &nat, msg, 256, &tl) == SQL_NO_DATA,
              "OPEN-31: SQLErrorW #2 should return SQL_NO_DATA");

        /* S124-OPEN-32: SQL_DIAG_ROW_COUNT / CURSOR_ROW_COUNT rejected on ENV */
        SQLLEN rcnt = -1;
        SQLSMALLINT sl = 0;
        CHECK(pDiagFldW(SQL_HANDLE_ENV, env, 0, SQL_DIAG_ROW_COUNT, &rcnt, 0, &sl) == SQL_ERROR,
              "OPEN-32: GetDiagFieldW(ENV, ROW_COUNT) must fail SQL_ERROR");
        CHECK(pDiagFldA(SQL_HANDLE_ENV, env, 0, SQL_DIAG_ROW_COUNT, &rcnt, 0, &sl) == SQL_ERROR,
              "OPEN-32: GetDiagFieldA(ENV, ROW_COUNT) must fail SQL_ERROR");
        CHECK(pDiagFldW(SQL_HANDLE_ENV, env, 0, SQL_DIAG_CURSOR_ROW_COUNT, &rcnt, 0, &sl) == SQL_ERROR,
              "OPEN-32: GetDiagFieldW(ENV, CURSOR_ROW_COUNT) must fail SQL_ERROR");
        SQLINTEGER num = -1;
        CHECK(pDiagFldW(SQL_HANDLE_ENV, env, 0, SQL_DIAG_NUMBER, &num, 0, &sl) == SQL_SUCCESS && num == 1,
              "OPEN-32: GetDiagFieldW(ENV, NUMBER) still succeeds");

        /* Trigger a fresh error to verify clear_diags resets sqlerror_cursor + SQLErrorA parity */
        CHECK(pGetEnv(env, SQL_ATTR_ODBC_VERSION, &nat, 0, NULL) == SQL_ERROR, "re-trigger HY010");
        CHECK(pErrA(env, NULL, NULL, sta, &nat, msga, 256, &tla) == SQL_SUCCESS && strcmp(sta, "HY010") == 0,
              "OPEN-31: SQLErrorA after reset");
        CHECK(pDiagRecA(SQL_HANDLE_ENV, env, 1, sta, &nat, msga, 256, &tla) == SQL_SUCCESS && strcmp(sta, "HY010") == 0,
              "OPEN-31: SQLGetDiagRecA after SQLErrorA still returns SQL_SUCCESS");
        CHECK(pErrA(env, NULL, NULL, sta, &nat, msga, 256, &tla) == SQL_NO_DATA,
              "OPEN-31: SQLErrorA #2 returns SQL_NO_DATA");
    }

    CHECK(pSetEnv(env, SQL_ATTR_ODBC_VERSION, (SQLPOINTER)(uintptr_t)3, 0) == SQL_SUCCESS, "SetEnvAttr(ODBC3)");

    /* --- S124-OPEN-33: SQLDataSourcesW/A & SQLDriversW/A negative BufferLength -> HY090 before SQL_NO_DATA --- */
    {
        WCHAR w1[64], w2[64];
        char  a1[64], a2[64];
        SQLSMALLINT l1 = 0, l2 = 0;

        CHECK(pDsnW(env, SQL_FETCH_FIRST_USER, w1, -1, &l1, w2, 64, &l2) == SQL_ERROR,
              "OPEN-33: SQLDataSourcesW(len1=-1) must fail");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY090") == 0,
              "OPEN-33: SQLDataSourcesW(len1=-1) expected HY090 got %ls", st);

        CHECK(pDsnW(env, SQL_FETCH_FIRST_USER, w1, 64, &l1, w2, -1, &l2) == SQL_ERROR,
              "OPEN-33: SQLDataSourcesW(len2=-1) must fail");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY090") == 0,
              "OPEN-33: SQLDataSourcesW(len2=-1) expected HY090 got %ls", st);

        CHECK(pDsnA(env, SQL_FETCH_FIRST_USER, a1, -1, &l1, a2, 64, &l2) == SQL_ERROR,
              "OPEN-33: SQLDataSourcesA(len1=-1) must fail");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY090") == 0,
              "OPEN-33: SQLDataSourcesA(len1=-1) expected HY090 got %ls", st);

        /* Bad direction still precedes negative length (HY103 before HY090) */
        CHECK(pDsnW(env, 99, w1, -1, &l1, w2, 64, &l2) == SQL_ERROR, "OPEN-33: bad dir + neg len");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY103") == 0,
              "OPEN-33: bad dir expected HY103 got %ls", st);

        /* SQLDriversW/A negative length -> HY090 */
        CHECK(pDrvW(env, SQL_FETCH_FIRST, w1, -1, &l1, w2, 64, &l2) == SQL_ERROR,
              "OPEN-33: SQLDriversW(len1=-1)");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY090") == 0,
              "OPEN-33: SQLDriversW(len1=-1) expected HY090 got %ls", st);
        CHECK(pDrvA(env, SQL_FETCH_FIRST, a1, 64, &l1, a2, -1, &l2) == SQL_ERROR,
              "OPEN-33: SQLDriversA(len2=-1)");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"HY090") == 0,
              "OPEN-33: SQLDriversA(len2=-1) expected HY090 got %ls", st);
    }

    /* --- S124-OPEN-31 (SQLDriversW/A NULL size query -> SQL_SUCCESS) --- */
    {
        SQLSMALLINT l1 = 0, l2 = 0;
        SQLRETURN rcw = pDrvW(env, SQL_FETCH_FIRST, NULL, 0, &l1, NULL, 0, &l2);
        CHECK(rcw == SQL_SUCCESS && l1 > 0 && l2 > 0,
              "OPEN-31: SQLDriversW(NULL,0,NULL,0) rc=%d l1=%d l2=%d (want 0/>0/>0)", rcw, l1, l2);
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_NO_DATA,
              "OPEN-31: SQLDriversW(NULL,0) must not push 01004 diag");

        l1 = l2 = 0;
        SQLRETURN rca = pDrvA(env, SQL_FETCH_FIRST, NULL, 0, &l1, NULL, 0, &l2);
        CHECK(rca == SQL_SUCCESS && l1 > 0 && l2 > 0,
              "OPEN-31: SQLDriversA(NULL,0,NULL,0) rc=%d l1=%d l2=%d (want 0/>0/>0)", rca, l1, l2);
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_NO_DATA,
              "OPEN-31: SQLDriversA(NULL,0) must not push 01004 diag");

        /* Non-NULL small buffer still returns SQL_SUCCESS_WITH_INFO + 01004 */
        WCHAR d1[4], d2[4];
        CHECK(pDrvW(env, SQL_FETCH_FIRST, d1, 4, &l1, d2, 4, &l2) == SQL_SUCCESS_WITH_INFO,
              "OPEN-31: SQLDriversW small buffer");
        CHECK(pDiagRecW(SQL_HANDLE_ENV, env, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"01004") == 0,
              "OPEN-31: SQLDriversW small buffer expected 01004 got %ls", st);
    }

    /* --- S124-OPEN-30 & OPEN-32 on unconnected DBC --- */
    CHECK(pAlloc(SQL_HANDLE_DBC, env, &dbc) == SQL_SUCCESS && dbc, "AllocHandle(DBC)");
    {
        /* SQLSetConnectAttrW/A(SQL_ATTR_CONNECTION_DEAD) succeeds on unconnected DBC */
        CHECK(pSetConnW(dbc, SQL_ATTR_CONNECTION_DEAD, (SQLPOINTER)(uintptr_t)1, 0) == SQL_SUCCESS,
              "OPEN-30: SetConnectAttrW(CONNECTION_DEAD) unconnected must return SQL_SUCCESS");
        CHECK(pSetConnA(dbc, SQL_ATTR_CONNECTION_DEAD, (SQLPOINTER)(uintptr_t)0, 0) == SQL_SUCCESS,
              "OPEN-30: SetConnectAttrA(CONNECTION_DEAD) unconnected must return SQL_SUCCESS");

        /* GetConnectAttrW(CONNECTION_DEAD) unconnected still fails 08003 */
        SQLUINTEGER dv = 99;
        SQLINTEGER dlen = -1;
        CHECK(pGetConnW(dbc, SQL_ATTR_CONNECTION_DEAD, &dv, sizeof(dv), &dlen) == SQL_ERROR,
              "OPEN-30: GetConnectAttrW(CONNECTION_DEAD) unconnected still fails");
        CHECK(pDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"08003") == 0,
              "OPEN-30: GetConnectAttrW(CONNECTION_DEAD) expected 08003 got %ls", st);

        /* SQL_ATTR_CURRENT_CATALOG Set + Get (W & A) on unconnected DBC */
        CHECK(pSetConnW(dbc, SQL_ATTR_CURRENT_CATALOG, (SQLPOINTER)L"testdb", SQL_NTS) == SQL_SUCCESS,
              "OPEN-30: SetConnectAttrW(CURRENT_CATALOG)");
        WCHAR cw[16] = {0};
        SQLINTEGER cl = -1;
        CHECK(pGetConnW(dbc, SQL_ATTR_CURRENT_CATALOG, cw, 6, &cl) == SQL_SUCCESS_WITH_INFO && cl == 12,
              "OPEN-30: GetConnectAttrW(CURRENT_CATALOG, 6B) cl=%d (want 12)", cl);
        CHECK(pDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"01004") == 0,
              "OPEN-30: GetConnectAttrW(CURRENT_CATALOG, 6B) expected 01004 got %ls", st);
        cl = -1;
        CHECK(pGetConnW(dbc, SQL_ATTR_CURRENT_CATALOG, cw, (SQLINTEGER)sizeof(cw), &cl) == SQL_SUCCESS &&
              cl == 12 && wcscmp(cw, L"testdb") == 0,
              "OPEN-30: GetConnectAttrW(CURRENT_CATALOG) cl=%d cw=%ls", cl, cw);

        char ca[16] = {0};
        cl = -1;
        CHECK(pGetConnA(dbc, SQL_ATTR_CURRENT_CATALOG, ca, 4, &cl) == SQL_SUCCESS_WITH_INFO && cl == 6,
              "OPEN-30: GetConnectAttrA(CURRENT_CATALOG, 4B) cl=%d (want 6)", cl);
        CHECK(pDiagRecW(SQL_HANDLE_DBC, dbc, 1, st, &nat, msg, 256, &tl) == SQL_SUCCESS && wcscmp(st, L"01004") == 0,
              "OPEN-30: GetConnectAttrA(CURRENT_CATALOG, 4B) expected 01004 got %ls", st);
        cl = -1;
        CHECK(pGetConnA(dbc, SQL_ATTR_CURRENT_CATALOG, ca, (SQLINTEGER)sizeof(ca), &cl) == SQL_SUCCESS &&
              cl == 6 && strcmp(ca, "testdb") == 0,
              "OPEN-30: GetConnectAttrA(CURRENT_CATALOG) cl=%d ca=%s", cl, ca);

        /* OPEN-32 on DBC too */
        SQLLEN rcnt = -1;
        SQLSMALLINT sl = 0;
        CHECK(pDiagFldW(SQL_HANDLE_DBC, dbc, 0, SQL_DIAG_ROW_COUNT, &rcnt, 0, &sl) == SQL_ERROR,
              "OPEN-32: GetDiagFieldW(DBC, ROW_COUNT) must fail SQL_ERROR");
    }

    CHECK(pFree(SQL_HANDLE_DBC, dbc) == SQL_SUCCESS, "FreeHandle(DBC)");
    CHECK(pFree(SQL_HANDLE_ENV, env) == SQL_SUCCESS, "FreeHandle(ENV)");
    FreeLibrary(m);
}

int main(void)
{
    test_hid();
    test_odbc();
    if (g_fail) {
        fprintf(stderr, "TEST_S124_W5_HID_ODBC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S124_W5_HID_ODBC_1440 OK\n");
    return 0;
}

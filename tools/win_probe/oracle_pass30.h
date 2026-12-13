/*
 * oracle_pass30.h: Oracle Pass 30 — Win11 10.0.26100 Invariants (Waves 902-924).
 *
 *   p30.d3dc.*     (5)  D3DCreateFunctionLinkingGraph flags-before-outptr & D3DLoadModule
 *   p30.ws.*       (6)  WsCreateError ORIGINAL_ERROR_CODE, WsDateTimeToFileTime, reader/writer defaults
 *   p30.mf.*      (10)  EVR/MFSourceReader uninit COM vs NULL-arg precedence, IMF2DBuffer IsContiguousFormat,
 *                       MFCreateMediaBufferFromMediaType audio formula, TopologyID vs TopoNodeID, DisconnectOutput
 *   p30.setup.*   (10)  SetupCloseInfFile GLE=0, SetupDiGetINFClassW missing-file precedence,
 *                       SetupDiGetDriverInfoDetailW invalid-user-buffer, SetupDiLoadClassIcon,
 *                       cabinet!Extract(""), dbghelp!SymEnumSymbolsW(NULL)
 *   p30.media_ui.*(10)  ActivateAudioInterfaceAsync uninit COM, IMMDevice propstore RO SetValue,
 *                       PSCreateMemoryPropertyStore QI IMarshal, mstask CreateTrigger/GetNextRunTime,
 *                       D2D1ConvertColorSpace clamp, ID2D1Bitmap1::GetSurface on factory-owned target
 *   p30.misc.*    (12)  wldap32 init(NULL,389) & AUTO_RECONNECT=2, oledb32 CLSID_EXTENDEDERRORINFO NULL-args,
 *                       msxml6 CLSID_XMLHTTP60 pre-open send/get_status/readyState,
 *                       riched20 CreateTextServices(NULL), rpcrt4 UuidFromStringA,
 *                       ntdll ProcessCookie on remote child handle
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass30_all()
 */

#define P30_MISSING 0xDEADFEEDu
#define P30_VTBL(p) (*(void ***)(p))
#define P30_M(p, s, r, a) ((r (WINAPI *) a)(P30_VTBL(p)[s]))

static void p30_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P30_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p30_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P30_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static void p30_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

/* ================================================================== Common ABI structs & GUIDs */

typedef struct _P30_VARIANT {
    USHORT vt;
    USHORT r1, r2, r3;
    union {
        int64_t  llVal;
        int32_t  lVal;
        void    *byref;
        struct { void *p1; void *p2; } pad;
    } u;
} P30_VARIANT;

typedef struct _P30_PROPERTYKEY {
    GUID  fmtid;
    DWORD pid;
} P30_PROPERTYKEY;

typedef struct _P30_WS_ERROR_PROP {
    ULONG id;
    void *value;
    ULONG valueSize;
} P30_WS_ERROR_PROP;

typedef struct _P30_WS_TEXT_ENC {
    ULONG encodingType;
    ULONG charSet;
} P30_WS_TEXT_ENC;

typedef struct _P30_WS_BUF_IN {
    ULONG inputType;
    void *encodedData;
    ULONG encodedDataSize;
} P30_WS_BUF_IN;

typedef struct _P30_WS_BUF_OUT {
    ULONG outputType;
} P30_WS_BUF_OUT;

typedef struct _P30_WS_DATETIME {
    uint64_t ticks;
    uint32_t format;
} P30_WS_DATETIME;

typedef struct _P30_D2D1_COLOR_F {
    float r, g, b, a;
} P30_D2D1_COLOR_F;

typedef struct _P30_D2D1_PIXEL_FORMAT {
    UINT32 format;
    UINT32 alphaMode;
} P30_D2D1_PIXEL_FORMAT;

typedef struct _P30_D2D1_RT_PROPS {
    UINT32 type;
    P30_D2D1_PIXEL_FORMAT pixelFormat;
    float dpiX;
    float dpiY;
    UINT32 usage;
    UINT32 minLevel;
} P30_D2D1_RT_PROPS;

typedef struct _P30_D2D1_BMP_PROPS {
    P30_D2D1_PIXEL_FORMAT pixelFormat;
    float dpiX;
    float dpiY;
} P30_D2D1_BMP_PROPS;

typedef struct _P30_D2D1_SIZE_U {
    UINT32 width;
    UINT32 height;
} P30_D2D1_SIZE_U;

typedef struct _P30_TASK_TRIGGER {
    WORD  cbTriggerSize;
    WORD  Reserved1;
    WORD  wBeginYear;
    WORD  wBeginMonth;
    WORD  wBeginDay;
    WORD  wEndYear;
    WORD  wEndMonth;
    WORD  wEndDay;
    WORD  wStartHour;
    WORD  wStartMinute;
    DWORD MinutesDuration;
    DWORD MinutesInterval;
    DWORD rgFlags;
    DWORD TriggerType;
    union {
        struct { WORD DaysInterval; } Daily;
        struct { WORD WeeksInterval; WORD rgfDaysOfTheWeek; } Weekly;
        struct { DWORD rgfDays; WORD rgfMonths; } MonthlyDate;
        struct { WORD wWhichWeek; WORD rgfDaysOfTheWeek; WORD rgfMonths; } MonthlyDOW;
    } Type;
    WORD  Reserved2;
    WORD  wRandomMinutesInterval;
} P30_TASK_TRIGGER;

typedef struct _P30_CAB_ERF {
    int  erfOper;
    int  erfType;
    BOOL fError;
} P30_CAB_ERF;

typedef struct _P30_CAB_SESSION {
    int   FileSize;
    P30_CAB_ERF Error;
    void *FileList;
    int   FileCount;
    int   Operation;
    char  Destination[MAX_PATH];
    char  CurrentFile[MAX_PATH];
    char  Reserved[MAX_PATH];
    void *FilterList;
} P30_CAB_SESSION;

typedef struct _P30_OLEDB_ERRORINFO {
    HRESULT hrError;
    DWORD   dwMinor;
    GUID    clsid;
    GUID    iid;
    LONG    dispid;
} P30_OLEDB_ERRORINFO;

static const GUID p30_iid_iunk    = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p30_iid_aaich   = {0x41D949ABu,0x9862u,0x444Au,{0x80,0xF6,0xC2,0x61,0x33,0x4D,0xA5,0xEB}};
static const GUID p30_iid_imarshal= {0x00000003u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p30_iid_mf2dbuf = {0x7dc9d5f9u,0x9ed9u,0x44ecu,{0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb}};
static const GUID p30_mf_mt_major = {0x48eba18eu,0xf8c9u,0x4687u,{0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f}};
static const GUID p30_mf_audio    = {0x73647561u,0x0000u,0x0010u,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID p30_mf_blkalign = {0x322de230u,0x9eebu,0x43bdu,{0xab,0x7a,0xff,0x41,0x22,0x51,0x54,0x1d}};
static const GUID p30_mf_avgbps   = {0x1aab75c8u,0xcfefu,0x451cu,{0xab,0x95,0xac,0x03,0x4b,0x8e,0x17,0x31}};
static const GUID p30_clsid_mmdev = {0xBCDE0395u,0xE52Fu,0x467Cu,{0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E}};
static const GUID p30_iid_mmdeven = {0xA95664D2u,0x9614u,0x4F35u,{0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6}};
static const GUID p30_iid_pstore  = {0x886D8EEBu,0x8CF2u,0x4446u,{0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99}};
static const GUID p30_clsid_tsch  = {0x148BD52Au,0xA2ABu,0x11CEu,{0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03}};
static const GUID p30_clsid_task  = {0x148BD520u,0xA2ABu,0x11CEu,{0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03}};
static const GUID p30_iid_tsch    = {0x148BD527u,0xA2ABu,0x11CEu,{0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03}};
static const GUID p30_iid_itask   = {0x148BD524u,0xA2ABu,0x11CEu,{0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03}};
static const GUID p30_iid_d2dfac  = {0x06152247u,0x6f50u,0x465au,{0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07}};
static const GUID p30_iid_d2dbmp1 = {0xa898a84cu,0x3873u,0x4588u,{0xb0,0x8b,0xeb,0xbf,0x97,0x8d,0xf0,0x41}};
static const GUID p30_clsid_exter = {0xC8B522CFu,0x5CF3u,0x11CEu,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID p30_iid_errrecs = {0x0C733A67u,0x2A1Cu,0x11CEu,{0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
static const GUID p30_clsid_xhr60 = {0x88d96a0au,0xf192u,0x11d4u,{0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5}};
static const GUID p30_iid_xhr     = {0xed8c108du,0x4349u,0x11d2u,{0x91,0xa4,0x00,0xc0,0x4f,0x79,0x69,0xe8}};

/* Static dummy IUnknown / IActivateAudioInterfaceCompletionHandler (safe if async callback runs late). */
static HRESULT WINAPI p30_dummy_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &p30_iid_iunk, sizeof(GUID)) == 0 ||
                memcmp(iid, &p30_iid_aaich, sizeof(GUID)) == 0)) {
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p30_dummy_addref(void *s) { (void)s; return 1; }
static ULONG WINAPI p30_dummy_release(void *s) { (void)s; return 1; }
static HRESULT WINAPI p30_dummy_cb_done(void *s, void *op) { (void)s; (void)op; return S_OK; }
static void *p30_dummy_vtbl[4];
typedef struct _P30_DUMMY_OBJ { void **vtbl; } P30_DUMMY_OBJ;
static P30_DUMMY_OBJ g_p30_dummy = { p30_dummy_vtbl };

/* ================================================================== Thread-local SEH/VEH for uninit-COM worker */

#ifndef _MSC_VER
static volatile DWORD g_p30_wtid   = 0;
static volatile int   g_p30_warmed = 0;
static jmp_buf        g_p30_wjmp;
static volatile DWORD g_p30_wcode  = 0;

static LONG CALLBACK p30_worker_veh(EXCEPTION_POINTERS *ep)
{
    if (g_p30_warmed && GetCurrentThreadId() == g_p30_wtid) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION || c == EXCEPTION_IN_PAGE_ERROR ||
            c == EXCEPTION_DATATYPE_MISALIGNMENT || c == EXCEPTION_ILLEGAL_INSTRUCTION) {
            g_p30_warmed = 0;
            g_p30_wcode = c;
            longjmp(g_p30_wjmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define P30_WTRY(dst_hr, expr) do { \
    __try { (dst_hr) = (expr); } \
    __except (EXCEPTION_EXECUTE_HANDLER) { (dst_hr) = (HRESULT)GetExceptionCode(); } \
} while (0)
#else
#define P30_WTRY(dst_hr, expr) do { \
    if (setjmp(g_p30_wjmp) == 0) { \
        g_p30_warmed = 1; \
        (dst_hr) = (expr); \
        g_p30_warmed = 0; \
    } else { \
        (dst_hr) = (HRESULT)g_p30_wcode; \
    } \
} while (0)
#endif

typedef struct _P30_UNINIT_RES {
    HRESULT hr_evr_uninit;
    HRESULT hr_evr_null_out;
    HRESULT hr_sr_uninit;
    HRESULT hr_sr_null_src;
    HRESULT hr_sr_null_out;
    HRESULT hr_mmdev_uninit;
} P30_UNINIT_RES;

static DWORD WINAPI p30_uninit_worker(void *arg)
{
    P30_UNINIT_RES *r = (P30_UNINIT_RES *)arg;
    typedef HRESULT (WINAPI *fn_EVR)(void *, void *, const GUID *, void **, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_SR)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_AAA)(const WCHAR *, const GUID *, void *, void *, void **);
    fn_EVR pEVR = (fn_EVR)gpa("evr.dll", "MFCreateVideoMixerAndPresenter");
    fn_SR  pSR  = (fn_SR)gpa("mfreadwrite.dll", "MFCreateSourceReaderFromMediaSource");
    fn_AAA pAAA = (fn_AAA)gpa("mmdevapi.dll", "ActivateAudioInterfaceAsync");
    void *m = NULL, *p = NULL, *sr = NULL, *op = NULL;

#ifndef _MSC_VER
    g_p30_wtid = GetCurrentThreadId();
    PVOID wvh = AddVectoredExceptionHandler(1, p30_worker_veh);
#endif
    P30_WTRY(r->hr_evr_uninit,   pEVR ? pEVR(NULL, NULL, &p30_iid_iunk, &m, &p30_iid_iunk, &p) : (HRESULT)P30_MISSING);
    P30_WTRY(r->hr_evr_null_out, pEVR ? pEVR(NULL, NULL, &p30_iid_iunk, NULL, &p30_iid_iunk, NULL) : (HRESULT)P30_MISSING);
    P30_WTRY(r->hr_sr_uninit,    pSR  ? pSR(&g_p30_dummy, NULL, &sr) : (HRESULT)P30_MISSING);
    P30_WTRY(r->hr_sr_null_src,  pSR  ? pSR(NULL, NULL, &sr) : (HRESULT)P30_MISSING);
    P30_WTRY(r->hr_sr_null_out,  pSR  ? pSR(NULL, NULL, NULL) : (HRESULT)P30_MISSING);
    P30_WTRY(r->hr_mmdev_uninit, pAAA ? pAAA(L"bogus_audio_path", &p30_iid_iunk, NULL, &g_p30_dummy, &op) : (HRESULT)P30_MISSING);
#ifndef _MSC_VER
    if (wvh) RemoveVectoredExceptionHandler(wvh);
    g_p30_wtid = 0;
#endif
    p30_rel(&m); p30_rel(&p); p30_rel(&sr); p30_rel(&op);
    return 0;
}

/* ================================================================== 1. d3dcompiler */

static void probe_pass30_d3dcompiler(void *unmapped)
{
    typedef HRESULT (WINAPI *fn_FLG)(UINT, void **);
    typedef HRESULT (WINAPI *fn_LoadMod)(const void *, SIZE_T, void **);
    fn_FLG     pFLG = (fn_FLG)gpa("d3dcompiler_47.dll", "D3DCreateFunctionLinkingGraph");
    fn_LoadMod pLM  = (fn_LoadMod)gpa("d3dcompiler_47.dll", "D3DLoadModule");

    PROBE_BEGIN("p30.d3dc.flg_bad_flags_unmapped");
        _ret = pFLG ? (uint32_t)pFLG(1u, (void **)unmapped) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.d3dc.flg_null_out");
        _ret = pFLG ? (uint32_t)pFLG(0u, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.d3dc.flg_ok");
        void *g = NULL;
        _ret = pFLG ? (uint32_t)pFLG(0u, &g) : P30_MISSING;
        snprintf(_extra, sizeof(_extra), "nonnull=%d", g != NULL);
        p30_rel(&g);
    PROBE_END();

    PROBE_BEGIN("p30.d3dc.loadmod_null0");
        void *m = (void *)(uintptr_t)1u;
        _ret = pLM ? (uint32_t)pLM(NULL, 0, &m) : P30_MISSING;
        snprintf(_extra, sizeof(_extra), "out_null=%d", m == NULL);
    PROBE_END();

    PROBE_BEGIN("p30.d3dc.loadmod_garbage16");
        static const unsigned char bad[16] = "not_a_dxbc_blob";
        void *m = (void *)(uintptr_t)1u;
        _ret = pLM ? (uint32_t)pLM(bad, sizeof(bad), &m) : P30_MISSING;
        snprintf(_extra, sizeof(_extra), "out_null=%d", m == NULL);
    PROBE_END();
}

/* ================================================================== 2. webservices */

static void probe_pass30_webservices(void)
{
    typedef HRESULT (WINAPI *fn_CreateErr)(const P30_WS_ERROR_PROP *, ULONG, void **);
    typedef void    (WINAPI *fn_FreeErr)(void *);
    typedef HRESULT (WINAPI *fn_GetErrProp)(void *, ULONG, void *, ULONG);
    typedef HRESULT (WINAPI *fn_SetErrProp)(void *, ULONG, const void *, ULONG);
    typedef HRESULT (WINAPI *fn_Dt2Ft)(const P30_WS_DATETIME *, FILETIME *, void *);
    typedef HRESULT (WINAPI *fn_CreateRdr)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *fn_FreeRdr)(void *);
    typedef HRESULT (WINAPI *fn_SetInput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_GetRdrProp)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_CreateWrt)(const void *, ULONG, void **, void *);
    typedef void    (WINAPI *fn_FreeWrt)(void *);
    typedef HRESULT (WINAPI *fn_SetOutput)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_GetWrtProp)(void *, ULONG, void *, ULONG, void *);

    fn_CreateErr  pCE  = (fn_CreateErr)gpa("webservices.dll", "WsCreateError");
    fn_FreeErr    pFE  = (fn_FreeErr)gpa("webservices.dll", "WsFreeError");
    fn_GetErrProp pGEP = (fn_GetErrProp)gpa("webservices.dll", "WsGetErrorProperty");
    fn_SetErrProp pSEP = (fn_SetErrProp)gpa("webservices.dll", "WsSetErrorProperty");
    fn_Dt2Ft      pD2F = (fn_Dt2Ft)gpa("webservices.dll", "WsDateTimeToFileTime");
    fn_CreateRdr  pCR  = (fn_CreateRdr)gpa("webservices.dll", "WsCreateReader");
    fn_FreeRdr    pFR  = (fn_FreeRdr)gpa("webservices.dll", "WsFreeReader");
    fn_SetInput   pSI  = (fn_SetInput)gpa("webservices.dll", "WsSetInput");
    fn_GetRdrProp pGRP = (fn_GetRdrProp)gpa("webservices.dll", "WsGetReaderProperty");
    fn_CreateWrt  pCW  = (fn_CreateWrt)gpa("webservices.dll", "WsCreateWriter");
    fn_FreeWrt    pFW  = (fn_FreeWrt)gpa("webservices.dll", "WsFreeWriter");
    fn_SetOutput  pSO  = (fn_SetOutput)gpa("webservices.dll", "WsSetOutput");
    fn_GetWrtProp pGWP = (fn_GetWrtProp)gpa("webservices.dll", "WsGetWriterProperty");

    PROBE_BEGIN("p30.ws.create_error_orig_code_rejected");
        HRESULT code = E_FAIL;
        P30_WS_ERROR_PROP prop = { 1u /* WS_ERROR_PROPERTY_ORIGINAL_ERROR_CODE */, &code, sizeof(code) };
        void *err = NULL;
        _ret = pCE ? (uint32_t)pCE(&prop, 1u, &err) : P30_MISSING;
        if (err && pFE) pFE(err);
    PROBE_END();

    PROBE_BEGIN("p30.ws.error_orig_code_set_get");
        void *err = NULL;
        HRESULT hr = pCE ? pCE(NULL, 0, &err) : (HRESULT)P30_MISSING;
        HRESULT hset = (HRESULT)P30_MISSING, hget = (HRESULT)P30_MISSING;
        HRESULT val_in = (HRESULT)0x80070005u, val_out = 0;
        if (SUCCEEDED(hr) && err && pSEP && pGEP) {
            hset = pSEP(err, 1u, &val_in, sizeof(val_in));
            hget = pGEP(err, 1u, &val_out, sizeof(val_out));
        }
        if (err && pFE) pFE(err);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "set=0x%lx;get=0x%lx;val=0x%lx",
                 (unsigned long)(uint32_t)hset, (unsigned long)(uint32_t)hget, (unsigned long)(uint32_t)val_out);
    PROBE_END();

    PROBE_BEGIN("p30.ws.datetime_to_filetime_utc");
        /* 1601-01-01T00:00:01Z in WS_DATETIME ticks (base 504911232000000000 + 10000000). */
        P30_WS_DATETIME dt;
        dt.ticks  = 504911232000000000ULL + 10000000ULL;
        dt.format = 0u; /* WS_DATETIME_FORMAT_UTC */
        FILETIME ft = { 0, 0 };
        _ret = pD2F ? (uint32_t)pD2F(&dt, &ft, NULL) : P30_MISSING;
        snprintf(_extra, sizeof(_extra), "hi=0x%lx;lo=%lu",
                 (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime);
    PROBE_END();

    PROBE_BEGIN("p30.ws.datetime_to_filetime_before_1601");
        P30_WS_DATETIME dt = { 0ULL, 0u };
        FILETIME ft = { 0x1111u, 0x2222u };
        _ret = pD2F ? (uint32_t)pD2F(&dt, &ft, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.ws.reader_defaults");
        void *rdr = NULL;
        HRESULT hr = pCR ? pCR(NULL, 0, &rdr, NULL) : (HRESULT)P30_MISSING;
        ULONG max_ns = 0, max_depth = 0;
        BOOL read_decl = -1;
        if (SUCCEEDED(hr) && rdr && pSI && pGRP) {
            static char xml_doc[] = "<a/>";
            P30_WS_TEXT_ENC enc = { 1u /* TEXT */, 1u /* UTF8 */ };
            P30_WS_BUF_IN   in  = { 1u /* BUFFER */, xml_doc, 4u };
            hr = pSI(rdr, &enc, &in, NULL, 0, NULL);
            if (SUCCEEDED(hr)) {
                pGRP(rdr, 14u /* MAX_NAMESPACES */, &max_ns, sizeof(max_ns), NULL);
                pGRP(rdr, 3u  /* READ_DECLARATION */, &read_decl, sizeof(read_decl), NULL);
                pGRP(rdr, 0u  /* MAX_DEPTH */, &max_depth, sizeof(max_depth), NULL);
            }
        }
        if (rdr && pFR) pFR(rdr);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "max_ns=%lu;read_decl=%d;max_depth=%lu",
                 (unsigned long)max_ns, (int)read_decl, (unsigned long)max_depth);
    PROBE_END();

    PROBE_BEGIN("p30.ws.writer_defaults");
        void *wrt = NULL;
        HRESULT hr = pCW ? pCW(NULL, 0, &wrt, NULL) : (HRESULT)P30_MISSING;
        ULONG buf_max = 0, max_ns = 0;
        BOOL compress = -1;
        if (SUCCEEDED(hr) && wrt && pSO && pGWP) {
            P30_WS_TEXT_ENC enc = { 1u /* TEXT */, 1u /* UTF8 */ };
            P30_WS_BUF_OUT  out = { 1u /* BUFFER */ };
            hr = pSO(wrt, &enc, &out, NULL, 0, NULL);
            if (SUCCEEDED(hr)) {
                pGWP(wrt, 8u  /* BUFFER_MAX_SIZE */, &buf_max, sizeof(buf_max), NULL);
                pGWP(wrt, 14u /* MAX_NAMESPACES */, &max_ns, sizeof(max_ns), NULL);
                pGWP(wrt, 17u /* COMPRESS_EMPTY_ELEMENTS */, &compress, sizeof(compress), NULL);
            }
        }
        if (wrt && pFW) pFW(wrt);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "buf_max=%lu;max_ns=%lu;compress=%d",
                 (unsigned long)buf_max, (unsigned long)max_ns, (int)compress);
    PROBE_END();
}

/* ================================================================== 3. mf / evr / mfreadwrite */

static void probe_pass30_mf(const P30_UNINIT_RES *ur)
{
    typedef HRESULT (WINAPI *fn_MF2D)(DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *fn_MFMT)(void **);
    typedef HRESULT (WINAPI *fn_MFBufMT)(void *, LONGLONG, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFTopo)(void **);
    typedef HRESULT (WINAPI *fn_MFNode)(DWORD, void **);

    fn_MF2D   pMF2D  = (fn_MF2D)gpa("mfplat.dll", "MFCreate2DMediaBuffer");
    fn_MFMT   pMFMT  = (fn_MFMT)gpa("mfplat.dll", "MFCreateMediaType");
    fn_MFBufMT pBufMT= (fn_MFBufMT)gpa("mfplat.dll", "MFCreateMediaBufferFromMediaType");
    fn_MFTopo pTopo  = (fn_MFTopo)gpa("mf.dll", "MFCreateTopology");
    fn_MFNode pNode  = (fn_MFNode)gpa("mf.dll", "MFCreateTopologyNode");

    PROBE_BEGIN("p30.mf.evr_uninit_com");
        _ret = (uint32_t)ur->hr_evr_uninit;
    PROBE_END();

    PROBE_BEGIN("p30.mf.evr_null_args_precedence");
        _ret = (uint32_t)ur->hr_evr_null_out;
    PROBE_END();

    PROBE_BEGIN("p30.mf.srcreader_uninit_com");
        _ret = (uint32_t)ur->hr_sr_uninit;
        snprintf(_extra, sizeof(_extra), "null_src=0x%lx;null_out=0x%lx",
                 (unsigned long)(uint32_t)ur->hr_sr_null_src, (unsigned long)(uint32_t)ur->hr_sr_null_out);
    PROBE_END();

    PROBE_BEGIN("p30.mf.2dbuf_rgb32_contiguous");
        void *mb = NULL, *b2 = NULL;
        HRESULT hr = pMF2D ? pMF2D(16u, 16u, 22u /* D3DFMT_X8R8G8B8 */, FALSE, &mb) : (HRESULT)P30_MISSING;
        BOOL contig = -1;
        DWORD clen = 0;
        LONG pitch = 0;
        BYTE *scan0 = NULL;
        HRESULT h_ic = (HRESULT)P30_MISSING, h_cl = (HRESULT)P30_MISSING;
        if (SUCCEEDED(hr) && mb) {
            if (SUCCEEDED(p30_qi(mb, &p30_iid_mf2dbuf, &b2)) && b2) {
                h_ic = P30_M(b2, 6, HRESULT, (void *, BOOL *))(b2, &contig);
                h_cl = P30_M(b2, 7, HRESULT, (void *, DWORD *))(b2, &clen);
                if (SUCCEEDED(P30_M(b2, 3, HRESULT, (void *, BYTE **, LONG *))(b2, &scan0, &pitch))) {
                    P30_M(b2, 4, HRESULT, (void *))(b2);
                }
            }
        }
        p30_rel(&b2); p30_rel(&mb);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ic=0x%lx;contig=%d;pitch=%ld;clen=%lu;hl=0x%lx",
                 (unsigned long)(uint32_t)h_ic, (int)contig, (long)pitch, (unsigned long)clen,
                 (unsigned long)(uint32_t)h_cl);
    PROBE_END();

    PROBE_BEGIN("p30.mf.2dbuf_is_contiguous_null");
        void *mb = NULL, *b2 = NULL;
        HRESULT hr = pMF2D ? pMF2D(16u, 16u, 22u, FALSE, &mb) : (HRESULT)P30_MISSING;
        HRESULT h_ic = (HRESULT)P30_MISSING;
        if (SUCCEEDED(hr) && mb && SUCCEEDED(p30_qi(mb, &p30_iid_mf2dbuf, &b2)) && b2) {
            h_ic = P30_M(b2, 6, HRESULT, (void *, BOOL *))(b2, NULL);
        }
        p30_rel(&b2); p30_rel(&mb);
        _ret = (uint32_t)h_ic;
    PROBE_END();

    PROBE_BEGIN("p30.mf.buf_from_mt_audio_formula");
        void *mt = NULL, *buf = NULL;
        HRESULT hr = (pMFMT && pBufMT) ? pMFMT(&mt) : (HRESULT)P30_MISSING;
        DWORD maxl = 0;
        if (SUCCEEDED(hr) && mt) {
            P30_M(mt, 24, HRESULT, (void *, const GUID *, const GUID *))(mt, &p30_mf_mt_major, &p30_mf_audio);
            P30_M(mt, 21, HRESULT, (void *, const GUID *, UINT32))(mt, &p30_mf_blkalign, 4u);
            P30_M(mt, 21, HRESULT, (void *, const GUID *, UINT32))(mt, &p30_mf_avgbps, 176400u);
            hr = pBufMT(mt, 10000000LL /* 1s */, 0u, 16u, &buf);
            if (SUCCEEDED(hr) && buf) {
                P30_M(buf, 7, HRESULT, (void *, DWORD *))(buf, &maxl);
            }
        }
        p30_rel(&buf); p30_rel(&mt);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "maxl=%lu", (unsigned long)maxl);
    PROBE_END();

    PROBE_BEGIN("p30.mf.buf_from_mt_audio_align64");
        void *mt = NULL, *buf = NULL;
        HRESULT hr = (pMFMT && pBufMT) ? pMFMT(&mt) : (HRESULT)P30_MISSING;
        DWORD maxl = 0;
        if (SUCCEEDED(hr) && mt) {
            P30_M(mt, 24, HRESULT, (void *, const GUID *, const GUID *))(mt, &p30_mf_mt_major, &p30_mf_audio);
            P30_M(mt, 21, HRESULT, (void *, const GUID *, UINT32))(mt, &p30_mf_blkalign, 4u);
            P30_M(mt, 21, HRESULT, (void *, const GUID *, UINT32))(mt, &p30_mf_avgbps, 176400u);
            hr = pBufMT(mt, 5000000LL /* 0.5s */, 0u, 64u, &buf);
            if (SUCCEEDED(hr) && buf) {
                P30_M(buf, 7, HRESULT, (void *, DWORD *))(buf, &maxl);
            }
        }
        p30_rel(&buf); p30_rel(&mt);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "maxl=%lu", (unsigned long)maxl);
    PROBE_END();

    PROBE_BEGIN("p30.mf.buf_from_mt_null_args");
        void *buf = NULL;
        HRESULT h1 = pBufMT ? pBufMT(NULL, 0, 0, 0, NULL) : (HRESULT)P30_MISSING;
        HRESULT h2 = pBufMT ? pBufMT(NULL, 0, 0, 0, &buf) : (HRESULT)P30_MISSING;
        _ret = (uint32_t)h1;
        snprintf(_extra, sizeof(_extra), "null_mt=0x%lx", (unsigned long)(uint32_t)h2);
    PROBE_END();

    PROBE_BEGIN("p30.mf.topo_id_vs_node_id");
        void *t1 = NULL, *t2 = NULL, *n1 = NULL, *n2 = NULL;
        ULONGLONG tid1 = 0, tid2 = 0, nid1 = 0, nid2 = 0;
        HRESULT ht = (pTopo && pNode) ? pTopo(&t1) : (HRESULT)P30_MISSING;
        if (SUCCEEDED(ht) && SUCCEEDED(pTopo(&t2)) && SUCCEEDED(pNode(0u, &n1)) && SUCCEEDED(pNode(1u, &n2))) {
            P30_M(t1, 33, HRESULT, (void *, ULONGLONG *))(t1, &tid1);
            P30_M(t2, 33, HRESULT, (void *, ULONGLONG *))(t2, &tid2);
            P30_M(n1, 36, HRESULT, (void *, ULONGLONG *))(n1, &nid1);
            P30_M(n2, 36, HRESULT, (void *, ULONGLONG *))(n2, &nid2);
        }
        p30_rel(&t1); p30_rel(&t2); p30_rel(&n1); p30_rel(&n2);
        DWORD pid = GetCurrentProcessId();
        _ret = (uint32_t)ht;
        snprintf(_extra, sizeof(_extra), "tdiff=%llu;thi0=%d;nhi_pid=%d;ndiff=%llu",
                 (unsigned long long)(tid2 - tid1), (tid1 >> 32) == 0,
                 (DWORD)(nid1 >> 32) == pid, (unsigned long long)(nid2 - nid1));
    PROBE_END();

    PROBE_BEGIN("p30.mf.topo_node_disconnect_output");
        void *n1 = NULL, *n2 = NULL, *down = NULL;
        DWORD in_idx = 99;
        HRESULT h_conn = (HRESULT)P30_MISSING, h_get1 = (HRESULT)P30_MISSING;
        HRESULT h_disc1 = (HRESULT)P30_MISSING, h_get2 = (HRESULT)P30_MISSING, h_disc2 = (HRESULT)P30_MISSING;
        if (pNode && SUCCEEDED(pNode(1u, &n1)) && SUCCEEDED(pNode(0u, &n2))) {
            h_conn  = P30_M(n1, 40, HRESULT, (void *, DWORD, void *, DWORD))(n1, 0u, n2, 0u);
            h_get1  = P30_M(n1, 43, HRESULT, (void *, DWORD, void **, DWORD *))(n1, 0u, &down, &in_idx);
            p30_rel(&down);
            h_disc1 = P30_M(n1, 41, HRESULT, (void *, DWORD))(n1, 0u);
            h_get2  = P30_M(n1, 43, HRESULT, (void *, DWORD, void **, DWORD *))(n1, 0u, &down, &in_idx);
            p30_rel(&down);
            h_disc2 = P30_M(n1, 41, HRESULT, (void *, DWORD))(n1, 0u);
        }
        p30_rel(&n1); p30_rel(&n2);
        _ret = (uint32_t)h_get2;
        snprintf(_extra, sizeof(_extra), "conn=0x%lx;g1=0x%lx;d1=0x%lx;d2=0x%lx",
                 (unsigned long)(uint32_t)h_conn, (unsigned long)(uint32_t)h_get1,
                 (unsigned long)(uint32_t)h_disc1, (unsigned long)(uint32_t)h_disc2);
    PROBE_END();
}

/* ================================================================== 4. setupapi / cabinet / dbghelp */

static void probe_pass30_setup_cab_dbg(void)
{
    typedef void   (WINAPI *fn_CloseInf)(HANDLE);
    typedef BOOL   (WINAPI *fn_GetInfClsW)(LPCWSTR, GUID *, LPWSTR, DWORD, PDWORD);
    typedef HANDLE (WINAPI *fn_CreateDevList)(const GUID *, HWND);
    typedef BOOL   (WINAPI *fn_DestroyDevList)(HANDLE);
    typedef BOOL   (WINAPI *fn_GetDrvDetW)(HANDLE, void *, void *, void *, DWORD, PDWORD);
    typedef BOOL   (WINAPI *fn_LoadClsIcon)(const GUID *, HICON *, PINT);
    typedef HRESULT(WINAPI *fn_CabExtract)(P30_CAB_SESSION *, LPCSTR);
    typedef BOOL   (WINAPI *fn_SymEnumW)(HANDLE, uint64_t, LPCWSTR, void *, void *);

    fn_CloseInf      pCloseInf = (fn_CloseInf)gpa("setupapi.dll", "SetupCloseInfFile");
    fn_GetInfClsW    pInfClsW  = (fn_GetInfClsW)gpa("setupapi.dll", "SetupDiGetINFClassW");
    fn_CreateDevList pDevList  = (fn_CreateDevList)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
    fn_DestroyDevList pDelList = (fn_DestroyDevList)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    fn_GetDrvDetW    pDrvDetW  = (fn_GetDrvDetW)gpa("setupapi.dll", "SetupDiGetDriverInfoDetailW");
    fn_LoadClsIcon   pLoadIcon = (fn_LoadClsIcon)gpa("setupapi.dll", "SetupDiLoadClassIcon");
    fn_CabExtract    pExtract  = (fn_CabExtract)gpa("cabinet.dll", "Extract");
    fn_SymEnumW      pSymEnumW = (fn_SymEnumW)gpa("dbghelp.dll", "SymEnumSymbolsW");

    PROBE_BEGIN("p30.setup.close_inf_null");
        if (pCloseInf) { pCloseInf(NULL); _ret = 1; } else _ret = P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.setup.close_inf_invalid");
        if (pCloseInf) { pCloseInf(INVALID_HANDLE_VALUE); _ret = 1; } else _ret = P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.setup.get_inf_class_missing_null_out");
        _ret = pInfClsW ? (uint32_t)pInfClsW(L"C:\\__no_such_inf_p30__.inf", NULL, NULL, 0, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.setup.get_inf_class_empty_null_out");
        _ret = pInfClsW ? (uint32_t)pInfClsW(L"", NULL, NULL, 0, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.setup.get_inf_class_null_name");
        _ret = pInfClsW ? (uint32_t)pInfClsW(NULL, NULL, NULL, 0, NULL) : P30_MISSING;
    PROBE_END();

    HANDLE hdev = pDevList ? pDevList(NULL, NULL) : INVALID_HANDLE_VALUE;
    PROBE_BEGIN("p30.setup.drv_info_detail_null_buf");
        DWORD req = 0x5555u;
        _ret = (pDrvDetW && hdev != INVALID_HANDLE_VALUE)
               ? (uint32_t)pDrvDetW(hdev, NULL, NULL, NULL, 0, &req)
               : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.setup.drv_info_detail_bad_cb");
        unsigned char zero_drv[64];
        memset(zero_drv, 0, sizeof(zero_drv));
        DWORD req = 0x5555u;
        _ret = (pDrvDetW && hdev != INVALID_HANDLE_VALUE)
               ? (uint32_t)pDrvDetW(hdev, NULL, zero_drv, NULL, 0, &req)
               : P30_MISSING;
    PROBE_END();
    if (hdev != INVALID_HANDLE_VALUE && pDelList) pDelList(hdev);

    PROBE_BEGIN("p30.setup.load_class_icon_null");
        _ret = pLoadIcon ? (uint32_t)pLoadIcon(NULL, NULL, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.cab.extract_empty_path");
        P30_CAB_SESSION sess;
        memset(&sess, 0, sizeof(sess));
        sess.Operation = 1; /* EXTRACT_FILLFILELIST */
        _ret = pExtract ? (uint32_t)pExtract(&sess, "") : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.dbghelp.sym_enum_symbols_all_null");
        _ret = pSymEnumW ? (uint32_t)pSymEnumW(NULL, 0ULL, NULL, NULL, NULL) : P30_MISSING;
    PROBE_END();
}

/* ================================================================== 5. mmdevapi / propsys / mstask / d2d1 */

static void probe_pass30_media_ui(const P30_UNINIT_RES *ur)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_PSMem)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_D2DFac)(UINT32, const GUID *, const void *, void **);
    typedef P30_D2D1_COLOR_F (WINAPI *fn_D2DConv)(UINT32, UINT32, const P30_D2D1_COLOR_F *);

    fn_CoInitEx pCI   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCU   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCI     pCoCI = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
    fn_PSMem    pPS   = (fn_PSMem)gpa("propsys.dll", "PSCreateMemoryPropertyStore");
    fn_D2DFac   pD2DF = (fn_D2DFac)gpa("d2d1.dll", "D2D1CreateFactory");
    fn_D2DConv  pConv = (fn_D2DConv)gpa("d2d1.dll", "D2D1ConvertColorSpace");

    HRESULT hr_ci = pCI ? pCI(NULL, 2u /* COINIT_APARTMENTTHREADED */) : E_FAIL;

    PROBE_BEGIN("p30.mmdev.activate_async_uninit_com");
        _ret = (uint32_t)ur->hr_mmdev_uninit;
    PROBE_END();

    {
        /* Only run SetValue probe when an audio endpoint actually exists (headless CI may have none). */
        void *en = NULL, *dev = NULL, *ps = NULL;
        HRESULT hr_en = pCoCI ? pCoCI(&p30_clsid_mmdev, NULL, 0x17u /* CLSCTX_ALL */, &p30_iid_mmdeven, &en) : E_FAIL;
        HRESULT hr_dev = (SUCCEEDED(hr_en) && en)
                         ? P30_M(en, 4, HRESULT, (void *, int, int, void **))(en, 0 /* eRender */, 0 /* eConsole */, &dev)
                         : E_FAIL;
        if (SUCCEEDED(hr_dev) && dev) {
            PROBE_BEGIN("p30.mmdev.propstore_setvalue_ro");
                HRESULT h_open = P30_M(dev, 4, HRESULT, (void *, DWORD, void **))(dev, 0u /* STGM_READ */, &ps);
                HRESULT h_set = (HRESULT)P30_MISSING;
                if (SUCCEEDED(h_open) && ps) {
                    P30_PROPERTYKEY pk = { p30_iid_pstore, 2u };
                    P30_VARIANT pv;
                    memset(&pv, 0, sizeof(pv));
                    pv.vt = 19u; /* VT_UI4 */
                    pv.u.lVal = 42;
                    h_set = P30_M(ps, 6, HRESULT, (void *, const P30_PROPERTYKEY *, const P30_VARIANT *))(ps, &pk, &pv);
                }
                p30_rel(&ps);
                _ret = (uint32_t)h_set;
                snprintf(_extra, sizeof(_extra), "open=0x%lx", (unsigned long)(uint32_t)h_open);
            PROBE_END();
        } else {
            p30_skip("p30.mmdev.propstore_setvalue_ro", "no_audio_endpoint");
        }
        p30_rel(&dev); p30_rel(&en);
    }

    PROBE_BEGIN("p30.propsys.mem_propstore_qi_marshal");
        void *ps = NULL, *mar = NULL;
        HRESULT hr = pPS ? pPS(&p30_iid_pstore, &ps) : (HRESULT)P30_MISSING;
        HRESULT h_mar = (HRESULT)P30_MISSING;
        if (SUCCEEDED(hr) && ps) h_mar = p30_qi(ps, &p30_iid_imarshal, &mar);
        p30_rel(&mar); p30_rel(&ps);
        _ret = (uint32_t)h_mar;
        snprintf(_extra, sizeof(_extra), "create=0x%lx", (unsigned long)(uint32_t)hr);
    PROBE_END();

    PROBE_BEGIN("p30.propsys.mem_propstore_null_out");
        _ret = pPS ? (uint32_t)pPS(&p30_iid_pstore, NULL) : P30_MISSING;
    PROBE_END();

    {
        void *ts = NULL, *task = NULL;
        HRESULT hr_ts = pCoCI ? pCoCI(&p30_clsid_tsch, NULL, 1u, &p30_iid_tsch, &ts) : (HRESULT)P30_MISSING;
        HRESULT hr_nw = (SUCCEEDED(hr_ts) && ts)
                        ? P30_M(ts, 8, HRESULT, (void *, const WCHAR *, const GUID *, const GUID *, void **))(
                              ts, L"p30_probe_task", &p30_clsid_task, &p30_iid_itask, &task)
                        : hr_ts;

        PROBE_BEGIN("p30.mstask.create_trigger_defaults");
            WORD idx = 0xFFFFu;
            void *trig = NULL;
            P30_TASK_TRIGGER tt;
            memset(&tt, 0, sizeof(tt));
            tt.cbTriggerSize = sizeof(tt);
            HRESULT h_ct = (HRESULT)P30_MISSING, h_gt = (HRESULT)P30_MISSING;
            if (SUCCEEDED(hr_nw) && task) {
                h_ct = P30_M(task, 3, HRESULT, (void *, WORD *, void **))(task, &idx, &trig);
                if (SUCCEEDED(h_ct) && trig) {
                    h_gt = P30_M(trig, 4, HRESULT, (void *, P30_TASK_TRIGGER *))(trig, &tt);
                }
            }
            p30_rel(&trig);
            _ret = (uint32_t)h_ct;
            snprintf(_extra, sizeof(_extra), "gt=0x%lx;cb=%u;flags=0x%lx;type=%lu;days=%u",
                     (unsigned long)(uint32_t)h_gt, (unsigned)tt.cbTriggerSize,
                     (unsigned long)tt.rgFlags, (unsigned long)tt.TriggerType,
                     (unsigned)tt.Type.Daily.DaysInterval);
        PROBE_END();

        PROBE_BEGIN("p30.mstask.get_next_run_time_disabled");
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            HRESULT h_gn = (SUCCEEDED(hr_nw) && task)
                           ? P30_M(task, 9, HRESULT, (void *, SYSTEMTIME *))(task, &st)
                           : hr_nw;
            HRESULT h_null = (SUCCEEDED(hr_nw) && task)
                             ? P30_M(task, 9, HRESULT, (void *, SYSTEMTIME *))(task, NULL)
                             : hr_nw;
            _ret = (uint32_t)h_gn;
            snprintf(_extra, sizeof(_extra), "null=0x%lx", (unsigned long)(uint32_t)h_null);
        PROBE_END();

        p30_rel(&task); p30_rel(&ts);
    }

    PROBE_BEGIN("p30.d2d1.convert_srgb_to_scrgb_clamp");
        P30_D2D1_COLOR_F in = { -0.5f, 0.5f, 1.5f, 0.75f };
        if (pConv) {
            P30_D2D1_COLOR_F o = pConv(1u /* SRGB */, 2u /* SCRGB */, &in);
            _ret = 1;
            snprintf(_extra, sizeof(_extra), "r=%.3f;g=%.3f;b=%.3f;a=%.2f",
                     (double)o.r, (double)o.g, (double)o.b, (double)o.a);
        } else {
            _ret = P30_MISSING;
        }
    PROBE_END();

    PROBE_BEGIN("p30.d2d1.convert_scrgb_to_srgb_clamp");
        P30_D2D1_COLOR_F in = { -0.5f, 0.5f, 1.5f, 0.75f };
        if (pConv) {
            P30_D2D1_COLOR_F o = pConv(2u /* SCRGB */, 1u /* SRGB */, &in);
            _ret = 1;
            snprintf(_extra, sizeof(_extra), "r=%.3f;g=%.3f;b=%.3f;a=%.2f",
                     (double)o.r, (double)o.g, (double)o.b, (double)o.a);
        } else {
            _ret = P30_MISSING;
        }
    PROBE_END();

    PROBE_BEGIN("p30.d2d1.convert_invalid_space");
        P30_D2D1_COLOR_F in = { 0.5f, 0.5f, 0.5f, 1.0f };
        if (pConv) {
            P30_D2D1_COLOR_F o1 = pConv(0u, 1u, &in);
            P30_D2D1_COLOR_F o2 = pConv(1u, 2u, NULL);
            _ret = (o1.r == 0.0f && o1.a == 0.0f && o2.r == 0.0f && o2.a == 0.0f) ? 1 : 0;
        } else {
            _ret = P30_MISSING;
        }
    PROBE_END();

    PROBE_BEGIN("p30.d2d1.bitmap1_get_surface_factory_rt");
        void *fac = NULL, *dcrt = NULL, *bmp = NULL, *bmp1 = NULL, *surf = NULL;
        HRESULT h_s = (HRESULT)P30_MISSING, h_null = (HRESULT)P30_MISSING;
        if (pD2DF && SUCCEEDED(pD2DF(0u /* SINGLE_THREADED */, &p30_iid_d2dfac, NULL, &fac)) && fac) {
            P30_D2D1_RT_PROPS rtp;
            memset(&rtp, 0, sizeof(rtp));
            rtp.type = 1u; /* SOFTWARE */
            rtp.pixelFormat.format = 87u; /* DXGI_FORMAT_B8G8R8A8_UNORM */
            rtp.pixelFormat.alphaMode = 1u; /* PREMULTIPLIED */
            /* ID2D1Factory::CreateDCRenderTarget is slot 16. */
            if (SUCCEEDED(P30_M(fac, 16, HRESULT, (void *, const P30_D2D1_RT_PROPS *, void **))(fac, &rtp, &dcrt)) && dcrt) {
                P30_D2D1_SIZE_U sz = { 4u, 4u };
                P30_D2D1_BMP_PROPS bp;
                memset(&bp, 0, sizeof(bp));
                bp.pixelFormat.format = 87u;
                bp.pixelFormat.alphaMode = 1u;
                /* ID2D1RenderTarget::CreateBitmap is slot 4. */
                if (SUCCEEDED(P30_M(dcrt, 4, HRESULT, (void *, P30_D2D1_SIZE_U, const void *, UINT32, const P30_D2D1_BMP_PROPS *, void **))(
                        dcrt, sz, NULL, 0u, &bp, &bmp)) && bmp) {
                    if (SUCCEEDED(p30_qi(bmp, &p30_iid_d2dbmp1, &bmp1)) && bmp1) {
                        h_s    = P30_M(bmp1, 13, HRESULT, (void *, void **))(bmp1, &surf);
                        h_null = P30_M(bmp1, 13, HRESULT, (void *, void **))(bmp1, NULL);
                    }
                }
            }
        }
        p30_rel(&surf); p30_rel(&bmp1); p30_rel(&bmp); p30_rel(&dcrt); p30_rel(&fac);
        _ret = (uint32_t)h_s;
        snprintf(_extra, sizeof(_extra), "null_out=0x%lx", (unsigned long)(uint32_t)h_null);
    PROBE_END();

    if (SUCCEEDED(hr_ci) && pCU) pCU();
}

/* ================================================================== 6. wldap32 / oledb32 / msxml6 / riched20 / rpcrt4 / ntdll */

static void probe_pass30_misc(void)
{
    typedef void  *(__cdecl *fn_LdapInitA)(char *, ULONG);
    typedef ULONG  (__cdecl *fn_LdapUnbind)(void *);
    typedef ULONG  (__cdecl *fn_LdapGetOptA)(void *, int, void *);
    typedef ULONG  (__cdecl *fn_LdapSetOptA)(void *, int, const void *);
    typedef HRESULT(WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void   (WINAPI *fn_CoUninit)(void);
    typedef HRESULT(WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT(WINAPI *fn_CreateTxtSrv)(void *, void *, void **);
    typedef LONG   (WINAPI *fn_UuidFromStrA)(unsigned char *, GUID *);
    typedef NTSTATUS(NTAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);

    fn_LdapInitA    pLInit = (fn_LdapInitA)gpa("wldap32.dll", "ldap_initA");
    fn_LdapUnbind   pLUnb  = (fn_LdapUnbind)gpa("wldap32.dll", "ldap_unbind");
    fn_LdapGetOptA  pLGet  = (fn_LdapGetOptA)gpa("wldap32.dll", "ldap_get_option");
    fn_LdapSetOptA  pLSet  = (fn_LdapSetOptA)gpa("wldap32.dll", "ldap_set_option");
    fn_CoInitEx     pCI    = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit     pCU    = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCI         pCoCI  = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
    fn_CreateTxtSrv pCTS   = (fn_CreateTxtSrv)gpa("riched20.dll", "CreateTextServices");
    fn_UuidFromStrA pUFS   = (fn_UuidFromStrA)gpa("rpcrt4.dll", "UuidFromStringA");
    fn_QIP          pQIP   = (fn_QIP)gpa("ntdll.dll", "NtQueryInformationProcess");

    void *ld = pLInit ? pLInit(NULL, 389u) : NULL;
    PROBE_BEGIN("p30.ldap.init_null_defaults");
        int ver = -1;
        char *host = (char *)(uintptr_t)1u;
        ULONG r1 = (ld && pLGet) ? pLGet(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver) : P30_MISSING;
        ULONG r2 = (ld && pLGet) ? pLGet(ld, 0x30 /* LDAP_OPT_HOST_NAME */, &host) : P30_MISSING;
        _ret = r1;
        snprintf(_extra, sizeof(_extra), "ver=%d;r2=0x%lx;host_null=%d",
                 ver, (unsigned long)r2, host == NULL);
    PROBE_END();

    PROBE_BEGIN("p30.ldap.auto_reconnect_invalid_val");
        ULONG v2 = 2u, v1 = 1u;
        ULONG r_bad = (ld && pLSet) ? pLSet(ld, 0x91 /* LDAP_OPT_AUTO_RECONNECT */, &v2) : P30_MISSING;
        ULONG r_ok  = (ld && pLSet) ? pLSet(ld, 0x91 /* LDAP_OPT_AUTO_RECONNECT */, &v1) : P30_MISSING;
        _ret = r_bad;
        snprintf(_extra, sizeof(_extra), "ok=0x%lx", (unsigned long)r_ok);
    PROBE_END();

    PROBE_BEGIN("p30.ldap.protocol_ver_bad");
        int v99 = 99;
        _ret = (ld && pLSet) ? pLSet(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &v99) : P30_MISSING;
    PROBE_END();
    if (ld && pLUnb) pLUnb(ld);

    HRESULT hr_ci = pCI ? pCI(NULL, 2u) : E_FAIL;

    {
        void *recs = NULL;
        HRESULT h_cr = pCoCI ? pCoCI(&p30_clsid_exter, NULL, 1u, &p30_iid_errrecs, &recs) : (HRESULT)P30_MISSING;
        PROBE_BEGIN("p30.oledb.exterr_null_args");
            HRESULT h_cnt = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 8, HRESULT, (void *, ULONG *))(recs, NULL) : h_cr;
            HRESULT h_bas = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 4, HRESULT, (void *, ULONG, void *))(recs, 0u, NULL) : h_cr;
            HRESULT h_ei  = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 6, HRESULT, (void *, ULONG, LCID, void **))(recs, 0u, 0u, NULL) : h_cr;
            HRESULT h_add = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 3, HRESULT, (void *, void *, DWORD, void *, void *, DWORD))(recs, NULL, 0u, NULL, NULL, 0u) : h_cr;
            _ret = (uint32_t)h_cnt;
            snprintf(_extra, sizeof(_extra), "bas=0x%lx;ei=0x%lx;add=0x%lx",
                     (unsigned long)(uint32_t)h_bas, (unsigned long)(uint32_t)h_ei, (unsigned long)(uint32_t)h_add);
        PROBE_END();

        PROBE_BEGIN("p30.oledb.exterr_oob_record");
            ULONG cnt = 99;
            P30_OLEDB_ERRORINFO ei;
            memset(&ei, 0, sizeof(ei));
            HRESULT h_cnt = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 8, HRESULT, (void *, ULONG *))(recs, &cnt) : h_cr;
            HRESULT h_oob = (SUCCEEDED(h_cr) && recs) ? P30_M(recs, 4, HRESULT, (void *, ULONG, P30_OLEDB_ERRORINFO *))(recs, 0u, &ei) : h_cr;
            _ret = (uint32_t)h_oob;
            snprintf(_extra, sizeof(_extra), "cnt_hr=0x%lx;cnt=%lu", (unsigned long)(uint32_t)h_cnt, (unsigned long)cnt);
        PROBE_END();
        p30_rel(&recs);
    }

    {
        void *xhr = NULL;
        HRESULT h_cr = pCoCI ? pCoCI(&p30_clsid_xhr60, NULL, 1u, &p30_iid_xhr, &xhr) : (HRESULT)P30_MISSING;
        PROBE_BEGIN("p30.msxml6.xhr_preopen_send");
            P30_VARIANT vempty;
            memset(&vempty, 0, sizeof(vempty));
            _ret = (SUCCEEDED(h_cr) && xhr)
                   ? (uint32_t)P30_M(xhr, 11, HRESULT, (void *, P30_VARIANT))(xhr, vempty)
                   : (uint32_t)h_cr;
        PROBE_END();

        PROBE_BEGIN("p30.msxml6.xhr_preopen_get_status");
            LONG st = -1;
            _ret = (SUCCEEDED(h_cr) && xhr)
                   ? (uint32_t)P30_M(xhr, 13, HRESULT, (void *, LONG *))(xhr, &st)
                   : (uint32_t)h_cr;
        PROBE_END();

        PROBE_BEGIN("p30.msxml6.xhr_preopen_null_status");
            _ret = (SUCCEEDED(h_cr) && xhr)
                   ? (uint32_t)P30_M(xhr, 13, HRESULT, (void *, LONG *))(xhr, NULL)
                   : (uint32_t)h_cr;
        PROBE_END();

        PROBE_BEGIN("p30.msxml6.xhr_preopen_readystate");
            LONG rs = -1;
            _ret = (SUCCEEDED(h_cr) && xhr)
                   ? (uint32_t)P30_M(xhr, 19, HRESULT, (void *, LONG *))(xhr, &rs)
                   : (uint32_t)h_cr;
            snprintf(_extra, sizeof(_extra), "rs=%ld", (long)rs);
        PROBE_END();
        p30_rel(&xhr);
    }

    if (SUCCEEDED(hr_ci) && pCU) pCU();

    PROBE_BEGIN("p30.riched.create_txtsrv_null");
        _ret = pCTS ? (uint32_t)pCTS(NULL, NULL, NULL) : P30_MISSING;
    PROBE_END();

    PROBE_BEGIN("p30.rpc.uuid_from_string_bad");
        GUID g;
        memset(&g, 0xAA, sizeof(g));
        LONG r_bad  = pUFS ? pUFS((unsigned char *)"not-a-uuid", &g) : (LONG)P30_MISSING;
        LONG r_null = pUFS ? pUFS(NULL, &g) : (LONG)P30_MISSING;
        GUID z;
        memset(&z, 0, sizeof(z));
        _ret = (uint32_t)r_bad;
        snprintf(_extra, sizeof(_extra), "null=0x%lx;zeroed=%d",
                 (unsigned long)(uint32_t)r_null, memcmp(&g, &z, sizeof(GUID)) == 0);
    PROBE_END();

    {
        WCHAR exe_path[MAX_PATH];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL spawned = (pQIP && GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0 &&
                        CreateProcessW(exe_path, NULL, NULL, NULL, FALSE,
                                       CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
        PROBE_BEGIN("p30.nt.process_cookie_remote");
            NTSTATUS st_rem = (NTSTATUS)P30_MISSING, st_self = (NTSTATUS)P30_MISSING;
            ULONG c_self = 0, c_rem = 0x55AA55AAu, rl_self = 0, rl_rem = 99;
            if (pQIP) {
                st_self = pQIP(GetCurrentProcess(), 36u /* ProcessCookie */, &c_self, sizeof(c_self), &rl_self);
                if (spawned) {
                    st_rem = pQIP(pi.hProcess, 36u /* ProcessCookie */, &c_rem, sizeof(c_rem), &rl_rem);
                }
            }
            _ret = (uint32_t)st_rem;
            snprintf(_extra, sizeof(_extra), "self=0x%lx;self_nz=%d;rl_self=%lu;rl_rem=%lu",
                     (unsigned long)(uint32_t)st_self, c_self != 0,
                     (unsigned long)rl_self, (unsigned long)rl_rem);
        PROBE_END();
        if (spawned) {
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

static void probe_pass30_all(void)
{
    p30_dummy_vtbl[0] = (void *)(uintptr_t)p30_dummy_qi;
    p30_dummy_vtbl[1] = (void *)(uintptr_t)p30_dummy_addref;
    p30_dummy_vtbl[2] = (void *)(uintptr_t)p30_dummy_release;
    p30_dummy_vtbl[3] = (void *)(uintptr_t)p30_dummy_cb_done;

    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!unmapped) unmapped = (void *)(uintptr_t)0x10000ULL;

    /* Run uninit-COM/MF probes on a fresh thread before main thread calls CoInitializeEx. */
    P30_UNINIT_RES ur;
    ur.hr_evr_uninit   = (HRESULT)P30_MISSING;
    ur.hr_evr_null_out = (HRESULT)P30_MISSING;
    ur.hr_sr_uninit    = (HRESULT)P30_MISSING;
    ur.hr_sr_null_src  = (HRESULT)P30_MISSING;
    ur.hr_sr_null_out  = (HRESULT)P30_MISSING;
    ur.hr_mmdev_uninit = (HRESULT)P30_MISSING;
    {
        HANDLE ht = CreateThread(NULL, 0, p30_uninit_worker, &ur, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
    }

    probe_pass30_d3dcompiler(unmapped);
    probe_pass30_webservices();
    probe_pass30_mf(&ur);
    probe_pass30_setup_cab_dbg();
    probe_pass30_media_ui(&ur);
    probe_pass30_misc();

    if (unmapped && unmapped != (void *)(uintptr_t)0x10000ULL) {
        VirtualFree(unmapped, 0, MEM_RELEASE);
    }
}

/*
 * WINTAB32 (src/wintab32.cpp):
 * Wintab 1.4 tablet API engine implementing all 44 Wine-implemented exports:
 *   - WTInfoA/W (WTI_INTERFACE, WTI_STATUS, WTI_DEFCONTEXT, WTI_DEFSYSCTX,
 *     WTI_DDCTXS, WTI_DSCTXS, WTI_DEVICES, WTI_CURSORS)
 *   - Context lifecycle & state: WTOpenA/W, WTClose, WTGetA/W, WTSetA/W,
 *     WTEnable, WTOverlap, WTConfig, WTSave, WTRestore, WTExtGet, WTExtSet
 *   - Packet queue engine: WTQueueSizeGet/Set, WTQueuePacketsEx,
 *     WTPacketsGet, WTPacketsPeek, WTPacket, WTDataGet, WTDataPeek
 *   - Tablet manager & cursor/hook control: WTMgrOpen/Close, WTMgrContextEnum,
 *     WTMgrContextOwner, WTMgrDefContext/Ex, WTMgrDeviceConfig, WTMgrExt,
 *     WTMgrCsrEnable, WTMgrCsrButtonMap, WTMgrCsrPressureBtnMarks/Ex,
 *     WTMgrCsrPressureResponse, WTMgrCsrExt, WTMgrConfigReplaceExA/W,
 *     WTMgrPacketHookExA/W, WTMgrPacketUnhook, WTMgrPacketHookNext
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace tt_wintab {

static constexpr size_t LCNAMELEN = 40;
static constexpr UINT WT_DEFBASE = 0x7FF0;

typedef DWORD WTPKT;
typedef DWORD FIX32;
typedef HANDLE HCTX;
typedef HANDLE HMGR;
typedef HANDLE HWTHOOK;
typedef BOOL (WINAPI *WTENUMPROC)(HCTX hCtx, LPARAM lParam);

/* Packet bits */
static constexpr WTPKT PK_CONTEXT          = 0x0001;
static constexpr WTPKT PK_STATUS           = 0x0002;
static constexpr WTPKT PK_TIME             = 0x0004;
static constexpr WTPKT PK_CHANGED          = 0x0008;
static constexpr WTPKT PK_SERIAL_NUMBER    = 0x0010;
static constexpr WTPKT PK_CURSOR           = 0x0020;
static constexpr WTPKT PK_BUTTONS          = 0x0040;
static constexpr WTPKT PK_X                = 0x0080;
static constexpr WTPKT PK_Y                = 0x0100;
static constexpr WTPKT PK_Z                = 0x0200;
static constexpr WTPKT PK_NORMAL_PRESSURE  = 0x0400;
static constexpr WTPKT PK_TANGENT_PRESSURE = 0x0800;
static constexpr WTPKT PK_ORIENTATION      = 0x1000;
static constexpr WTPKT PK_ROTATION         = 0x2000;

/* Context options */
static constexpr UINT CXO_SYSTEM      = 0x0001;
static constexpr UINT CXO_PEN         = 0x0002;
static constexpr UINT CXO_MESSAGES    = 0x0004;
static constexpr UINT CXO_MARGIN      = 0x8000;
static constexpr UINT CXO_MGNINSIDE   = 0x4000;
static constexpr UINT CXO_CSRMESSAGES = 0x0008;

/* Context status */
static constexpr UINT CXS_DISABLED = 0x0001;
static constexpr UINT CXS_OBSCURED = 0x0002;
static constexpr UINT CXS_ONTOP    = 0x0004;

/* Categories */
static constexpr UINT WTI_INTERFACE  = 1;
static constexpr UINT WTI_STATUS     = 2;
static constexpr UINT WTI_DEFCONTEXT = 3;
static constexpr UINT WTI_DEFSYSCTX  = 4;
static constexpr UINT WTI_DEVICES    = 100;
static constexpr UINT WTI_CURSORS    = 200;
static constexpr UINT WTI_EXTENSIONS = 300;
static constexpr UINT WTI_DDCTXS     = 400;
static constexpr UINT WTI_DSCTXS     = 500;

/* Units */
static constexpr UINT TU_NONE        = 0;
static constexpr UINT TU_INCHES      = 1;
static constexpr UINT TU_CENTIMETERS = 2;
static constexpr UINT TU_CIRCLE      = 3;

struct AXIS {
    LONG axMin;
    LONG axMax;
    UINT axUnits;
    FIX32 axResolution;
};

struct ORIENTATION {
    int orAzimuth;
    int orAltitude;
    int orTwist;
};

struct ROTATION {
    int roPitch;
    int roRoll;
    int roYaw;
};

struct LOGCONTEXTA {
    char   lcName[LCNAMELEN];
    UINT   lcOptions;
    UINT   lcStatus;
    UINT   lcLocks;
    UINT   lcMsgBase;
    UINT   lcDevice;
    UINT   lcPktRate;
    WTPKT  lcPktData;
    WTPKT  lcPktMode;
    WTPKT  lcMoveMask;
    DWORD  lcBtnDnMask;
    DWORD  lcBtnUpMask;
    LONG   lcInOrgX, lcInOrgY, lcInOrgZ;
    LONG   lcInExtX, lcInExtY, lcInExtZ;
    LONG   lcOutOrgX, lcOutOrgY, lcOutOrgZ;
    LONG   lcOutExtX, lcOutExtY, lcOutExtZ;
    FIX32  lcSensX, lcSensY, lcSensZ;
    BOOL   lcSysMode;
    int    lcSysOrgX, lcSysOrgY;
    int    lcSysExtX, lcSysExtY;
    FIX32  lcSysSensX, lcSysSensY;
};

struct LOGCONTEXTW {
    WCHAR  lcName[LCNAMELEN];
    UINT   lcOptions;
    UINT   lcStatus;
    UINT   lcLocks;
    UINT   lcMsgBase;
    UINT   lcDevice;
    UINT   lcPktRate;
    WTPKT  lcPktData;
    WTPKT  lcPktMode;
    WTPKT  lcMoveMask;
    DWORD  lcBtnDnMask;
    DWORD  lcBtnUpMask;
    LONG   lcInOrgX, lcInOrgY, lcInOrgZ;
    LONG   lcInExtX, lcInExtY, lcInExtZ;
    LONG   lcOutOrgX, lcOutOrgY, lcOutOrgZ;
    LONG   lcOutExtX, lcOutExtY, lcOutExtZ;
    FIX32  lcSensX, lcSensY, lcSensZ;
    BOOL   lcSysMode;
    int    lcSysOrgX, lcSysOrgY;
    int    lcSysExtX, lcSysExtY;
    FIX32  lcSysSensX, lcSysSensY;
};

struct WtPacket {
    HCTX pkContext;
    UINT pkStatus;
    DWORD pkTime;
    WTPKT pkChanged;
    UINT pkSerialNumber;
    UINT pkCursor;
    DWORD pkButtons;
    LONG pkX, pkY, pkZ;
    UINT pkNormalPressure;
    UINT pkTangentPressure;
    ORIENTATION pkOrientation;
    ROTATION pkRotation;
};

struct CursorState {
    const char *name;
    BOOL active;
    BYTE buttons;
    BYTE log_btn_map[32];
    BYTE sys_btn_map[32];
    UINT np_marks[2];
    UINT tp_marks[2];
    UINT np_resp[32];
    UINT tp_resp[32];
    UINT phys_id;
    UINT type;
};

struct ContextState {
    HCTX handle;
    HWND owner;
    LOGCONTEXTW ctx;
    bool enabled;
    int queue_cap;
    std::deque<WtPacket> queue;
};

struct ManagerState {
    HMGR handle;
    HWND owner;
    UINT msg_base;
};

struct HookState {
    HWTHOOK handle;
    HMGR mgr;
    int type;
    std::string module;
    std::string proc;
};

struct SavedCtxBlob {
    uint32_t magic;
    LOGCONTEXTW ctx;
};
static constexpr uint32_t WTSAVE_MAGIC = 0x57545356u; /* 'WTSV' */

static pthread_mutex_t g_wt_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_next_hctx = 0x100;
static uintptr_t g_next_hmgr = 0x200;
static uintptr_t g_next_hook = 0x300;
static std::vector<ContextState *> g_contexts;
static std::unordered_map<uintptr_t, ManagerState> g_managers;
static std::unordered_map<uintptr_t, HookState> g_hooks;
static std::string g_cfg_replace_mod;
static std::string g_cfg_replace_proc;

static CursorState g_cursors[3] = {
    { "Stylus", TRUE, 3, {0,1,2}, {1,4,7}, {0,1}, {0,1}, {}, {}, 1, 0x0822 },
    { "Eraser", TRUE, 1, {0},     {1},     {0,1}, {0,1}, {}, {}, 2, 0x082A },
    { "Puck",   TRUE, 3, {0,1,2}, {1,4,7}, {0,1}, {0,1}, {}, {}, 3, 0x0006 },
};

static LOGCONTEXTW make_default_context(bool sys_ctx)
{
    LOGCONTEXTW lc{};
    const char *nm = sys_ctx ? "System Tablet" : "Tablet";
    for (size_t i = 0; nm[i] && i + 1 < LCNAMELEN; i++) lc.lcName[i] = (WCHAR)(unsigned char)nm[i];
    lc.lcOptions = sys_ctx ? (CXO_SYSTEM | CXO_PEN | CXO_MESSAGES) : CXO_MESSAGES;
    lc.lcStatus = 0;
    lc.lcLocks = 0;
    lc.lcMsgBase = WT_DEFBASE;
    lc.lcDevice = 0;
    lc.lcPktRate = 133;
    lc.lcPktData = PK_CONTEXT | PK_STATUS | PK_TIME | PK_CHANGED | PK_SERIAL_NUMBER |
                   PK_CURSOR | PK_BUTTONS | PK_X | PK_Y | PK_Z | PK_NORMAL_PRESSURE | PK_ORIENTATION;
    lc.lcPktMode = 0;
    lc.lcMoveMask = lc.lcPktData;
    lc.lcBtnDnMask = 0xFFFFFFFFu;
    lc.lcBtnUpMask = 0xFFFFFFFFu;
    lc.lcInOrgX = 0; lc.lcInOrgY = 0; lc.lcInOrgZ = 0;
    lc.lcInExtX = 65535; lc.lcInExtY = 65535; lc.lcInExtZ = 1023;
    lc.lcOutOrgX = 0; lc.lcOutOrgY = 0; lc.lcOutOrgZ = 0;
    lc.lcOutExtX = 1920; lc.lcOutExtY = 1080; lc.lcOutExtZ = 1023;
    lc.lcSensX = 0x00010000u; lc.lcSensY = 0x00010000u; lc.lcSensZ = 0x00010000u;
    lc.lcSysMode = FALSE;
    lc.lcSysOrgX = 0; lc.lcSysOrgY = 0;
    lc.lcSysExtX = 1920; lc.lcSysExtY = 1080;
    lc.lcSysSensX = 0x00010000u; lc.lcSysSensY = 0x00010000u;
    return lc;
}

static void ctx_w_to_a(const LOGCONTEXTW &w, LOGCONTEXTA &a)
{
    memset(a.lcName, 0, sizeof(a.lcName));
    for (size_t i = 0; i + 1 < LCNAMELEN && w.lcName[i]; i++)
        a.lcName[i] = w.lcName[i] < 128 ? (char)w.lcName[i] : '?';
    memcpy(&a.lcOptions, &w.lcOptions, sizeof(LOGCONTEXTA) - offsetof(LOGCONTEXTA, lcOptions));
}

static void ctx_a_to_w(const LOGCONTEXTA &a, LOGCONTEXTW &w)
{
    memset(w.lcName, 0, sizeof(w.lcName));
    for (size_t i = 0; i + 1 < LCNAMELEN && a.lcName[i]; i++)
        w.lcName[i] = (WCHAR)(unsigned char)a.lcName[i];
    memcpy(&w.lcOptions, &a.lcOptions, sizeof(LOGCONTEXTW) - offsetof(LOGCONTEXTW, lcOptions));
}

static ContextState *find_ctx_locked(HCTX hCtx)
{
    for (ContextState *c : g_contexts)
        if (c->handle == hCtx) return c;
    return nullptr;
}

static size_t pack_packet(const WtPacket &p, WTPKT mask, uint8_t *dst)
{
    size_t off = 0;
    auto put = [&](const void *src, size_t sz) {
        if (dst) memcpy(dst + off, src, sz);
        off += sz;
    };
    if (mask & PK_CONTEXT)          put(&p.pkContext, sizeof(p.pkContext));
    if (mask & PK_STATUS)           put(&p.pkStatus, sizeof(p.pkStatus));
    if (mask & PK_TIME)             put(&p.pkTime, sizeof(p.pkTime));
    if (mask & PK_CHANGED)          put(&p.pkChanged, sizeof(p.pkChanged));
    if (mask & PK_SERIAL_NUMBER)    put(&p.pkSerialNumber, sizeof(p.pkSerialNumber));
    if (mask & PK_CURSOR)           put(&p.pkCursor, sizeof(p.pkCursor));
    if (mask & PK_BUTTONS)          put(&p.pkButtons, sizeof(p.pkButtons));
    if (mask & PK_X)                put(&p.pkX, sizeof(p.pkX));
    if (mask & PK_Y)                put(&p.pkY, sizeof(p.pkY));
    if (mask & PK_Z)                put(&p.pkZ, sizeof(p.pkZ));
    if (mask & PK_NORMAL_PRESSURE)  put(&p.pkNormalPressure, sizeof(p.pkNormalPressure));
    if (mask & PK_TANGENT_PRESSURE) put(&p.pkTangentPressure, sizeof(p.pkTangentPressure));
    if (mask & PK_ORIENTATION)      put(&p.pkOrientation, sizeof(p.pkOrientation));
    if (mask & PK_ROTATION)         put(&p.pkRotation, sizeof(p.pkRotation));
    return off;
}

static UINT wt_copy_str(bool wide, const char *s, LPVOID out)
{
    size_t len = strlen(s) + 1;
    if (wide) {
        UINT bytes = (UINT)(len * sizeof(WCHAR));
        if (out) {
            if (!tt_mem_writable(out, bytes)) return 0;
            WCHAR *w = (WCHAR *)out;
            for (size_t i = 0; i < len; i++) w[i] = (WCHAR)(unsigned char)s[i];
        }
        return bytes;
    }
    if (out) {
        if (!tt_mem_writable(out, len)) return 0;
        memcpy(out, s, len);
    }
    return (UINT)len;
}

template <typename T>
static UINT wt_copy_val(const T &v, LPVOID out)
{
    if (out) {
        if (!tt_mem_writable(out, sizeof(T))) return 0;
        memcpy(out, &v, sizeof(T));
    }
    return (UINT)sizeof(T);
}

static UINT wt_copy_raw(const void *src, size_t bytes, LPVOID out)
{
    if (out) {
        if (!tt_mem_writable(out, bytes)) return 0;
        memcpy(out, src, bytes);
    }
    return (UINT)bytes;
}

static bool wt_read_str_a(LPCSTR s, std::string &out)
{
    std::string raw;
    std::u16string tmp;
    if (!tt_peek_guest_astr(s, raw, true) || !tt_acp_to_u16(raw, tmp) || !tt_u16_to_utf8(tmp, out)) {
        out.clear();
        return false;
    }
    return true;
}

static bool wt_read_str_w(LPCWSTR s, std::string &out)
{
    std::u16string tmp;
    if (!tt_peek_guest_wstr(s, tmp, true) || !tt_u16_to_utf8(tmp, out)) {
        out.clear();
        return false;
    }
    return true;
}

static UINT wt_info_impl(bool wide, UINT wCategory, UINT nIndex, LPVOID lpOutput)
{
    if (wCategory == 0) {
        /* Max buffer size across all categories */
        return (UINT)(wide ? sizeof(LOGCONTEXTW) : sizeof(LOGCONTEXTA));
    }
    if (wCategory == WTI_INTERFACE) {
        if (nIndex == 0) {
            /* Packed WTI_INTERFACE block: WINTABID string + 2 WORDs + 7 UINTs */
            const char *id = "Wintab 1.4";
            size_t slen = strlen(id) + 1;
            std::vector<uint8_t> blk;
            if (wide) {
                for (size_t i = 0; i < slen; i++) {
                    WCHAR wch = (WCHAR)(unsigned char)id[i];
                    blk.insert(blk.end(), (const uint8_t *)&wch, (const uint8_t *)&wch + sizeof(WCHAR));
                }
            } else {
                blk.insert(blk.end(), (const uint8_t *)id, (const uint8_t *)id + slen);
            }
            auto push_v = [&](const auto &v) {
                blk.insert(blk.end(), (const uint8_t *)&v, (const uint8_t *)&v + sizeof(v));
            };
            push_v((WORD)0x0104);
            push_v((WORD)0x0104);
            push_v((UINT)1);
            push_v((UINT)3);
            push_v((UINT)32);
            push_v((UINT)(CXO_SYSTEM | CXO_PEN | CXO_MESSAGES | CXO_CSRMESSAGES));
            push_v((UINT)sizeof(SavedCtxBlob));
            push_v((UINT)0);
            push_v((UINT)8);
            return wt_copy_raw(blk.data(), blk.size(), lpOutput);
        }
        switch (nIndex) {
        case 1: return wt_copy_str(wide, "Wintab 1.4", lpOutput); /* IFC_WINTABID */
        case 2: return wt_copy_val<WORD>(0x0104, lpOutput);               /* IFC_SPECVERSION */
        case 3: return wt_copy_val<WORD>(0x0104, lpOutput);               /* IFC_IMPLVERSION */
        case 4: return wt_copy_val<UINT>(1, lpOutput);                    /* IFC_NDEVICES */
        case 5: return wt_copy_val<UINT>(3, lpOutput);                    /* IFC_NCURSORS */
        case 6: return wt_copy_val<UINT>(32, lpOutput);                   /* IFC_NCONTEXTS */
        case 7: return wt_copy_val<UINT>(CXO_SYSTEM | CXO_PEN | CXO_MESSAGES | CXO_CSRMESSAGES, lpOutput);
        case 8: return wt_copy_val<UINT>((UINT)sizeof(SavedCtxBlob), lpOutput); /* IFC_CTXSAVESIZE */
        case 9: return wt_copy_val<UINT>(0, lpOutput);                    /* IFC_NEXTENSIONS */
        case 10: return wt_copy_val<UINT>(8, lpOutput);                   /* IFC_NMANAGERS */
        default: return 0;
        }
    }
    if (wCategory == WTI_STATUS) {
        pthread_mutex_lock(&g_wt_mu);
        UINT nctx = (UINT)g_contexts.size();
        UINT nsys = 0;
        for (const auto *c : g_contexts) if (c->ctx.lcOptions & CXO_SYSTEM) nsys++;
        UINT nmgr = (UINT)g_managers.size();
        pthread_mutex_unlock(&g_wt_mu);
        switch (nIndex) {
        case 1: return wt_copy_val<UINT>(nctx, lpOutput);
        case 2: return wt_copy_val<UINT>(nsys, lpOutput);
        case 3: return wt_copy_val<UINT>(133, lpOutput);
        case 4: return wt_copy_val<WTPKT>(PK_X | PK_Y | PK_NORMAL_PRESSURE | PK_BUTTONS, lpOutput);
        case 5: return wt_copy_val<UINT>(nmgr, lpOutput);
        case 6: return wt_copy_val<BOOL>(nsys > 0, lpOutput);
        case 7: return wt_copy_val<DWORD>(0x7u, lpOutput);
        case 8: return wt_copy_val<DWORD>(0x7u, lpOutput);
        default: return 0;
        }
    }
    if (wCategory == WTI_DEFCONTEXT || wCategory == WTI_DEFSYSCTX ||
        wCategory == WTI_DDCTXS || wCategory == WTI_DSCTXS) {
        bool sys = (wCategory == WTI_DEFSYSCTX || wCategory == WTI_DSCTXS);
        LOGCONTEXTW w = make_default_context(sys);
        if (nIndex == 0) {
            if (wide) return wt_copy_val(w, lpOutput);
            LOGCONTEXTA a{};
            ctx_w_to_a(w, a);
            return wt_copy_val(a, lpOutput);
        }
        switch (nIndex) {
        case 1: return wt_copy_str(wide, sys ? "System Tablet" : "Tablet", lpOutput);
        case 2: return wt_copy_val(w.lcOptions, lpOutput);
        case 3: return wt_copy_val(w.lcStatus, lpOutput);
        case 4: return wt_copy_val(w.lcLocks, lpOutput);
        case 5: return wt_copy_val(w.lcMsgBase, lpOutput);
        case 6: return wt_copy_val(w.lcDevice, lpOutput);
        case 7: return wt_copy_val(w.lcPktRate, lpOutput);
        case 8: return wt_copy_val(w.lcPktData, lpOutput);
        case 9: return wt_copy_val(w.lcPktMode, lpOutput);
        case 10: return wt_copy_val(w.lcMoveMask, lpOutput);
        case 11: return wt_copy_val(w.lcBtnDnMask, lpOutput);
        case 12: return wt_copy_val(w.lcBtnUpMask, lpOutput);
        case 13: return wt_copy_val(w.lcInOrgX, lpOutput);
        case 14: return wt_copy_val(w.lcInOrgY, lpOutput);
        case 15: return wt_copy_val(w.lcInOrgZ, lpOutput);
        case 16: return wt_copy_val(w.lcInExtX, lpOutput);
        case 17: return wt_copy_val(w.lcInExtY, lpOutput);
        case 18: return wt_copy_val(w.lcInExtZ, lpOutput);
        case 19: return wt_copy_val(w.lcOutOrgX, lpOutput);
        case 20: return wt_copy_val(w.lcOutOrgY, lpOutput);
        case 21: return wt_copy_val(w.lcOutOrgZ, lpOutput);
        case 22: return wt_copy_val(w.lcOutExtX, lpOutput);
        case 23: return wt_copy_val(w.lcOutExtY, lpOutput);
        case 24: return wt_copy_val(w.lcOutExtZ, lpOutput);
        case 25: return wt_copy_val(w.lcSensX, lpOutput);
        case 26: return wt_copy_val(w.lcSensY, lpOutput);
        case 27: return wt_copy_val(w.lcSensZ, lpOutput);
        case 28: return wt_copy_val(w.lcSysMode, lpOutput);
        case 29: return wt_copy_val(w.lcSysOrgX, lpOutput);
        case 30: return wt_copy_val(w.lcSysOrgY, lpOutput);
        case 31: return wt_copy_val(w.lcSysExtX, lpOutput);
        case 32: return wt_copy_val(w.lcSysExtY, lpOutput);
        case 33: return wt_copy_val(w.lcSysSensX, lpOutput);
        case 34: return wt_copy_val(w.lcSysSensY, lpOutput);
        default: return 0;
        }
    }
    if (wCategory == WTI_DEVICES) {
        switch (nIndex) {
        case 1: return wt_copy_str(wide, "HID-compliant pen", lpOutput); /* DVC_NAME */
        case 2: return wt_copy_val<UINT>(0x000Cu, lpOutput);                  /* HWC_HARDPROX | HWC_PHYSID_CURSORS */
        case 3: return wt_copy_val<UINT>(3, lpOutput);                        /* DVC_NCSRTYPES */
        case 4: return wt_copy_val<UINT>(0, lpOutput);                        /* DVC_FIRSTCSR */
        case 5: return wt_copy_val<UINT>(133, lpOutput);                      /* DVC_PKTRATE */
        case 6: return wt_copy_val<WTPKT>(PK_CONTEXT | PK_STATUS | PK_TIME | PK_CHANGED | PK_SERIAL_NUMBER | PK_CURSOR | PK_BUTTONS | PK_X | PK_Y | PK_Z | PK_NORMAL_PRESSURE | PK_TANGENT_PRESSURE | PK_ORIENTATION | PK_ROTATION, lpOutput);
        case 7: return wt_copy_val<WTPKT>(0, lpOutput);
        case 8: return wt_copy_val<WTPKT>(PK_X | PK_Y | PK_NORMAL_PRESSURE | PK_BUTTONS, lpOutput);
        case 9: case 10: case 11: return wt_copy_val<int>(0, lpOutput);
        case 12: { AXIS ax = { 0, 65535, TU_INCHES, 2540u << 16 }; return wt_copy_val(ax, lpOutput); }
        case 13: { AXIS ax = { 0, 65535, TU_INCHES, 2540u << 16 }; return wt_copy_val(ax, lpOutput); }
        case 14: { AXIS ax = { 0, 1023,  TU_INCHES, 1000u << 16 }; return wt_copy_val(ax, lpOutput); }
        case 15: { AXIS ax = { 0, 8191,  TU_NONE,   0 };           return wt_copy_val(ax, lpOutput); }
        case 16: { AXIS ax = { 0, 1023,  TU_NONE,   0 };           return wt_copy_val(ax, lpOutput); }
        case 17: { AXIS ax[3] = { {0, 3599, TU_CIRCLE, 10u << 16}, {-900, 900, TU_CIRCLE, 10u << 16}, {0, 3599, TU_CIRCLE, 10u << 16} };
                   return wt_copy_raw(ax, sizeof(ax), lpOutput); }
        case 18: { AXIS ax[3] = { {-900, 900, TU_CIRCLE, 10u << 16}, {-900, 900, TU_CIRCLE, 10u << 16}, {0, 3599, TU_CIRCLE, 10u << 16} };
                   return wt_copy_raw(ax, sizeof(ax), lpOutput); }
        case 19: return wt_copy_str(wide, "HID\\HID_DEVICE_UP:000D_U:0002", lpOutput);
        default: return 0;
        }
    }
    if (wCategory >= WTI_CURSORS && wCategory < WTI_CURSORS + 3) {
        pthread_mutex_lock(&g_wt_mu);
        CursorState c = g_cursors[wCategory - WTI_CURSORS];
        pthread_mutex_unlock(&g_wt_mu);
        switch (nIndex) {
        case 1: return wt_copy_str(wide, c.name, lpOutput);
        case 2: return wt_copy_val(c.active, lpOutput);
        case 3: return wt_copy_val<WTPKT>(PK_X | PK_Y | PK_NORMAL_PRESSURE | PK_BUTTONS, lpOutput);
        case 4: return wt_copy_val(c.buttons, lpOutput);
        case 5: return wt_copy_val<BYTE>(3, lpOutput);
        case 6: return wt_copy_str(wide, "Tip", lpOutput);
        case 7: return wt_copy_raw(c.log_btn_map, 32, lpOutput);
        case 8: return wt_copy_raw(c.sys_btn_map, 32, lpOutput);
        case 9: return wt_copy_val<BYTE>(0, lpOutput);
        case 10: return wt_copy_raw(c.np_marks, sizeof(c.np_marks), lpOutput);
        case 11: return wt_copy_raw(c.np_resp, sizeof(c.np_resp), lpOutput);
        case 12: return wt_copy_val<BYTE>(0, lpOutput);
        case 13: return wt_copy_raw(c.tp_marks, sizeof(c.tp_marks), lpOutput);
        case 14: return wt_copy_raw(c.tp_resp, sizeof(c.tp_resp), lpOutput);
        case 15: return wt_copy_val(c.phys_id, lpOutput);
        case 16: return wt_copy_val<UINT>(0, lpOutput);
        case 17: return wt_copy_val<WTPKT>(PK_X | PK_Y, lpOutput);
        case 18: return wt_copy_val<UINT>(1, lpOutput);
        case 19: return wt_copy_val<UINT>(0x0001u, lpOutput);
        case 20: return wt_copy_val(c.type, lpOutput);
        default: return 0;
        }
    }
    return 0;
}

static HCTX wt_open_impl(HWND hWnd, const LOGCONTEXTW *lc, BOOL fEnable)
{
    if (!lc) return nullptr;
    constexpr size_t q_chunk = sizeof(WtPacket) > 512u ? sizeof(WtPacket) : 512u;
    ContextState *st = tt::try_alloc_probe(sizeof(ContextState) + q_chunk + 16u * sizeof(void *))
        ? new (std::nothrow) ContextState() : nullptr;
    if (!st) return nullptr;
    pthread_mutex_lock(&g_wt_mu);
    if (!tt::try_vec_grow(g_contexts, g_contexts.size() + 1)) {
        pthread_mutex_unlock(&g_wt_mu);
        delete st;
        return nullptr;
    }
    st->handle = (HCTX)(uintptr_t)(g_next_hctx++);
    st->owner = hWnd;
    st->ctx = *lc;
    if (st->ctx.lcMsgBase == 0) st->ctx.lcMsgBase = WT_DEFBASE;
    if (st->ctx.lcPktRate == 0) st->ctx.lcPktRate = 133;
    st->enabled = fEnable != 0;
    st->ctx.lcStatus = st->enabled ? CXS_ONTOP : CXS_DISABLED;
    st->queue_cap = 50;
    g_contexts.push_back(st);
    pthread_mutex_unlock(&g_wt_mu);
    return st->handle;
}

} // namespace tt_wintab

using namespace tt_wintab;

/* ==================================================================
 * Exported WINTAB32 Functions (44 exports)
 * ================================================================== */

static WINAPI UINT tt_WTInfoA(UINT wCategory, UINT nIndex, LPVOID lpOutput) { return wt_info_impl(false, wCategory, nIndex, lpOutput); }
static WINAPI UINT tt_WTInfoW(UINT wCategory, UINT nIndex, LPVOID lpOutput) { return wt_info_impl(true, wCategory, nIndex, lpOutput); }

static WINAPI HCTX tt_WTOpenA(HWND hWnd, LOGCONTEXTA *lpLogCtx, BOOL fEnable)
{
    if (!lpLogCtx || !tt_mem_readable(lpLogCtx, sizeof(LOGCONTEXTA))) return nullptr;
    LOGCONTEXTW w{};
    ctx_a_to_w(*lpLogCtx, w);
    return wt_open_impl(hWnd, &w, fEnable);
}

static WINAPI HCTX tt_WTOpenW(HWND hWnd, LOGCONTEXTW *lpLogCtx, BOOL fEnable)
{
    if (!lpLogCtx || !tt_mem_readable(lpLogCtx, sizeof(LOGCONTEXTW))) return nullptr;
    LOGCONTEXTW w{};
    memcpy(&w, lpLogCtx, sizeof(w));
    return wt_open_impl(hWnd, &w, fEnable);
}

static WINAPI BOOL tt_WTClose(HCTX hCtx)
{
    pthread_mutex_lock(&g_wt_mu);
    for (auto it = g_contexts.begin(); it != g_contexts.end(); ++it) {
        if ((*it)->handle == hCtx) {
            delete *it;
            g_contexts.erase(it);
            pthread_mutex_unlock(&g_wt_mu);
            return TRUE;
        }
    }
    pthread_mutex_unlock(&g_wt_mu);
    return FALSE;
}

static WINAPI BOOL tt_WTGetA(HCTX hCtx, LOGCONTEXTA *lpLogCtx)
{
    if (!lpLogCtx || !tt_mem_writable(lpLogCtx, sizeof(LOGCONTEXTA))) return FALSE;
    LOGCONTEXTW w{};
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    w = st->ctx;
    pthread_mutex_unlock(&g_wt_mu);
    LOGCONTEXTA a{};
    ctx_w_to_a(w, a);
    if (!tt_mem_writable(lpLogCtx, sizeof(a))) return FALSE;
    memcpy(lpLogCtx, &a, sizeof(a));
    return TRUE;
}

static WINAPI BOOL tt_WTGetW(HCTX hCtx, LOGCONTEXTW *lpLogCtx)
{
    if (!lpLogCtx || !tt_mem_writable(lpLogCtx, sizeof(LOGCONTEXTW))) return FALSE;
    LOGCONTEXTW w{};
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    w = st->ctx;
    pthread_mutex_unlock(&g_wt_mu);
    if (!tt_mem_writable(lpLogCtx, sizeof(w))) return FALSE;
    memcpy(lpLogCtx, &w, sizeof(w));
    return TRUE;
}

static WINAPI BOOL tt_WTSetA(HCTX hCtx, LOGCONTEXTA *lpLogCtx)
{
    if (!lpLogCtx || !tt_mem_readable(lpLogCtx, sizeof(LOGCONTEXTA))) return FALSE;
    LOGCONTEXTA a{};
    memcpy(&a, lpLogCtx, sizeof(a));
    LOGCONTEXTW w{};
    ctx_a_to_w(a, w);
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    st->ctx = w;
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTSetW(HCTX hCtx, LOGCONTEXTW *lpLogCtx)
{
    if (!lpLogCtx || !tt_mem_readable(lpLogCtx, sizeof(LOGCONTEXTW))) return FALSE;
    LOGCONTEXTW w{};
    memcpy(&w, lpLogCtx, sizeof(w));
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    st->ctx = w;
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTEnable(HCTX hCtx, BOOL fEnable)
{
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    st->enabled = fEnable != 0;
    if (st->enabled) st->ctx.lcStatus &= ~CXS_DISABLED;
    else st->ctx.lcStatus |= CXS_DISABLED;
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTOverlap(HCTX hCtx, BOOL fToTop)
{
    pthread_mutex_lock(&g_wt_mu);
    auto it = std::find_if(g_contexts.begin(), g_contexts.end(), [&](ContextState *c) { return c->handle == hCtx; });
    if (it == g_contexts.end()) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    ContextState *st = *it;
    if (fToTop) {
        std::rotate(g_contexts.begin(), it, it + 1);
        st->ctx.lcStatus |= CXS_ONTOP;
    } else {
        std::rotate(it, it + 1, g_contexts.end());
        st->ctx.lcStatus &= ~CXS_ONTOP;
    }
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTConfig(HCTX hCtx, HWND hWnd)
{
    (void)hWnd;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = find_ctx_locked(hCtx) != nullptr;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_WTExtGet(HCTX hCtx, UINT wExt, LPVOID lpData)
{
    (void)wExt; (void)lpData;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = find_ctx_locked(hCtx) != nullptr;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? FALSE : FALSE;
}

static WINAPI BOOL tt_WTExtSet(HCTX hCtx, UINT wExt, LPVOID lpData)
{
    (void)wExt; (void)lpData;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = find_ctx_locked(hCtx) != nullptr;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? FALSE : FALSE;
}

static WINAPI BOOL tt_WTSave(HCTX hCtx, LPVOID lpData)
{
    if (!lpData || !tt_mem_writable(lpData, sizeof(SavedCtxBlob))) return FALSE;
    SavedCtxBlob blob{};
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    blob = { WTSAVE_MAGIC, st->ctx };
    pthread_mutex_unlock(&g_wt_mu);
    if (!tt_mem_writable(lpData, sizeof(blob))) return FALSE;
    memcpy(lpData, &blob, sizeof(blob));
    return TRUE;
}

static WINAPI HCTX tt_WTRestore(HWND hWnd, LPVOID lpSaveInfo, BOOL fEnable)
{
    if (!lpSaveInfo || !tt_mem_readable(lpSaveInfo, sizeof(SavedCtxBlob))) return nullptr;
    SavedCtxBlob blob{};
    memcpy(&blob, lpSaveInfo, sizeof(blob));
    if (blob.magic != WTSAVE_MAGIC) return nullptr;
    return wt_open_impl(hWnd, &blob.ctx, fEnable);
}

static WINAPI int tt_WTQueueSizeGet(HCTX hCtx)
{
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    int cap = st ? st->queue_cap : 0;
    pthread_mutex_unlock(&g_wt_mu);
    return cap;
}

static WINAPI BOOL tt_WTQueueSizeSet(HCTX hCtx, int nPkts)
{
    if (nPkts <= 0) return FALSE;
    pthread_mutex_lock(&g_wt_mu);
    ContextState *st = find_ctx_locked(hCtx);
    if (!st) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    st->queue_cap = nPkts;
    while ((int)st->queue.size() > nPkts) st->queue.pop_front();
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTQueuePacketsEx(HCTX hCtx, UINT *lpOld, UINT *lpNew)
{
    UINT old_s = 0, new_s = 0;
    {
        tt::ScopedLock lk(g_wt_mu);
        ContextState *st = find_ctx_locked(hCtx);
        if (!st) return FALSE;
        old_s = st->queue.empty() ? 0 : st->queue.front().pkSerialNumber;
        new_s = st->queue.empty() ? 0 : st->queue.back().pkSerialNumber;
    }
    if (lpOld) (void)tt_poke(lpOld, old_s);
    if (lpNew) (void)tt_poke(lpNew, new_s);
    return TRUE;
}

static int wt_packets_fetch(HCTX hCtx, int cMaxPkts, LPVOID lpPkts, bool remove)
{
    if (cMaxPkts <= 0) return 0;
    std::vector<uint8_t> staged;
    int n = 0;
    {
        tt::ScopedLock lk(g_wt_mu);
        ContextState *st = find_ctx_locked(hCtx);
        if (!st) return 0;
        n = std::min<int>(cMaxPkts, (int)st->queue.size());
        WTPKT mask = st->ctx.lcPktData;
        WtPacket dummy{};
        size_t pkt_sz = pack_packet(dummy, mask, nullptr);
        size_t total_bytes = 0;
        if (lpPkts && n > 0) {
            if (__builtin_mul_overflow((size_t)n, pkt_sz, &total_bytes) ||
                (total_bytes > 0 && !tt_mem_writable(lpPkts, total_bytes)))
                return 0;
        }
        if (lpPkts && total_bytes > 0) {
            if (!tt::try_vec_grow(staged, total_bytes)) return 0;
            staged.resize(total_bytes);
        }
        uint8_t *dst = staged.empty() ? nullptr : staged.data();
        for (int i = 0; i < n; i++) {
            const WtPacket &pkt = remove ? st->queue.front() : st->queue[(size_t)i];
            size_t sz = pack_packet(pkt, mask, dst);
            if (dst) dst += sz;
            if (remove) st->queue.pop_front();
        }
    }
    if (lpPkts && !staged.empty() && !tt_poke_copy(lpPkts, staged.data(), staged.size())) return 0;
    return n;
}

static WINAPI int tt_WTPacketsGet(HCTX hCtx, int cMaxPkts, LPVOID lpPkts) { return wt_packets_fetch(hCtx, cMaxPkts, lpPkts, true); }
static WINAPI int tt_WTPacketsPeek(HCTX hCtx, int cMaxPkts, LPVOID lpPkts) { return wt_packets_fetch(hCtx, cMaxPkts, lpPkts, false); }

static WINAPI BOOL tt_WTPacket(HCTX hCtx, UINT wSerial, LPVOID lpPkt)
{
    WTPKT mask = 0;
    size_t pkt_sz = 0;
    WtPacket copy{};
    bool found = false;
    {
        tt::ScopedLock lk(g_wt_mu);
        ContextState *st = find_ctx_locked(hCtx);
        if (!st) return FALSE;
        mask = st->ctx.lcPktData;
        for (auto it = st->queue.begin(); it != st->queue.end(); ++it) {
            if (it->pkSerialNumber == wSerial) {
                pkt_sz = pack_packet(*it, mask, nullptr);
                if (lpPkt && pkt_sz > 0 && !tt_mem_writable(lpPkt, pkt_sz)) return FALSE;
                copy = *it;
                st->queue.erase(st->queue.begin(), it + 1);
                found = true;
                break;
            }
        }
    }
    if (!found) return FALSE;
    if (lpPkt && pkt_sz > 0) {
        std::vector<uint8_t> staged;
        if (!tt::try_vec_grow(staged, pkt_sz)) return FALSE;
        staged.resize(pkt_sz);
        pack_packet(copy, mask, staged.data());
        if (!tt_poke_copy(lpPkt, staged.data(), pkt_sz)) return FALSE;
    }
    return TRUE;
}

static int wt_data_fetch(HCTX hCtx, UINT wBegin, UINT wEnd, int cMaxPkts, LPVOID lpPkts, INT *lpNPkts, bool remove)
{
    if (lpNPkts && !tt_poke(lpNPkts, (INT)0)) return 0;
    if (cMaxPkts < 0) return 0;
    std::vector<uint8_t> staged;
    int total_in_range = 0, copied = 0;
    {
        tt::ScopedLock lk(g_wt_mu);
        ContextState *st = find_ctx_locked(hCtx);
        if (!st) return 0;
        WTPKT mask = st->ctx.lcPktData;
        WtPacket dummy{};
        size_t pkt_sz = pack_packet(dummy, mask, nullptr);
        for (const auto &pkt : st->queue) {
            if (pkt.pkSerialNumber >= wBegin && pkt.pkSerialNumber <= wEnd) {
                total_in_range++;
                if (copied < cMaxPkts) copied++;
            }
        }
        size_t total_bytes = 0;
        if (lpPkts && copied > 0) {
            if (__builtin_mul_overflow((size_t)copied, pkt_sz, &total_bytes) ||
                (total_bytes > 0 && !tt_mem_writable(lpPkts, total_bytes)))
                return 0;
        }
        if (lpPkts && total_bytes > 0) {
            if (!tt::try_vec_grow(staged, total_bytes)) return 0;
            staged.resize(total_bytes);
        }
        uint8_t *dst = staged.empty() ? nullptr : staged.data();
        int written = 0;
        size_t keep = 0;
        for (size_t i = 0; i < st->queue.size(); i++) {
            const WtPacket &pkt = st->queue[i];
            bool in_range = (pkt.pkSerialNumber >= wBegin && pkt.pkSerialNumber <= wEnd);
            if (in_range) {
                if (written < copied) {
                    size_t sz = pack_packet(pkt, mask, dst);
                    if (dst) dst += sz;
                    written++;
                }
            } else if (remove) {
                if (keep != i) st->queue[keep] = pkt;
                keep++;
            }
        }
        if (remove) st->queue.resize(keep);
    }
    if (lpPkts && !staged.empty() && !tt_poke_copy(lpPkts, staged.data(), staged.size())) return 0;
    if (lpNPkts && !tt_poke(lpNPkts, copied)) return 0;
    return total_in_range;
}

static WINAPI int tt_WTDataGet(HCTX hCtx, UINT wBegin, UINT wEnd, int cMaxPkts, LPVOID lpPkts, INT *lpNPkts)
{
    return wt_data_fetch(hCtx, wBegin, wEnd, cMaxPkts, lpPkts, lpNPkts, true);
}

static WINAPI int tt_WTDataPeek(HCTX hCtx, UINT wBegin, UINT wEnd, int cMaxPkts, LPVOID lpPkts, INT *lpNPkts)
{
    return wt_data_fetch(hCtx, wBegin, wEnd, cMaxPkts, lpPkts, lpNPkts, false);
}

/* ---- Manager & Hook APIs ---- */
static WINAPI HMGR tt_WTMgrOpen(HWND hWnd, UINT wMsgBase)
{
    pthread_mutex_lock(&g_wt_mu);
    if (!tt::try_hash_insert_probe(g_managers)) { pthread_mutex_unlock(&g_wt_mu); return nullptr; }
    HMGR h = (HMGR)(uintptr_t)(g_next_hmgr++);
    g_managers[(uintptr_t)h] = { h, hWnd, wMsgBase };
    pthread_mutex_unlock(&g_wt_mu);
    return h;
}

static WINAPI BOOL tt_WTMgrClose(HMGR hMgr)
{
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_managers.erase((uintptr_t)hMgr) > 0;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_WTMgrContextEnum(HMGR hMgr, WTENUMPROC lpEnumFunc, LPARAM lParam)
{
    if (!lpEnumFunc || !tt_code_callable((const void *)lpEnumFunc)) return FALSE;
    HCTX *snap = nullptr;
    size_t count = 0;
    {
        tt::ScopedLock lk(g_wt_mu);
        if (!g_managers.count((uintptr_t)hMgr)) return FALSE;
        count = g_contexts.size();
        if (count > 0) {
            snap = (HCTX *)malloc(count * sizeof(HCTX));
            if (!snap) return FALSE;
            for (size_t i = 0; i < count; i++) snap[i] = g_contexts[i]->handle;
        }
    }
    if (!count) return TRUE;
    tt::UnwindUndo snap_undo(snap, free);
    BOOL ok = TRUE;
    for (size_t i = 0; i < count; i++) {
        BOOL cont;
        { tt::AppCall app; cont = lpEnumFunc(snap[i], lParam); }
        if (!cont) { ok = FALSE; break; }
    }
    snap_undo.end();
    free(snap);
    return ok;
}

static WINAPI HWND tt_WTMgrContextOwner(HMGR hMgr, HCTX hCtx)
{
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return nullptr; }
    ContextState *st = find_ctx_locked(hCtx);
    HWND owner = st ? st->owner : nullptr;
    pthread_mutex_unlock(&g_wt_mu);
    return owner;
}

static WINAPI HCTX tt_WTMgrDefContext(HMGR hMgr, BOOL fSystem)
{
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_managers.count((uintptr_t)hMgr) != 0;
    pthread_mutex_unlock(&g_wt_mu);
    if (!ok) return nullptr;
    LOGCONTEXTW w = make_default_context(fSystem != 0);
    return wt_open_impl(nullptr, &w, FALSE);
}

static WINAPI HCTX tt_WTMgrDefContextEx(HMGR hMgr, UINT wDevice, BOOL fSystem)
{
    if (wDevice > 0) return nullptr;
    return tt_WTMgrDefContext(hMgr, fSystem);
}

static WINAPI UINT tt_WTMgrDeviceConfig(HMGR hMgr, UINT wDevice, HWND hWnd)
{
    (void)hWnd;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_managers.count((uintptr_t)hMgr) != 0;
    pthread_mutex_unlock(&g_wt_mu);
    return (ok && wDevice == 0) ? 1 : 0;
}

static WINAPI BOOL tt_WTMgrExt(HMGR hMgr, UINT wExt, LPVOID lpData)
{
    (void)wExt; (void)lpData;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_managers.count((uintptr_t)hMgr) != 0;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? FALSE : FALSE;
}

static WINAPI BOOL tt_WTMgrCsrEnable(HMGR hMgr, UINT wCursor, BOOL fEnable)
{
    if (wCursor >= 3) return FALSE;
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    g_cursors[wCursor].active = fEnable != 0;
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrCsrButtonMap(HMGR hMgr, UINT wCursor, BYTE *lpLogBtns, BYTE *lpSysBtns)
{
    if (wCursor >= 3) return FALSE;
    BYTE log_map[32] = {}, sys_map[32] = {};
    if (lpLogBtns) {
        if (!tt_mem_readable(lpLogBtns, sizeof(log_map))) return FALSE;
        memcpy(log_map, lpLogBtns, sizeof(log_map));
    }
    if (lpSysBtns) {
        if (!tt_mem_readable(lpSysBtns, sizeof(sys_map))) return FALSE;
        memcpy(sys_map, lpSysBtns, sizeof(sys_map));
    }
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    if (lpLogBtns) memcpy(g_cursors[wCursor].log_btn_map, log_map, sizeof(log_map));
    if (lpSysBtns) memcpy(g_cursors[wCursor].sys_btn_map, sys_map, sizeof(sys_map));
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrCsrPressureBtnMarks(HMGR hMgr, UINT wCursor, DWORD dwNMarks, DWORD dwTMarks)
{
    if (wCursor >= 3) return FALSE;
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    g_cursors[wCursor].np_marks[0] = dwNMarks & 0xFFFFu;
    g_cursors[wCursor].np_marks[1] = (dwNMarks >> 16) & 0xFFFFu;
    g_cursors[wCursor].tp_marks[0] = dwTMarks & 0xFFFFu;
    g_cursors[wCursor].tp_marks[1] = (dwTMarks >> 16) & 0xFFFFu;
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrCsrPressureBtnMarksEx(HMGR hMgr, UINT wCursor, UINT *lpNMarks, UINT *lpTMarks)
{
    if (wCursor >= 3) return FALSE;
    UINT nmarks[2] = {}, tmarks[2] = {};
    if (lpNMarks) {
        if (!tt_mem_readable(lpNMarks, sizeof(nmarks))) return FALSE;
        memcpy(nmarks, lpNMarks, sizeof(nmarks));
    }
    if (lpTMarks) {
        if (!tt_mem_readable(lpTMarks, sizeof(tmarks))) return FALSE;
        memcpy(tmarks, lpTMarks, sizeof(tmarks));
    }
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    if (lpNMarks) memcpy(g_cursors[wCursor].np_marks, nmarks, sizeof(nmarks));
    if (lpTMarks) memcpy(g_cursors[wCursor].tp_marks, tmarks, sizeof(tmarks));
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrCsrPressureResponse(HMGR hMgr, UINT wCursor, UINT *lpNResp, UINT *lpTResp)
{
    if (wCursor >= 3) return FALSE;
    UINT nresp[32] = {}, tresp[32] = {};
    if (lpNResp) {
        if (!tt_mem_readable(lpNResp, sizeof(nresp))) return FALSE;
        memcpy(nresp, lpNResp, sizeof(nresp));
    }
    if (lpTResp) {
        if (!tt_mem_readable(lpTResp, sizeof(tresp))) return FALSE;
        memcpy(tresp, lpTResp, sizeof(tresp));
    }
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    if (lpNResp) memcpy(g_cursors[wCursor].np_resp, nresp, sizeof(nresp));
    if (lpTResp) memcpy(g_cursors[wCursor].tp_resp, tresp, sizeof(tresp));
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrCsrExt(HMGR hMgr, UINT wCursor, UINT wExt, LPVOID lpData)
{
    (void)wExt; (void)lpData;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_managers.count((uintptr_t)hMgr) && wCursor < 3;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? FALSE : FALSE;
}

static WINAPI BOOL tt_WTMgrConfigReplaceExA(HMGR hMgr, BOOL fInstall, LPSTR lpszModule, LPSTR lpszCfgProc)
{
    std::string mod, proc;
    if (fInstall) {
        if (!wt_read_str_a(lpszModule, mod) || !wt_read_str_a(lpszCfgProc, proc)) return FALSE;
    }
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    if (fInstall) {
        g_cfg_replace_mod = std::move(mod);
        g_cfg_replace_proc = std::move(proc);
    } else {
        g_cfg_replace_mod.clear();
        g_cfg_replace_proc.clear();
    }
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI BOOL tt_WTMgrConfigReplaceExW(HMGR hMgr, BOOL fInstall, LPWSTR lpszModule, LPSTR lpszCfgProc)
{
    std::string mod, proc;
    if (fInstall) {
        if (!wt_read_str_w(lpszModule, mod) || !wt_read_str_a(lpszCfgProc, proc)) return FALSE;
    }
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr)) { pthread_mutex_unlock(&g_wt_mu); return FALSE; }
    if (fInstall) {
        g_cfg_replace_mod = std::move(mod);
        g_cfg_replace_proc = std::move(proc);
    } else {
        g_cfg_replace_mod.clear();
        g_cfg_replace_proc.clear();
    }
    pthread_mutex_unlock(&g_wt_mu);
    return TRUE;
}

static WINAPI HWTHOOK tt_WTMgrPacketHookExA(HMGR hMgr, int nType, LPSTR lpszModule, LPSTR lpszHookProc)
{
    if (!lpszModule || !lpszHookProc) return nullptr;
    std::string mod, proc;
    if (!wt_read_str_a(lpszModule, mod) || !wt_read_str_a(lpszHookProc, proc)) return nullptr;
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr) || !tt::try_hash_insert_probe(g_hooks)) { pthread_mutex_unlock(&g_wt_mu); return nullptr; }
    HWTHOOK hk = (HWTHOOK)(uintptr_t)(g_next_hook++);
    g_hooks[(uintptr_t)hk] = { hk, hMgr, nType, std::move(mod), std::move(proc) };
    pthread_mutex_unlock(&g_wt_mu);
    return hk;
}

static WINAPI HWTHOOK tt_WTMgrPacketHookExW(HMGR hMgr, int nType, LPWSTR lpszModule, LPSTR lpszHookProc)
{
    if (!lpszModule || !lpszHookProc) return nullptr;
    std::string mod, proc;
    if (!wt_read_str_w(lpszModule, mod) || !wt_read_str_a(lpszHookProc, proc)) return nullptr;
    pthread_mutex_lock(&g_wt_mu);
    if (!g_managers.count((uintptr_t)hMgr) || !tt::try_hash_insert_probe(g_hooks)) { pthread_mutex_unlock(&g_wt_mu); return nullptr; }
    HWTHOOK hk = (HWTHOOK)(uintptr_t)(g_next_hook++);
    g_hooks[(uintptr_t)hk] = { hk, hMgr, nType, std::move(mod), std::move(proc) };
    pthread_mutex_unlock(&g_wt_mu);
    return hk;
}

static WINAPI BOOL tt_WTMgrPacketUnhook(HWTHOOK hHook)
{
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_hooks.erase((uintptr_t)hHook) > 0;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? TRUE : FALSE;
}

static WINAPI LRESULT tt_WTMgrPacketHookNext(HWTHOOK hHook, int nCode, WPARAM wParam, LPARAM lParam)
{
    (void)nCode; (void)wParam; (void)lParam;
    pthread_mutex_lock(&g_wt_mu);
    bool ok = g_hooks.count((uintptr_t)hHook) != 0;
    pthread_mutex_unlock(&g_wt_mu);
    return ok ? 0 : 0;
}

TT_EXPORTS("wintab32", wintab32,
    TT_X(WTInfoA), TT_X(WTOpenA), TT_X(WTClose), TT_X(WTPacketsGet), TT_X(WTPacket),
    TT_X(WTEnable), TT_X(WTOverlap), TT_X(WTConfig), TT_X(WTGetA), TT_X(WTSetA),
    TT_X(WTExtGet), TT_X(WTExtSet), TT_X(WTSave), TT_X(WTRestore),
    TT_X(WTPacketsPeek), TT_X(WTDataGet), TT_X(WTDataPeek),
    TT_X(WTQueueSizeGet), TT_X(WTQueueSizeSet),
    TT_X(WTMgrOpen), TT_X(WTMgrClose), TT_X(WTMgrContextEnum), TT_X(WTMgrContextOwner),
    TT_X(WTMgrDefContext), TT_X(WTMgrDeviceConfig), TT_X(WTMgrExt),
    TT_X(WTMgrCsrEnable), TT_X(WTMgrCsrButtonMap), TT_X(WTMgrCsrPressureBtnMarks),
    TT_X(WTMgrCsrPressureResponse), TT_X(WTMgrCsrExt),
    TT_X(WTQueuePacketsEx), TT_X(WTMgrCsrPressureBtnMarksEx),
    TT_X(WTMgrConfigReplaceExA), TT_X(WTMgrPacketHookExA), TT_X(WTMgrPacketUnhook),
    TT_X(WTMgrPacketHookNext), TT_X(WTMgrDefContextEx),
    TT_X(WTInfoW), TT_X(WTOpenW), TT_X(WTGetW), TT_X(WTSetW),
    TT_X(WTMgrConfigReplaceExW), TT_X(WTMgrPacketHookExW))

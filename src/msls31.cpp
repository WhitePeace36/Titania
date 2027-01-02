/*
 * msls31.dll: Microsoft Line Services 3.10 text layout & line-breaking engine.
 *
 * Implements all 79 Windows 11 26100 msls31.dll exports:
 *  - Context & document lifecycle (LsCreateContext, LsDestroyContext, LsSetDoc,
 *    LsSetBreaking, LsSetCompression, LsSetExpansion, LsSetModWidthPairs)
 *  - Line creation, metrics, display, enumeration & hit-testing (LsCreateLine,
 *    LsDestroyLine, LsDisplayLine, LsEnumLine, LsModifyLineHeight, LsQueryFLineEmpty,
 *    LsQueryLineDup, LsGetLineDur, LsGetMinDurBreaks, LsQueryLineCpPpoint,
 *    LsQueryLinePointPcp, LsQueryTextCellDetails)
 *  - Subline lifecycle, breaking, justification & queries (LsCreateSubline,
 *    LsDestroySubline, LsFinishCurrentSubline, LsFetchAppendToCurrentSubline*,
 *    LsAppendRunToCurrentSubline, LsResetRMInCurrentSubline, LsDisplaySubline,
 *    LsEnumSubline, LsQuery*Subline, LsMatchPresSubline, LsCompress/Expand/SqueezeSubline,
 *    LsTruncateSubline, LsFindPrev/NextBreakSubline, LsForceBreakSubline,
 *    LsSetBreakSubline, LsGetSpecialEffectsSubline, Lssb*)
 *  - Dnode construction & manipulation (Lsdn*)
 *  - Built-in installed object method tables (Hih, Reverse, Ruby, Tatenakayoko, Warichu)
 *  - Exact math & 8-orientation coordinate transforms (LsLwMultDivR,
 *    LsPointXYFromPointUV, LsPointUV2FromPointUV1)
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/muldiv64.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <limits>
#include <new>
#include <unordered_set>
#include <vector>

namespace {

typedef LONG LSERR;
typedef LONG LSCP;
typedef DWORD LSTFLOW;

constexpr LSERR lserrNone                     = 0;
constexpr LSERR lserrInvalidParameter         = -1;
constexpr LSERR lserrOutOfMemory              = -2;
constexpr LSERR lserrNullOutputParameter      = -3;
constexpr LSERR lserrInvalidContext           = -4;
constexpr LSERR lserrInvalidLine              = -5;
constexpr LSERR lserrInvalidDnode             = -6;
constexpr LSERR lserrInvalidDeviceResolution  = -7;
constexpr LSERR lserrMismatchLineContext      = -9;
constexpr LSERR lserrContextInUse             = -10;
constexpr LSERR lserrInvalidPenDnode          = -16;
constexpr LSERR lserrCurrentDnodeIsNotTab     = -25;
constexpr LSERR lserrWrongSublineState        = -40;
constexpr LSERR lserrInvalidSubline           = -41;
constexpr LSERR lserrInvalidSublineContext    = -42;

/* Microsoft Line Services LSTFLOW encoding (0=ES, 1=EN, 2=SE, 3=SW, 4=WS, 5=WN, 6=NE, 7=NW):
 * bit 0 = fVDirection (0: ascent +v is -y/-x; 1: +y/+x),
 * bit 1 = fUVOrientation (0: horizontal u=x,v=y; 1: vertical u=y,v=x),
 * bit 2 = fUDirection (0: +u is +x/+y; 1: -x/-y). */
constexpr LSTFLOW LSTFLOW_VREVERSE  = 1u;
constexpr LSTFLOW LSTFLOW_VERTICAL  = 2u;
constexpr LSTFLOW LSTFLOW_UREVERSE  = 4u;

struct LSPOINT_   { LONG x, y; };
struct LSPOINTUV_ { LONG u, v; };
struct LSRECT_    { LONG left, top, right, bottom; };

struct LSDEVRES_ {
    DWORD dxpInch, dypInch;
    DWORD dxrInch, dyrInch;
};

struct LSHEIGHTS_ {
    LONG dvAscent;
    LONG dvDescent;
    LONG dvMultiLineHeight;
};

struct OBJDIM_ {
    LSHEIGHTS_ heightsRef;
    LSHEIGHTS_ heightsPres;
    LONG       dur;
};

struct LSLINFO_ {
    DWORD cb;
    LSCP  cpLim;
    DWORD dcpDepend;
    LSCP  cpLimToContinue;
    LONG  dvpAscent;
    LONG  dvpDescent;
    LONG  dvpMultiLineHeight;
    LONG  dvrAscent;
    LONG  dvrDescent;
    LONG  dvrMultiLineHeight;
    LONG  vaAdvance;
    LONG  dur;
    LONG  dup;
    DWORD endr;
    BOOL  fAdvanced;
    BOOL  fForcedBreak;
    BOOL  fTabInMarginExLine;
};

struct LSQOUT_ {
    void     *plssubl;
    LSCP      cpFirstSubline;
    DWORD     dcpSubline;
    LSTFLOW   lstflowSubline;
    LSPOINTUV_ pointUvStartSubline;
    LSPOINTUV_ pointUvStartObj;
    void     *pdobj;
    LSCP      cpFirstObj;
    DWORD     dcpObj;
    void     *plsrun;
    LONG      dupObj;
    LONG      dupRun;
    LSHEIGHTS_ heightsPresObj;
    LSHEIGHTS_ heightsPresRun;
};

struct LSTEXTCELL_ {
    LSCP       cpStartCell;
    LSCP       cpEndCell;
    LSPOINTUV_ pointUvStartCell;
    LONG       dupCell;
    DWORD      cCharsInCell;
    DWORD      cGlyphsInCell;
    void      *pdobj;
    BOOL       fGrouped;
};

struct LSTABINFO_ {
    DWORD dcp;
    LONG  urTab;
    DWORD ktab;
    WCHAR wchCharTab;
};

struct LSIMETHODS_ {
    void *pfnCreateILSObj;
    void *pfnDestroyILSObj;
    void *pfnSetDoc;
    void *pfnCreateLNObj;
    void *pfnDestroyLNObj;
    void *pfnFmt;
    void *pfnFmtResume;
    void *pfnGetModWidthPrecedingChar;
    void *pfnGetModWidthFollowingChar;
    void *pfnTruncateChunk;
    void *pfnFindPrevBreakChunk;
    void *pfnFindNextBreakChunk;
    void *pfnForceBreakChunk;
    void *pfnSetBreak;
    void *pfnGetSpecialEffectsInside;
    void *pfnFExpandWithPrecedingChar;
    void *pfnFExpandWithFollowingChar;
    void *pfnCalcPresentation;
    void *pfnQueryPointPcp;
    void *pfnQueryCpPpoint;
    void *pfnEnum;
    void *pfnDisplay;
    void *pfnDestroyDObj;
};
static_assert(sizeof(LSIMETHODS_) == 23 * sizeof(void *), "LSIMETHODS layout");

struct LsContext;
struct LsSubline;
struct LsLine;

struct LsDnode {
    uint32_t   magic = 0x444E4F44u; /* DNOD */
    LsContext *ctx = nullptr;
    LsSubline *subline = nullptr;
    LSCP       cp = 0;
    DWORD      dcp = 0;
    void      *plsrun = nullptr;
    void      *pdobj = nullptr;
    bool       is_pen = false;
    bool       rigid_dup = false;
    LONG       dup = 0;
    LONG       dvp_pen = 0;
    LONG       dur_pen = 0;
    LONG       dvr_pen = 0;
    OBJDIM_    objdim = {};
    std::vector<LsSubline *> child_sublines;
};

struct LsSubline {
    uint32_t   magic = 0x5355424Cu; /* SUBL */
    LsContext *ctx = nullptr;
    LSCP       cp_first = 0;
    LSCP       cp_lim = 0;
    LONG       ur_col_max = 0;
    LSTFLOW    lstflow = 0;
    bool       finished = false;
    bool       is_line_main = false;
    bool       done_pres = false;
    bool       done_display = false;
    LONG       dup = 0;
    LONG       dur_trail = 0;
    LONG       dur_trail_pens = 0;
    UINT       effects = 0;
    OBJDIM_    objdim = {};
    std::vector<LsDnode *> dnodes;
};

struct LsLine {
    uint32_t   magic = 0x4C494E45u; /* LINE */
    LsContext *ctx = nullptr;
    LsSubline *main_subline = nullptr;
    LSCP       cp_first = 0;
    LSCP       cp_lim = 0;
    LONG       dvp_above = 0;
    LONG       dvp_ascent = 0;
    LONG       dvp_descent = 0;
    LONG       dvp_below = 0;
    LONG       dur_incl_trail = 0;
    LONG       dur_excl_trail = 0;
    LONG       dur_min_incl = 0;
    LONG       dur_min_excl = 0;
    LONG       dup_start = 0;
    LONG       dup_lim = 0;
    LONG       dup_trail = 0;
};

struct LsContext {
    uint32_t   magic = 0x4C534358u; /* LSCX */
    BOOL       f_display = FALSE;
    BOOL       f_pres_equal_ref = TRUE;
    LSDEVRES_  devres = { 96, 96, 96, 96 };
    DWORD      brk_classes = 0;
    DWORD      comp_priorities = 0;
    DWORD      comp_classes = 0;
    DWORD      expan_classes = 0;
    DWORD      modwidth_classes = 0;
    LONG       abs_baseline = 0;
    DWORD      para_ending = 0;
    bool       tab_pending = false;
    LSTABINFO_ cur_tab = {};
    size_t     active_lines = 0;
    size_t     active_sublines = 0;
    std::vector<LsSubline *> subline_stack;
};

struct BuiltinIlsObj { uint32_t magic; DWORD id; };
struct BuiltinLnObj  { uint32_t magic; BuiltinIlsObj *ils; };

static pthread_mutex_t g_msls_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<LsContext *>     g_contexts;
static std::unordered_set<LsLine *>        g_lines;
static std::unordered_set<LsSubline *>     g_sublines;
static std::unordered_set<LsDnode *>       g_dnodes;
static std::unordered_set<BuiltinIlsObj *> g_ils_objs;
static std::unordered_set<BuiltinLnObj *>  g_ln_objs;

static LsContext *valid_ctx_locked(void *p)
{
    auto *c = (LsContext *)p;
    return (c && g_contexts.count(c) && c->magic == 0x4C534358u) ? c : nullptr;
}

static LsLine *valid_line_locked(void *p)
{
    auto *l = (LsLine *)p;
    return (l && g_lines.count(l) && l->magic == 0x4C494E45u) ? l : nullptr;
}

static LsSubline *valid_subline_locked(void *p)
{
    auto *s = (LsSubline *)p;
    return (s && g_sublines.count(s) && s->magic == 0x5355424Cu) ? s : nullptr;
}

static LsDnode *valid_dnode_locked(void *p)
{
    auto *d = (LsDnode *)p;
    return (d && g_dnodes.count(d) && d->magic == 0x444E4F44u) ? d : nullptr;
}

static void destroy_subline_locked(LsSubline *s)
{
    if (!s || !g_sublines.erase(s)) return;
    if (!s->is_line_main) {
        LsContext *ctx = valid_ctx_locked(s->ctx);
        if (ctx && ctx->active_sublines > 0) ctx->active_sublines--;
    }
    for (LsDnode *d : s->dnodes) {
        if (g_dnodes.erase(d)) {
            d->magic = 0;
            delete d;
        }
    }
    s->dnodes.clear();
    s->magic = 0;
    delete s;
}

static void recalc_subline_locked(LsSubline *s)
{
    LONG total_dur = 0;
    LONG total_dup = 0;
    DWORD total_dcp = 0;
    LSHEIGHTS_ h_ref = {};
    LSHEIGHTS_ h_pres = {};
    for (const LsDnode *d : s->dnodes) {
        total_dcp += d->dcp;
        total_dur += d->is_pen ? d->dur_pen : d->objdim.dur;
        total_dup += d->dup;
        h_ref.dvAscent   = std::max(h_ref.dvAscent,   d->objdim.heightsRef.dvAscent);
        h_ref.dvDescent  = std::max(h_ref.dvDescent,  d->objdim.heightsRef.dvDescent);
        h_pres.dvAscent  = std::max(h_pres.dvAscent,  d->objdim.heightsPres.dvAscent);
        h_pres.dvDescent = std::max(h_pres.dvDescent, d->objdim.heightsPres.dvDescent);
    }
    s->cp_lim = s->cp_first + (LSCP)total_dcp;
    s->dup = total_dup;
    s->objdim.dur = total_dur;
    s->objdim.heightsRef = h_ref;
    s->objdim.heightsPres = h_pres;
}

/* ================================================================== Built-in installed object callbacks */

static bool attach_dnode_locked(LsSubline *sub, LsDnode *dn)
{
    if (!tt::try_vec_grow(sub->dnodes, sub->dnodes.size() + 1u)) return false;
    if (!tt::try_hash_insert_probe(g_dnodes)) return false;
    g_dnodes.insert(dn);
    sub->dnodes.push_back(dn);
    return true;
}

static WINAPI LSERR msls_obj_create_ils(void *pols, void *plsc, const void *plscbk, DWORD idObj, void **ppilsobj)
{
    (void)pols; (void)plsc; (void)plscbk;
    if (!ppilsobj || !tt_mem_writable(ppilsobj, sizeof(*ppilsobj))) return lserrNullOutputParameter;
    auto *o = new (std::nothrow) BuiltinIlsObj{ 0x494C534Fu, idObj };
    if (!o) return lserrOutOfMemory;
    bool ok = false;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (tt::try_hash_insert_probe(g_ils_objs)) {
            g_ils_objs.insert(o);
            ok = true;
        }
    }
    if (!ok) { delete o; return lserrOutOfMemory; }
    if (!tt_poke(ppilsobj, (void *)o)) {
        bool erased = false;
        {
            tt::SysvScopedLock lk(g_msls_lock);
            if (g_ils_objs.erase(o)) { o->magic = 0; erased = true; }
        }
        if (erased) delete o;
        return lserrNullOutputParameter;
    }
    return lserrNone;
}
static WINAPI LSERR msls_obj_destroy_ils(void *pilsobj)
{
    auto *o = (BuiltinIlsObj *)pilsobj;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!o || !g_ils_objs.erase(o)) return lserrInvalidParameter;
        o->magic = 0;
    }
    delete o;
    return lserrNone;
}
static WINAPI LSERR msls_obj_set_doc(void *pilsobj, const void *plsdn)
{
    (void)plsdn;
    auto *o = (BuiltinIlsObj *)pilsobj;
    tt::ScopedLock lk(g_msls_lock);
    return (o && g_ils_objs.count(o) && o->magic == 0x494C534Fu) ? lserrNone : lserrInvalidParameter;
}
static WINAPI __attribute__((no_stack_protector)) LSERR msls_obj_create_ln(void *pilsobj, void **pplnobj)
{
    auto *o = (BuiltinIlsObj *)pilsobj;
    if (!pplnobj || !tt_mem_writable(pplnobj, sizeof(*pplnobj))) return lserrNullOutputParameter;
    auto *ln = new (std::nothrow) BuiltinLnObj{ 0x4C4E4F42u, o };
    if (!ln) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::ScopedLock lk(g_msls_lock);
        if (!o || !g_ils_objs.count(o) || o->magic != 0x494C534Fu) {
            ins_err = lserrInvalidParameter;
        } else if (!tt::try_hash_insert_probe(g_ln_objs)) {
            ins_err = lserrOutOfMemory;
        } else {
            g_ln_objs.insert(ln);
        }
    }
    if (ins_err != lserrNone) { delete ln; return ins_err; }
    if (!tt_poke(pplnobj, (void *)ln)) {
        bool erased = false;
        {
            tt::ScopedLock lk(g_msls_lock);
            if (g_ln_objs.erase(ln)) { ln->magic = 0; erased = true; }
        }
        if (erased) delete ln;
        return lserrNullOutputParameter;
    }
    return lserrNone;
}
static WINAPI LSERR msls_obj_destroy_ln(void *plnobj)
{
    auto *ln = (BuiltinLnObj *)plnobj;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!ln || !g_ln_objs.erase(ln)) return lserrInvalidParameter;
        ln->magic = 0;
    }
    delete ln;
    return lserrNone;
}
static WINAPI LSERR msls_obj_fmt(void *plnobj, const void *pfmtin, void *pfmtres)
{
    if (!plnobj || !pfmtin || !pfmtres || !tt_mem_writable(pfmtres, sizeof(DWORD))) return lserrInvalidParameter;
    *(DWORD *)pfmtres = 0;
    return lserrNone;
}
static WINAPI LSERR msls_obj_fmt_resume(void *plnobj, const void *rgbrk, DWORD nbrk, const void *pfmtin, void *pfmtres)
{
    (void)rgbrk; (void)nbrk;
    return msls_obj_fmt(plnobj, pfmtin, pfmtres);
}
static WINAPI LSERR msls_obj_mod_width(void *pdobj, void *plsrun, void *plsrun2, DWORD mwcls, LONG *pdur)
{
    (void)plsrun; (void)plsrun2; (void)mwcls;
    if (!pdobj) return lserrInvalidParameter;
    if (!pdur || !tt_mem_writable(pdur, sizeof(*pdur))) return lserrNullOutputParameter;
    *pdur = 0;
    return lserrNone;
}
static WINAPI LSERR msls_obj_truncate(void *plocchnk, void *pposichnk)
{
    if (!plocchnk || !pposichnk || !tt_mem_writable(pposichnk, sizeof(DWORD))) return lserrInvalidParameter;
    *(DWORD *)pposichnk = 0;
    return lserrNone;
}
static WINAPI LSERR msls_obj_find_break(void *plocchnk, void *pposichnk, DWORD brkcond, void *pbrkout)
{
    (void)pposichnk; (void)brkcond;
    if (!plocchnk || !pbrkout || !tt_mem_writable(pbrkout, sizeof(BOOL))) return lserrInvalidParameter;
    *(BOOL *)pbrkout = FALSE;
    return lserrNone;
}
static WINAPI LSERR msls_obj_force_break(void *plocchnk, void *pposichnk, void *pbrkout)
{
    return msls_obj_find_break(plocchnk, pposichnk, 0, pbrkout);
}
static WINAPI LSERR msls_obj_set_break(void *pdobj, DWORD brkkind, DWORD nbrk, void *rgbrk, DWORD *pnactual)
{
    (void)brkkind; (void)nbrk; (void)rgbrk;
    if (!pdobj) return lserrInvalidParameter;
    if (pnactual && tt_mem_writable(pnactual, sizeof(*pnactual))) *pnactual = 0;
    return lserrNone;
}
static WINAPI LSERR msls_obj_special_effects(void *pdobj, UINT *peffects)
{
    if (!pdobj) return lserrInvalidParameter;
    if (!peffects || !tt_mem_writable(peffects, sizeof(*peffects))) return lserrNullOutputParameter;
    *peffects = 0;
    return lserrNone;
}
static WINAPI LSERR msls_obj_fexpand(void *pdobj, BOOL *pfExpand)
{
    if (!pdobj) return lserrInvalidParameter;
    if (!pfExpand || !tt_mem_writable(pfExpand, sizeof(*pfExpand))) return lserrNullOutputParameter;
    *pfExpand = FALSE;
    return lserrNone;
}
static WINAPI LSERR msls_obj_calc_pres(void *pdobj, LONG dup, DWORD kjust, BOOL fLast)
{
    (void)dup; (void)kjust; (void)fLast;
    return pdobj ? lserrNone : lserrInvalidParameter;
}
static WINAPI LSERR msls_obj_query_pcp(void *pdobj, const LSPOINTUV_ *pt, void *pqin, void *pqout)
{
    (void)pt; (void)pqin;
    if (!pdobj || !pqout || !tt_mem_writable(pqout, sizeof(LSQOUT_)) || !tt_poke_zero(pqout, sizeof(LSQOUT_)))
        return lserrInvalidParameter;
    return lserrNone;
}
static WINAPI LSERR msls_obj_query_cp(void *pdobj, LSCP cp, void *pqin, void *pqout)
{
    (void)cp; (void)pqin;
    if (!pdobj || !pqout || !tt_mem_writable(pqout, sizeof(LSQOUT_)) || !tt_poke_zero(pqout, sizeof(LSQOUT_)))
        return lserrInvalidParameter;
    return lserrNone;
}
static WINAPI LSERR msls_obj_enum(void *pdobj, void *plsrun, void *plschp, LSCP cp, DWORD dcp, LSTFLOW lstflow, BOOL fRev, BOOL fGeom, const LSPOINT_ *pt, const LSHEIGHTS_ *ph, LONG dup)
{
    (void)plsrun; (void)plschp; (void)cp; (void)dcp; (void)lstflow; (void)fRev; (void)fGeom; (void)pt; (void)ph; (void)dup;
    return pdobj ? lserrNone : lserrInvalidParameter;
}
static WINAPI LSERR msls_obj_display(void *pdobj, const void *pdispin)
{
    return (pdobj && pdispin) ? lserrNone : lserrInvalidParameter;
}
static WINAPI LSERR msls_obj_destroy_dobj(void *pdobj)
{
    return pdobj ? lserrNone : lserrInvalidParameter;
}

static LSERR fill_builtin_lsimethods(LSIMETHODS_ *plsim)
{
    if (!plsim || !tt_mem_writable(plsim, sizeof(LSIMETHODS_))) return lserrNullOutputParameter;
    LSIMETHODS_ m = {};
    m.pfnCreateILSObj              = (void *)msls_obj_create_ils;
    m.pfnDestroyILSObj             = (void *)msls_obj_destroy_ils;
    m.pfnSetDoc                    = (void *)msls_obj_set_doc;
    m.pfnCreateLNObj               = (void *)msls_obj_create_ln;
    m.pfnDestroyLNObj              = (void *)msls_obj_destroy_ln;
    m.pfnFmt                       = (void *)msls_obj_fmt;
    m.pfnFmtResume                 = (void *)msls_obj_fmt_resume;
    m.pfnGetModWidthPrecedingChar  = (void *)msls_obj_mod_width;
    m.pfnGetModWidthFollowingChar  = (void *)msls_obj_mod_width;
    m.pfnTruncateChunk             = (void *)msls_obj_truncate;
    m.pfnFindPrevBreakChunk        = (void *)msls_obj_find_break;
    m.pfnFindNextBreakChunk        = (void *)msls_obj_find_break;
    m.pfnForceBreakChunk           = (void *)msls_obj_force_break;
    m.pfnSetBreak                  = (void *)msls_obj_set_break;
    m.pfnGetSpecialEffectsInside   = (void *)msls_obj_special_effects;
    m.pfnFExpandWithPrecedingChar  = (void *)msls_obj_fexpand;
    m.pfnFExpandWithFollowingChar  = (void *)msls_obj_fexpand;
    m.pfnCalcPresentation          = (void *)msls_obj_calc_pres;
    m.pfnQueryPointPcp             = (void *)msls_obj_query_pcp;
    m.pfnQueryCpPpoint             = (void *)msls_obj_query_cp;
    m.pfnEnum                      = (void *)msls_obj_enum;
    m.pfnDisplay                   = (void *)msls_obj_display;
    m.pfnDestroyDObj               = (void *)msls_obj_destroy_dobj;
    *plsim = m;
    return lserrNone;
}

/* ================================================================== Math & coordinate geometry */

static WINAPI LONG tt_LsLwMultDivR(LONG a, LONG b, LONG c)
{
    if (c == 0) return 0;
    int64_t p = (int64_t)a * (int64_t)b;
    bool neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)-p : (uint64_t)p;
    uint32_t uc = c < 0 ? 0u - (uint32_t)c : (uint32_t)c;
    uint64_t num = up + (uc >> 1);
    if ((uint32_t)(num >> 32) >= uc) return neg ? INT32_MIN : INT32_MAX;
    uint32_t rem;
    uint32_t q = (uint32_t)tt_div64_32(num, uc, &rem);
    if (!neg) return q > (uint32_t)INT32_MAX ? INT32_MAX : (LONG)q;
    return q >= (uint32_t)INT32_MAX + 1u ? INT32_MIN : (LONG)(0u - q);
}

static void uv_to_xy_delta(LSTFLOW tf, LONG u, LONG v, LONG *dx, LONG *dy)
{
    LONG su = (tf & LSTFLOW_UREVERSE) ? -u : u;
    LONG sv = (tf & LSTFLOW_VREVERSE) ? v : -v;
    if (tf & LSTFLOW_VERTICAL) {
        *dx = sv;
        *dy = su;
    } else {
        *dx = su;
        *dy = sv;
    }
}

static void xy_to_uv_delta(LSTFLOW tf, LONG dx, LONG dy, LONG *u, LONG *v)
{
    LONG raw_u = (tf & LSTFLOW_VERTICAL) ? dy : dx;
    LONG raw_v = (tf & LSTFLOW_VERTICAL) ? dx : dy;
    *u = (tf & LSTFLOW_UREVERSE) ? -raw_u : raw_u;
    *v = (tf & LSTFLOW_VREVERSE) ? raw_v : -raw_v;
}

static WINAPI LSERR tt_LsPointXYFromPointUV(const LSPOINT_ *pptXYOrigin, LSTFLOW lstflow,
                                            const LSPOINTUV_ *pptUV, LSPOINT_ *pptXY)
{
    if (!pptXY || !tt_mem_writable(pptXY, sizeof(LSPOINT_))) return lserrNullOutputParameter;
    if (!pptXYOrigin || !tt_mem_readable(pptXYOrigin, sizeof(LSPOINT_))
        || !pptUV || !tt_mem_readable(pptUV, sizeof(LSPOINTUV_)) || lstflow > 7u)
        return lserrInvalidParameter;
    LONG dx = 0, dy = 0;
    uv_to_xy_delta(lstflow, pptUV->u, pptUV->v, &dx, &dy);
    pptXY->x = (LONG)((int64_t)pptXYOrigin->x + dx);
    pptXY->y = (LONG)((int64_t)pptXYOrigin->y + dy);
    return lserrNone;
}

static WINAPI LSERR tt_LsPointUV2FromPointUV1(LSTFLOW lstflow1, const LSPOINTUV_ *pptUV1Origin,
                                              const LSPOINTUV_ *pptUV1, LSTFLOW lstflow2, LSPOINTUV_ *pptUV2)
{
    if (!pptUV2 || !tt_mem_writable(pptUV2, sizeof(LSPOINTUV_))) return lserrNullOutputParameter;
    if (!pptUV1Origin || !tt_mem_readable(pptUV1Origin, sizeof(LSPOINTUV_))
        || !pptUV1 || !tt_mem_readable(pptUV1, sizeof(LSPOINTUV_))
        || lstflow1 > 7u || lstflow2 > 7u)
        return lserrInvalidParameter;
    LONG du = (LONG)((int64_t)pptUV1->u - pptUV1Origin->u);
    LONG dv = (LONG)((int64_t)pptUV1->v - pptUV1Origin->v);
    LONG dx = 0, dy = 0;
    uv_to_xy_delta(lstflow1, du, dv, &dx, &dy);
    xy_to_uv_delta(lstflow2, dx, dy, &pptUV2->u, &pptUV2->v);
    return lserrNone;
}

/* ================================================================== Built-in method getters */

static WINAPI LSERR tt_LsGetHihLsimethods(LSIMETHODS_ *plsim)          { return fill_builtin_lsimethods(plsim); }
static WINAPI LSERR tt_LsGetReverseLsimethods(LSIMETHODS_ *plsim)      { return fill_builtin_lsimethods(plsim); }
static WINAPI LSERR tt_LsGetRubyLsimethods(LSIMETHODS_ *plsim)         { return fill_builtin_lsimethods(plsim); }
static WINAPI LSERR tt_LsGetTatenakayokoLsimethods(LSIMETHODS_ *plsim) { return fill_builtin_lsimethods(plsim); }
static WINAPI LSERR tt_LsGetWarichuLsimethods(LSIMETHODS_ *plsim)      { return fill_builtin_lsimethods(plsim); }

/* ================================================================== Context & document setup */

static WINAPI LSERR tt_LsCreateContext(const void *plsci, void **pplsc)
{
    if (!pplsc || !tt_mem_writable(pplsc, sizeof(*pplsc)) || !tt_poke(pplsc, (void *)nullptr))
        return lserrNullOutputParameter;
    if (!plsci || !tt_mem_readable(plsci, sizeof(DWORD))) return lserrInvalidParameter;
    auto *ctx = new (std::nothrow) LsContext();
    if (!ctx) return lserrOutOfMemory;
    bool ok = false;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (tt::try_hash_insert_probe(g_contexts)) {
            g_contexts.insert(ctx);
            ok = true;
        }
    }
    if (!ok) { delete ctx; return lserrOutOfMemory; }
    if (!tt_poke(pplsc, (void *)ctx)) {
        bool erased = false;
        {
            tt::SysvScopedLock lk(g_msls_lock);
            if (g_contexts.erase(ctx)) { ctx->magic = 0; erased = true; }
        }
        if (erased) delete ctx;
        return lserrNullOutputParameter;
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsDestroyContext(void *plsc)
{
    if (!plsc) return lserrNone;   /* Win11 26100: NULL context is a no-op */
    LsContext *to_del = nullptr;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        if (ctx->active_lines > 0 || ctx->active_sublines > 0 || !ctx->subline_stack.empty()) return lserrContextInUse;
        g_contexts.erase(ctx);
        ctx->magic = 0;
        to_del = ctx;
    }
    delete to_del;
    return lserrNone;
}

static WINAPI LSERR tt_LsSetDoc(void *plsc, BOOL fDisplay, BOOL fPresEqualRef, const LSDEVRES_ *plsdevres)
{
    if (!plsdevres || !tt_mem_readable(plsdevres, sizeof(LSDEVRES_))) return lserrInvalidParameter;
    LSDEVRES_ res = *plsdevres;
    if (res.dxrInch == 0 || res.dyrInch == 0 || (fDisplay && (res.dxpInch == 0 || res.dypInch == 0)))
        return lserrInvalidDeviceResolution;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->f_display = fDisplay;
    ctx->f_pres_equal_ref = fPresEqualRef;
    ctx->devres = res;
    return lserrNone;
}

static WINAPI LSERR tt_LsSetBreaking(void *plsc, DWORD cBrkClasses, const void *rglsbrk, DWORD cBrkCond, const BYTE *rgbrkcond)
{
    size_t sz = 0;
    if (cBrkClasses && (!rglsbrk || !tt::checked_mul((size_t)cBrkClasses, sizeof(DWORD), &sz) || !tt_mem_readable(rglsbrk, sz)))
        return lserrInvalidParameter;
    if (cBrkCond && (!rgbrkcond || !tt_mem_readable(rgbrkcond, cBrkCond)))
        return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->brk_classes = cBrkClasses;
    return lserrNone;
}

static WINAPI LSERR tt_LsSetCompression(void *plsc, DWORD cPriorities, DWORD cModWidthClasses, const void *rglsstinfo, DWORD cCompCond, const BYTE *rgcompcond)
{
    size_t sz = 0;
    if (cModWidthClasses && (!rglsstinfo || !tt::checked_mul((size_t)cModWidthClasses, sizeof(DWORD), &sz) || !tt_mem_readable(rglsstinfo, sz)))
        return lserrInvalidParameter;
    if (cCompCond && (!rgcompcond || !tt_mem_readable(rgcompcond, cCompCond)))
        return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->comp_priorities = cPriorities;
    ctx->comp_classes = cModWidthClasses;
    return lserrNone;
}

static WINAPI LSERR tt_LsSetExpansion(void *plsc, DWORD cModWidthClasses, const void *rglsexpan, DWORD cExpanCond, const BYTE *rgexpancond)
{
    size_t sz = 0;
    if (cModWidthClasses && (!rglsexpan || !tt::checked_mul((size_t)cModWidthClasses, sizeof(DWORD), &sz) || !tt_mem_readable(rglsexpan, sz)))
        return lserrInvalidParameter;
    if (cExpanCond && (!rgexpancond || !tt_mem_readable(rgexpancond, cExpanCond)))
        return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->expan_classes = cModWidthClasses;
    return lserrNone;
}

static WINAPI LSERR tt_LsSetModWidthPairs(void *plsc, DWORD cModWidthClasses, const BYTE *rgmodwidth)
{
    size_t cells = 0;
    if (cModWidthClasses && (!rgmodwidth || !tt::checked_mul((size_t)cModWidthClasses, (size_t)cModWidthClasses, &cells) || !tt_mem_readable(rgmodwidth, cells)))
        return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->modwidth_classes = cModWidthClasses;
    return lserrNone;
}

/* ================================================================== Line lifecycle & queries */

static WINAPI LSERR tt_LsCreateLine(void *plsc, LSCP cpFirst, LONG duaColumn,
                                    const void *rgBreakRecord, DWORD nBreakRecord,
                                    DWORD nAvailBreakRecord, void *rgBreakRecordOut,
                                    DWORD *pnActualBreakRecord, LSLINFO_ *plslinfo, void **pploline)
{
    (void)nAvailBreakRecord; (void)rgBreakRecordOut;
    if (!pploline || !tt_mem_writable(pploline, sizeof(*pploline)) || !tt_poke(pploline, (void *)nullptr))
        return lserrNullOutputParameter;
    if (!plslinfo || !tt_mem_writable(plslinfo, sizeof(LSLINFO_))) return lserrNullOutputParameter;
    if (pnActualBreakRecord && !tt_mem_writable(pnActualBreakRecord, sizeof(*pnActualBreakRecord)))
        return lserrInvalidParameter;
    if (nBreakRecord && (!rgBreakRecord || !tt_mem_readable(rgBreakRecord, sizeof(DWORD))))
        return lserrInvalidParameter;
    if (duaColumn < 0) return lserrInvalidParameter;

    auto *sub = new (std::nothrow) LsSubline();
    auto *line = new (std::nothrow) LsLine();
    if (!sub || !line) { delete sub; delete line; return lserrOutOfMemory; }

    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) {
            ins_err = lserrInvalidContext;
        } else if (!tt::try_hash_insert_probe(g_sublines)) {
            ins_err = lserrOutOfMemory;
        } else {
            g_sublines.insert(sub);
            if (!tt::try_hash_insert_probe(g_lines)) {
                g_sublines.erase(sub);
                ins_err = lserrOutOfMemory;
            } else {
                sub->ctx = ctx;
                sub->cp_first = cpFirst;
                sub->cp_lim = cpFirst;
                sub->ur_col_max = duaColumn;
                sub->finished = true;
                sub->is_line_main = true;
                sub->done_pres = true;
                line->ctx = ctx;
                line->main_subline = sub;
                line->cp_first = cpFirst;
                line->cp_lim = cpFirst;
                ctx->active_lines++;
                g_lines.insert(line);
            }
        }
    }
    if (ins_err != lserrNone) { delete sub; delete line; return ins_err; }

    LSLINFO_ info = {};
    info.cb = sizeof(LSLINFO_);
    info.cpLim = cpFirst;
    info.cpLimToContinue = cpFirst;
    LSERR poke_err = lserrNone;
    if (!tt_poke_copy(plslinfo, &info, sizeof info))
        poke_err = lserrNullOutputParameter;
    else if (pnActualBreakRecord && !tt_poke(pnActualBreakRecord, (DWORD)0))
        poke_err = lserrInvalidParameter;
    else if (!tt_poke(pploline, (void *)line))
        poke_err = lserrNullOutputParameter;
    if (poke_err != lserrNone) {
        bool erased = false;
        {
            tt::SysvScopedLock lk(g_msls_lock);
            if (g_lines.erase(line)) {
                if (line->main_subline) destroy_subline_locked(line->main_subline);
                if (valid_ctx_locked(plsc) && line->ctx->active_lines > 0) line->ctx->active_lines--;
                line->magic = 0;
                erased = true;
            }
        }
        if (erased) delete line;
        return poke_err;
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsDestroyLine(void *plsc, void *plsline)
{
    LsLine *to_del = nullptr;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        if (line->ctx != ctx) return lserrMismatchLineContext;
        g_lines.erase(line);
        if (line->main_subline) destroy_subline_locked(line->main_subline);
        if (ctx->active_lines > 0) ctx->active_lines--;
        line->magic = 0;
        to_del = line;
    }
    delete to_del;
    return lserrNone;
}

static WINAPI LSERR tt_LsDisplayLine(void *plsline, const LSPOINT_ *pptorg, UINT kdispmode, const LSRECT_ *prectClip)
{
    (void)kdispmode;
    if (!pptorg || !tt_mem_readable(pptorg, sizeof(LSPOINT_))) return lserrInvalidParameter;
    if (prectClip && !tt_mem_readable(prectClip, sizeof(LSRECT_))) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsLine *line = valid_line_locked(plsline);
    if (!line) return lserrInvalidLine;
    if (line->main_subline) line->main_subline->done_display = true;
    return lserrNone;
}

static WINAPI LSERR tt_LsEnumLine(void *plsline, BOOL fReverseOrder, BOOL fGeometryNeeded, const LSPOINT_ *pptorg)
{
    (void)fReverseOrder;
    if (fGeometryNeeded && (!pptorg || !tt_mem_readable(pptorg, sizeof(LSPOINT_)))) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    return valid_line_locked(plsline) ? lserrNone : lserrInvalidLine;
}

static WINAPI LSERR tt_LsModifyLineHeight(void *plsc, void *plsline, LONG dvpAbove, LONG dvpAscent, LONG dvpDescent, LONG dvpBelow)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsLine *line = valid_line_locked(plsline);
    if (!line) return lserrInvalidLine;
    if (line->ctx != ctx) return lserrMismatchLineContext;
    line->dvp_above = dvpAbove;
    line->dvp_ascent = dvpAscent;
    line->dvp_descent = dvpDescent;
    line->dvp_below = dvpBelow;
    return lserrNone;
}

static WINAPI LSERR tt_LsQueryFLineEmpty(void *plsline, BOOL *pfEmpty)
{
    if (!pfEmpty || !tt_mem_writable(pfEmpty, sizeof(*pfEmpty))) return lserrNullOutputParameter;
    BOOL empty = TRUE;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        empty = (!line->main_subline || line->main_subline->dnodes.empty()) ? TRUE : FALSE;
    }
    *pfEmpty = empty;
    return lserrNone;
}

static WINAPI LSERR tt_LsQueryLineDup(void *plsline, LONG *pdupStart, LONG *pdupLim, LONG *pdupTrail, LONG *pdupMinStart, LONG *pdupMaxLim)
{
    if (!pdupStart || !pdupLim || !pdupTrail || !pdupMinStart || !pdupMaxLim
        || !tt_mem_writable(pdupStart, sizeof(LONG)) || !tt_mem_writable(pdupLim, sizeof(LONG))
        || !tt_mem_writable(pdupTrail, sizeof(LONG)) || !tt_mem_writable(pdupMinStart, sizeof(LONG))
        || !tt_mem_writable(pdupMaxLim, sizeof(LONG)))
        return lserrNullOutputParameter;
    LONG s = 0, lim = 0, tr = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        s = line->dup_start;
        lim = line->main_subline ? line->main_subline->dup : line->dup_lim;
        tr = line->dup_trail;
    }
    *pdupStart = s;
    *pdupLim = lim;
    *pdupTrail = tr;
    *pdupMinStart = s;
    *pdupMaxLim = lim;
    return lserrNone;
}

static WINAPI LSERR tt_LsGetLineDur(void *plsc, void *plsline, LONG *pdurInclTrail, LONG *pdurExclTrail)
{
    if (!pdurInclTrail || !pdurExclTrail
        || !tt_mem_writable(pdurInclTrail, sizeof(LONG)) || !tt_mem_writable(pdurExclTrail, sizeof(LONG)))
        return lserrNullOutputParameter;
    LONG incl = 0, excl = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        if (line->ctx != ctx) return lserrMismatchLineContext;
        incl = line->dur_incl_trail;
        excl = line->dur_excl_trail;
    }
    *pdurInclTrail = incl;
    *pdurExclTrail = excl;
    return lserrNone;
}

static WINAPI LSERR tt_LsGetMinDurBreaks(void *plsc, void *plsline, LONG *pdurMinInclTrail, LONG *pdurMinExclTrail)
{
    if (!pdurMinInclTrail || !pdurMinExclTrail
        || !tt_mem_writable(pdurMinInclTrail, sizeof(LONG)) || !tt_mem_writable(pdurMinExclTrail, sizeof(LONG)))
        return lserrNullOutputParameter;
    LONG min_i = 0, min_e = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        if (line->ctx != ctx) return lserrMismatchLineContext;
        min_i = line->dur_min_incl;
        min_e = line->dur_min_excl;
    }
    *pdurMinInclTrail = min_i;
    *pdurMinExclTrail = min_e;
    return lserrNone;
}

static LSERR query_subline_cp_impl(LsSubline *sub, LSCP cpQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    if (!pnActualDepth || !tt_mem_writable(pnActualDepth, sizeof(DWORD))
        || !pcell || !tt_mem_writable(pcell, sizeof(LSTEXTCELL_)))
        return lserrNullOutputParameter;
    size_t qbytes = 0;
    if (nDepthMax == 0 || !rglsqout || !tt::checked_mul((size_t)nDepthMax, sizeof(LSQOUT_), &qbytes)
        || !tt_mem_writable(rglsqout, qbytes))
        return lserrInvalidParameter;

    LSQOUT_ q = {};
    LSTEXTCELL_ cell = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!valid_subline_locked(sub)) return lserrInvalidSubline;
        q.plssubl = sub;
        q.cpFirstSubline = sub->cp_first;
        q.dcpSubline = (DWORD)(sub->cp_lim - sub->cp_first);
        q.lstflowSubline = sub->lstflow;
        cell.cpStartCell = cpQuery;
        cell.cpEndCell = cpQuery;
        LONG u = 0;
        for (const LsDnode *d : sub->dnodes) {
            if (cpQuery >= d->cp && cpQuery < d->cp + (LSCP)d->dcp) {
                q.pdobj = d->pdobj;
                q.cpFirstObj = d->cp;
                q.dcpObj = d->dcp;
                q.plsrun = d->plsrun;
                q.dupObj = d->dup;
                q.dupRun = d->dup;
                q.heightsPresObj = d->objdim.heightsPres;
                q.heightsPresRun = d->objdim.heightsPres;
                q.pointUvStartObj.u = u;
                cell.cpStartCell = d->cp;
                cell.cpEndCell = d->cp + (LSCP)d->dcp;
                cell.pointUvStartCell.u = u;
                cell.dupCell = d->dup;
                cell.cCharsInCell = d->dcp;
                cell.pdobj = d->pdobj;
                break;
            }
            u += d->dup;
        }
    }
    rglsqout[0] = q;
    *pnActualDepth = 1;
    *pcell = cell;
    return lserrNone;
}

static LSERR query_subline_pt_impl(LsSubline *sub, const LSPOINTUV_ *ptQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    if (!ptQuery || !tt_mem_readable(ptQuery, sizeof(LSPOINTUV_))) return lserrInvalidParameter;
    if (!pnActualDepth || !tt_mem_writable(pnActualDepth, sizeof(DWORD))
        || !pcell || !tt_mem_writable(pcell, sizeof(LSTEXTCELL_)))
        return lserrNullOutputParameter;
    size_t qbytes = 0;
    if (nDepthMax == 0 || !rglsqout || !tt::checked_mul((size_t)nDepthMax, sizeof(LSQOUT_), &qbytes)
        || !tt_mem_writable(rglsqout, qbytes))
        return lserrInvalidParameter;

    LONG target_u = ptQuery->u;
    LSQOUT_ q = {};
    LSTEXTCELL_ cell = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!valid_subline_locked(sub)) return lserrInvalidSubline;
        q.plssubl = sub;
        q.cpFirstSubline = sub->cp_first;
        q.dcpSubline = (DWORD)(sub->cp_lim - sub->cp_first);
        q.lstflowSubline = sub->lstflow;
        cell.cpStartCell = sub->cp_first;
        cell.cpEndCell = sub->cp_first;
        LONG u = 0;
        for (const LsDnode *d : sub->dnodes) {
            if (target_u >= u && target_u < u + d->dup) {
                q.pdobj = d->pdobj;
                q.cpFirstObj = d->cp;
                q.dcpObj = d->dcp;
                q.plsrun = d->plsrun;
                q.dupObj = d->dup;
                q.dupRun = d->dup;
                q.pointUvStartObj.u = u;
                cell.cpStartCell = d->cp;
                cell.cpEndCell = d->cp + (LSCP)d->dcp;
                cell.pointUvStartCell.u = u;
                cell.dupCell = d->dup;
                cell.cCharsInCell = d->dcp;
                cell.pdobj = d->pdobj;
                break;
            }
            u += d->dup;
        }
    }
    rglsqout[0] = q;
    *pnActualDepth = 1;
    *pcell = cell;
    return lserrNone;
}

static WINAPI LSERR tt_LsQueryLineCpPpoint(void *plsline, LSCP cpQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    LsSubline *sub = nullptr;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        sub = line->main_subline;
    }
    return query_subline_cp_impl(sub, cpQuery, nDepthMax, rglsqout, pnActualDepth, pcell);
}

static WINAPI LSERR tt_LsQueryLinePointPcp(void *plsline, const LSPOINTUV_ *ptQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    LsSubline *sub = nullptr;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsLine *line = valid_line_locked(plsline);
        if (!line) return lserrInvalidLine;
        sub = line->main_subline;
    }
    return query_subline_pt_impl(sub, ptQuery, nDepthMax, rglsqout, pnActualDepth, pcell);
}

static WINAPI LSERR tt_LsQueryTextCellDetails(void *plsline, const void *pdobj, LSCP cpStartCell,
                                              DWORD nCharsInCell, DWORD nGlyphsInCell,
                                              WCHAR *pwch, DWORD *pgindex, LONG *pdup, LONG *pgoffset, LONG *pCharWidths)
{
    (void)pdobj; (void)cpStartCell;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!valid_line_locked(plsline)) return lserrInvalidLine;
    }
    size_t cb = 0;
    if (nCharsInCell && pwch) {
        if (!tt::checked_mul((size_t)nCharsInCell, sizeof(WCHAR), &cb) || !tt_mem_writable(pwch, cb) || !tt_poke_zero(pwch, cb))
            return lserrInvalidParameter;
    }
    if (nGlyphsInCell && pgindex) {
        if (!tt::checked_mul((size_t)nGlyphsInCell, sizeof(DWORD), &cb) || !tt_mem_writable(pgindex, cb) || !tt_poke_zero(pgindex, cb))
            return lserrInvalidParameter;
    }
    if (nGlyphsInCell && pdup) {
        if (!tt::checked_mul((size_t)nGlyphsInCell, sizeof(LONG), &cb) || !tt_mem_writable(pdup, cb) || !tt_poke_zero(pdup, cb))
            return lserrInvalidParameter;
    }
    if (nGlyphsInCell && pgoffset) {
        if (!tt::checked_mul((size_t)nGlyphsInCell, sizeof(LONG) * 2, &cb) || !tt_mem_writable(pgoffset, cb) || !tt_poke_zero(pgoffset, cb))
            return lserrInvalidParameter;
    }
    if (nCharsInCell && pCharWidths) {
        if (!tt::checked_mul((size_t)nCharsInCell, sizeof(LONG), &cb) || !tt_mem_writable(pCharWidths, cb) || !tt_poke_zero(pCharWidths, cb))
            return lserrInvalidParameter;
    }
    return lserrNone;
}

/* ================================================================== Subline lifecycle & operations */

static WINAPI LSERR tt_LsCreateSubline(void *plsc, LSCP cpFirst, LONG urColumnMax, LSTFLOW lstflow, BOOL fContiguousFetch)
{
    (void)fContiguousFetch;
    if (urColumnMax < 0 || lstflow > 7u) return lserrInvalidParameter;
    auto *sub = new (std::nothrow) LsSubline();
    if (!sub) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) {
            ins_err = lserrInvalidContext;
        } else if (!tt::try_vec_grow(ctx->subline_stack, ctx->subline_stack.size() + 1u) ||
                   !tt::try_hash_insert_probe(g_sublines)) {
            ins_err = lserrOutOfMemory;
        } else {
            sub->ctx = ctx;
            sub->cp_first = cpFirst;
            sub->cp_lim = cpFirst;
            sub->ur_col_max = urColumnMax;
            sub->lstflow = lstflow;
            g_sublines.insert(sub);
            ctx->active_sublines++;
            ctx->subline_stack.push_back(sub);
        }
    }
    if (ins_err != lserrNone) { delete sub; return ins_err; }
    return lserrNone;
}

static WINAPI LSERR tt_LsFinishCurrentSubline(void *plsc, void **pplssubl)
{
    if (!pplssubl || !tt_mem_writable(pplssubl, sizeof(*pplssubl)) || !tt_poke(pplssubl, (void *)nullptr))
        return lserrNullOutputParameter;
    LsSubline *finished = nullptr;
    {
        tt::ScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        if (ctx->subline_stack.empty()) return lserrWrongSublineState;
        finished = ctx->subline_stack.back();
        ctx->subline_stack.pop_back();
        recalc_subline_locked(finished);
        finished->finished = true;
    }
    if (!tt_poke(pplssubl, (void *)finished)) {
        tt::ScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (ctx && valid_subline_locked(finished) && finished->ctx == ctx) {
            if (tt::try_vec_grow(ctx->subline_stack, ctx->subline_stack.size() + 1u)) {
                finished->finished = false;
                ctx->subline_stack.push_back(finished);
            }
        }
        return lserrNullOutputParameter;
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsDestroySubline(void *plssubl)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsSubline *sub = valid_subline_locked(plssubl);
    if (!sub) return lserrInvalidSubline;
    if (sub->is_line_main) return lserrWrongSublineState;
    if (valid_ctx_locked(sub->ctx)) {
        auto &st = sub->ctx->subline_stack;
        st.erase(std::remove(st.begin(), st.end(), sub), st.end());
    }
    destroy_subline_locked(sub);
    return lserrNone;
}

static WINAPI LSERR tt_LsFetchAppendToCurrentSubline(void *plsc, DWORD lsdcp, const void *plsesc, DWORD cEsc,
                                                     BOOL *pfSuccessful, DWORD *pfmtr, void **pplsdnFirst,
                                                     void **pplsdnLast, OBJDIM_ *pobjdim)
{
    if (cEsc && (!plsesc || !tt_mem_readable(plsesc, sizeof(WCHAR)))) return lserrInvalidParameter;
    if (!pfSuccessful || !tt_mem_writable(pfSuccessful, sizeof(BOOL))
        || !pfmtr || !tt_mem_writable(pfmtr, sizeof(DWORD))
        || !pobjdim || !tt_mem_writable(pobjdim, sizeof(OBJDIM_)))
        return lserrNullOutputParameter;
    if (pplsdnFirst && !tt_mem_writable(pplsdnFirst, sizeof(void *))) return lserrInvalidParameter;
    if (pplsdnLast && !tt_mem_writable(pplsdnLast, sizeof(void *))) return lserrInvalidParameter;

    auto *dn = new (std::nothrow) LsDnode();
    if (!dn) return lserrOutOfMemory;
    OBJDIM_ dim = {};
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) ins_err = lserrInvalidContext;
        else if (ctx->subline_stack.empty()) ins_err = lserrWrongSublineState;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            dn->ctx = ctx;
            dn->subline = sub;
            dn->cp = sub->cp_lim;
            dn->dcp = lsdcp;
            if (!attach_dnode_locked(sub, dn)) ins_err = lserrOutOfMemory;
            else {
                recalc_subline_locked(sub);
                dim = sub->objdim;
            }
        }
    }
    if (ins_err != lserrNone) { delete dn; return ins_err; }
    LSERR poke_err = lserrNone;
    if (!tt_poke(pfmtr, (DWORD)0) || !tt_poke_copy(pobjdim, &dim, sizeof dim))
        poke_err = lserrNullOutputParameter;
    else if ((pplsdnFirst && !tt_poke(pplsdnFirst, (void *)dn)) ||
             (pplsdnLast && !tt_poke(pplsdnLast, (void *)dn)))
        poke_err = lserrInvalidParameter;
    else if (!tt_poke(pfSuccessful, (BOOL)TRUE))
        poke_err = lserrNullOutputParameter;
    if (poke_err != lserrNone) {
        (void)tt_poke(pfSuccessful, (BOOL)FALSE);
        if (pplsdnFirst) (void)tt_poke(pplsdnFirst, (void *)nullptr);
        if (pplsdnLast) (void)tt_poke(pplsdnLast, (void *)nullptr);
        bool erased = false;
        {
            tt::SysvScopedLock lk(g_msls_lock);
            if (g_dnodes.erase(dn)) {
                if (valid_subline_locked(dn->subline)) {
                    auto &v = dn->subline->dnodes;
                    v.erase(std::remove(v.begin(), v.end(), dn), v.end());
                    recalc_subline_locked(dn->subline);
                }
                dn->magic = 0;
                erased = true;
            }
        }
        if (erased) delete dn;
        return poke_err;
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsFetchAppendToCurrentSublineResume(void *plsc, const void *rgBreakRecord, DWORD nBreakRecord,
                                                           DWORD lsdcp, const void *plsesc, DWORD cEsc,
                                                           BOOL *pfSuccessful, DWORD *pfmtr, void **pplsdnFirst,
                                                           void **pplsdnLast, OBJDIM_ *pobjdim)
{
    if (nBreakRecord && (!rgBreakRecord || !tt_mem_readable(rgBreakRecord, sizeof(DWORD))))
        return lserrInvalidParameter;
    return tt_LsFetchAppendToCurrentSubline(plsc, lsdcp, plsesc, cEsc, pfSuccessful, pfmtr, pplsdnFirst, pplsdnLast, pobjdim);
}

static WINAPI LSERR tt_LsAppendRunToCurrentSubline(void *plsc, void *plsrun, const void *plschp,
                                                   const WCHAR *lpwchRun, DWORD cchRun, LSTFLOW lstflow, DWORD *pfmtr)
{
    (void)plschp;
    if (!pfmtr || !tt_mem_writable(pfmtr, sizeof(DWORD))) return lserrNullOutputParameter;
    size_t cb = 0;
    if (cchRun && (!lpwchRun || !tt::checked_mul((size_t)cchRun, sizeof(WCHAR), &cb) || !tt_mem_readable(lpwchRun, cb)))
        return lserrInvalidParameter;
    if (lstflow > 7u) return lserrInvalidParameter;

    auto *dn = new (std::nothrow) LsDnode();
    if (!dn) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) ins_err = lserrInvalidContext;
        else if (ctx->subline_stack.empty()) ins_err = lserrWrongSublineState;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            dn->ctx = ctx;
            dn->subline = sub;
            dn->cp = sub->cp_lim;
            dn->dcp = cchRun;
            dn->plsrun = plsrun;
            if (!attach_dnode_locked(sub, dn)) ins_err = lserrOutOfMemory;
            else recalc_subline_locked(sub);
        }
    }
    if (ins_err != lserrNone) { delete dn; return ins_err; }
    if (!tt_poke(pfmtr, (DWORD)0)) {
        bool erased = false;
        {
            tt::SysvScopedLock lk(g_msls_lock);
            if (g_dnodes.erase(dn)) {
                if (valid_subline_locked(dn->subline)) {
                    auto &v = dn->subline->dnodes;
                    v.erase(std::remove(v.begin(), v.end(), dn), v.end());
                    recalc_subline_locked(dn->subline);
                }
                dn->magic = 0;
                erased = true;
            }
        }
        if (erased) delete dn;
        return lserrNullOutputParameter;
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsResetRMInCurrentSubline(void *plsc, LONG urColumnMax)
{
    if (urColumnMax < 0) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    if (ctx->subline_stack.empty()) return lserrWrongSublineState;
    ctx->subline_stack.back()->ur_col_max = urColumnMax;
    return lserrNone;
}

static WINAPI LSERR tt_LsDisplaySubline(void *plssubl, const LSPOINT_ *pptorg, UINT kdispmode, const LSRECT_ *prectClip)
{
    (void)kdispmode;
    if (!pptorg || !tt_mem_readable(pptorg, sizeof(LSPOINT_))) return lserrInvalidParameter;
    if (prectClip && !tt_mem_readable(prectClip, sizeof(LSRECT_))) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsSubline *sub = valid_subline_locked(plssubl);
    if (!sub) return lserrInvalidSubline;
    sub->done_display = true;
    return lserrNone;
}

static WINAPI LSERR tt_LsEnumSubline(void *plssubl, BOOL fReverseOrder, BOOL fGeometryNeeded, const LSPOINT_ *pptorg)
{
    (void)fReverseOrder;
    if (fGeometryNeeded && (!pptorg || !tt_mem_readable(pptorg, sizeof(LSPOINT_)))) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    return valid_subline_locked(plssubl) ? lserrNone : lserrInvalidSubline;
}

static WINAPI LSERR tt_LsQueryCpPpointSubline(void *plssubl, LSCP cpQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    return query_subline_cp_impl((LsSubline *)plssubl, cpQuery, nDepthMax, rglsqout, pnActualDepth, pcell);
}

static WINAPI LSERR tt_LsQueryPointPcpSubline(void *plssubl, const LSPOINTUV_ *ptQuery, DWORD nDepthMax, LSQOUT_ *rglsqout, DWORD *pnActualDepth, LSTEXTCELL_ *pcell)
{
    return query_subline_pt_impl((LsSubline *)plssubl, ptQuery, nDepthMax, rglsqout, pnActualDepth, pcell);
}

static WINAPI LSERR tt_LsMatchPresSubline(void *plssubl)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsSubline *sub = valid_subline_locked(plssubl);
    if (!sub) return lserrInvalidSubline;
    sub->done_pres = true;
    return lserrNone;
}

static WINAPI LSERR tt_LsCompressSubline(void *plssubl, LONG lPriority, LONG durTarget)
{
    (void)lPriority;
    if (durTarget < 0) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsSubline *sub = valid_subline_locked(plssubl);
    if (!sub) return lserrInvalidSubline;
    if (sub->dup > durTarget) sub->dup = durTarget;
    return lserrNone;
}

static WINAPI LSERR tt_LsExpandSubline(void *plssubl, DWORD kjust, LONG durTarget)
{
    (void)kjust;
    if (durTarget < 0) return lserrInvalidParameter;
    tt::SysvScopedLock lk(g_msls_lock);
    LsSubline *sub = valid_subline_locked(plssubl);
    if (!sub) return lserrInvalidSubline;
    if (sub->dup < durTarget) sub->dup = durTarget;
    return lserrNone;
}

static WINAPI LSERR tt_LsSqueezeSubline(void *plssubl, LONG durTarget, BOOL *pfSuccessful, LONG *pdurExtra)
{
    if (!pfSuccessful || !tt_mem_writable(pfSuccessful, sizeof(BOOL))
        || !pdurExtra || !tt_mem_writable(pdurExtra, sizeof(LONG)))
        return lserrNullOutputParameter;
    if (durTarget < 0) return lserrInvalidParameter;
    BOOL ok = FALSE;
    LONG extra = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        if (sub->objdim.dur <= durTarget) {
            ok = TRUE;
        } else {
            extra = sub->objdim.dur - durTarget;
        }
    }
    *pfSuccessful = ok;
    *pdurExtra = extra;
    return lserrNone;
}

static WINAPI LSERR tt_LsTruncateSubline(void *plssubl, LONG urColumnMax, LSCP *pcpTruncate)
{
    if (!pcpTruncate || !tt_mem_writable(pcpTruncate, sizeof(LSCP))) return lserrNullOutputParameter;
    if (urColumnMax < 0) return lserrInvalidParameter;
    LSCP cp = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        cp = sub->cp_lim;
        LONG acc = 0;
        for (const LsDnode *d : sub->dnodes) {
            if (acc + d->objdim.dur > urColumnMax) {
                cp = d->cp;
                break;
            }
            acc += d->objdim.dur;
        }
    }
    *pcpTruncate = cp;
    return lserrNone;
}

static LSERR find_break_subline_impl(void *plssubl, BOOL fFirstOnLine, LSCP cpTruncate, LONG urColumnMax,
                                     BOOL *pfSuccessful, LSCP *pcpBreak, OBJDIM_ *pobjdim, DWORD *pbrkpos)
{
    (void)fFirstOnLine; (void)urColumnMax;
    if (!pfSuccessful || !tt_mem_writable(pfSuccessful, sizeof(BOOL))
        || !pcpBreak || !tt_mem_writable(pcpBreak, sizeof(LSCP))
        || !pobjdim || !tt_mem_writable(pobjdim, sizeof(OBJDIM_))
        || !pbrkpos || !tt_mem_writable(pbrkpos, sizeof(DWORD)))
        return lserrNullOutputParameter;
    LSCP cp = cpTruncate;
    OBJDIM_ dim = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        if (cp < sub->cp_first) cp = sub->cp_first;
        if (cp > sub->cp_lim) cp = sub->cp_lim;
        dim = sub->objdim;
    }
    *pfSuccessful = TRUE;
    *pcpBreak = cp;
    *pobjdim = dim;
    *pbrkpos = 0;
    return lserrNone;
}

static WINAPI LSERR tt_LsFindNextBreakSubline(void *plssubl, BOOL fFirstOnLine, LSCP cpTruncate, LONG urColumnMax,
                                              BOOL *pfSuccessful, LSCP *pcpBreak, OBJDIM_ *pobjdim, DWORD *pbrkpos)
{
    return find_break_subline_impl(plssubl, fFirstOnLine, cpTruncate, urColumnMax, pfSuccessful, pcpBreak, pobjdim, pbrkpos);
}

static WINAPI LSERR tt_LsFindPrevBreakSubline(void *plssubl, BOOL fFirstOnLine, LSCP cpTruncate, LONG urColumnMax,
                                              BOOL *pfSuccessful, LSCP *pcpBreak, OBJDIM_ *pobjdim, DWORD *pbrkpos)
{
    return find_break_subline_impl(plssubl, fFirstOnLine, cpTruncate, urColumnMax, pfSuccessful, pcpBreak, pobjdim, pbrkpos);
}

static WINAPI LSERR tt_LsForceBreakSubline(void *plssubl, BOOL fFirstOnLine, LSCP cpTruncate, LONG urColumnMax,
                                           LSCP *pcpBreak, OBJDIM_ *pobjdim, DWORD *pbrkpos)
{
    BOOL ok = FALSE;
    return find_break_subline_impl(plssubl, fFirstOnLine, cpTruncate, urColumnMax, &ok, pcpBreak, pobjdim, pbrkpos);
}

static WINAPI LSERR tt_LsSetBreakSubline(void *plssubl, DWORD brkkind, DWORD nBreakRecord, void *rgBreakRecord, DWORD *pnActualBreakRecord)
{
    (void)brkkind;
    if (nBreakRecord && (!rgBreakRecord || !tt_mem_writable(rgBreakRecord, sizeof(DWORD)))) return lserrInvalidParameter;
    if (pnActualBreakRecord && !tt_mem_writable(pnActualBreakRecord, sizeof(DWORD))) return lserrInvalidParameter;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        if (!valid_subline_locked(plssubl)) return lserrInvalidSubline;
    }
    if (pnActualBreakRecord) *pnActualBreakRecord = 0;
    return lserrNone;
}

static WINAPI LSERR tt_LsGetSpecialEffectsSubline(void *plssubl, UINT *pEffectsFlags)
{
    if (!pEffectsFlags || !tt_mem_writable(pEffectsFlags, sizeof(UINT))) return lserrNullOutputParameter;
    UINT fx = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        fx = sub->effects;
    }
    *pEffectsFlags = fx;
    return lserrNone;
}

/* ================================================================== Lsdn* (Dnode APIs) */

static WINAPI LSERR tt_LsdnFinishRegular(void *plsc, DWORD lsdcp, void *plsrun, void *pdobj, const OBJDIM_ *pobjdim)
{
    OBJDIM_ dim = {};
    if (!pobjdim || !tt_mem_readable(pobjdim, sizeof(OBJDIM_)) || !tt_peek_copy(&dim, pobjdim, sizeof(OBJDIM_)))
        return lserrInvalidParameter;
    auto *dn = new (std::nothrow) LsDnode();
    if (!dn) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) ins_err = lserrInvalidContext;
        else if (ctx->subline_stack.empty()) ins_err = lserrWrongSublineState;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            dn->ctx = ctx;
            dn->subline = sub;
            dn->cp = sub->cp_lim;
            dn->dcp = lsdcp;
            dn->plsrun = plsrun;
            dn->pdobj = pdobj;
            dn->objdim = dim;
            dn->dup = dim.dur;
            if (!attach_dnode_locked(sub, dn)) ins_err = lserrOutOfMemory;
            else recalc_subline_locked(sub);
        }
    }
    if (ins_err != lserrNone) { delete dn; return ins_err; }
    return lserrNone;
}

static WINAPI LSERR tt_LsdnFinishRegularAddAdvancePen(void *plsc, DWORD lsdcp, void *plsrun, void *pdobj,
                                                      const OBJDIM_ *pobjdim, LONG durPen, LONG dvrPen, LONG dvpPen)
{
    LSERR r = tt_LsdnFinishRegular(plsc, lsdcp, plsrun, pdobj, pobjdim);
    if (r != lserrNone) return r;
    auto *pen = new (std::nothrow) LsDnode();
    if (!pen) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx || ctx->subline_stack.empty()) ins_err = lserrInvalidContext;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            pen->ctx = ctx;
            pen->subline = sub;
            pen->cp = sub->cp_lim;
            pen->is_pen = true;
            pen->dur_pen = durPen;
            pen->dvr_pen = dvrPen;
            pen->dvp_pen = dvpPen;
            pen->dup = durPen;
            if (!attach_dnode_locked(sub, pen)) ins_err = lserrOutOfMemory;
            else recalc_subline_locked(sub);
        }
    }
    if (ins_err != lserrNone) { delete pen; return ins_err; }
    return lserrNone;
}

static WINAPI LSERR tt_LsdnFinishByPen(void *plsc, DWORD lsdcp, void *plsrun, void *pdobj, LONG dur, LONG dvr, LONG dvp)
{
    auto *pen = new (std::nothrow) LsDnode();
    if (!pen) return lserrOutOfMemory;
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) ins_err = lserrInvalidContext;
        else if (ctx->subline_stack.empty()) ins_err = lserrWrongSublineState;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            pen->ctx = ctx;
            pen->subline = sub;
            pen->cp = sub->cp_lim;
            pen->dcp = lsdcp;
            pen->plsrun = plsrun;
            pen->pdobj = pdobj;
            pen->is_pen = true;
            pen->dur_pen = dur;
            pen->dvr_pen = dvr;
            pen->dvp_pen = dvp;
            pen->dup = dur;
            if (!attach_dnode_locked(sub, pen)) ins_err = lserrOutOfMemory;
            else recalc_subline_locked(sub);
        }
    }
    if (ins_err != lserrNone) { delete pen; return ins_err; }
    return lserrNone;
}

static WINAPI LSERR tt_LsdnFinishBySubline(void *plsc, DWORD lsdcp, void *plsrun, void *pdobj, void *plssubl, const OBJDIM_ *pobjdim)
{
    OBJDIM_ dim = {};
    if (!pobjdim || !tt_mem_readable(pobjdim, sizeof(OBJDIM_)) || !tt_peek_copy(&dim, pobjdim, sizeof(OBJDIM_)))
        return lserrInvalidParameter;
    auto *dn = new (std::nothrow) LsDnode();
    if (!dn) return lserrOutOfMemory;
    if (!tt::try_vec_grow(dn->child_sublines, 1u)) { delete dn; return lserrOutOfMemory; }
    LSERR ins_err = lserrNone;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        LsSubline *child = ctx ? valid_subline_locked(plssubl) : nullptr;
        if (!ctx) ins_err = lserrInvalidContext;
        else if (!child) ins_err = lserrInvalidSubline;
        else if (child->ctx != ctx) ins_err = lserrInvalidSublineContext;
        else if (ctx->subline_stack.empty()) ins_err = lserrWrongSublineState;
        else {
            LsSubline *sub = ctx->subline_stack.back();
            dn->ctx = ctx;
            dn->subline = sub;
            dn->cp = sub->cp_lim;
            dn->dcp = lsdcp;
            dn->plsrun = plsrun;
            dn->pdobj = pdobj;
            dn->objdim = dim;
            dn->dup = dim.dur;
            if (!attach_dnode_locked(sub, dn)) ins_err = lserrOutOfMemory;
            else {
                dn->child_sublines.push_back(child);
                recalc_subline_locked(sub);
            }
        }
    }
    if (ins_err != lserrNone) { delete dn; return ins_err; }
    return lserrNone;
}

static WINAPI LSERR tt_LsdnFinishByOneChar(void *plsc, LONG dur, const void *plschp, void *plsrun, WCHAR wch)
{
    (void)plschp; (void)wch;
    OBJDIM_ dim = {};
    dim.dur = dur;
    return tt_LsdnFinishRegular(plsc, 1, plsrun, nullptr, &dim);
}

static WINAPI LSERR tt_LsdnFinishDelete(void *plsc, DWORD lsdcp)
{
    (void)lsdcp;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    if (ctx->subline_stack.empty()) return lserrWrongSublineState;
    LsSubline *sub = ctx->subline_stack.back();
    if (!sub->dnodes.empty()) {
        LsDnode *d = sub->dnodes.back();
        sub->dnodes.pop_back();
        if (g_dnodes.erase(d)) { d->magic = 0; delete d; }
        recalc_subline_locked(sub);
    }
    return lserrNone;
}

static WINAPI LSERR tt_LsdnFinishDeleteAll(void *plsc, DWORD lsdcp)
{
    (void)lsdcp;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    if (ctx->subline_stack.empty()) return lserrWrongSublineState;
    LsSubline *sub = ctx->subline_stack.back();
    for (LsDnode *d : sub->dnodes) {
        if (g_dnodes.erase(d)) { d->magic = 0; delete d; }
    }
    sub->dnodes.clear();
    recalc_subline_locked(sub);
    return lserrNone;
}

static WINAPI LSERR tt_LsdnDistribute(void *plsc, void *plsdnFirst, void *plsdnLast, LONG dupDistribute)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsDnode *d1 = valid_dnode_locked(plsdnFirst);
    LsDnode *d2 = valid_dnode_locked(plsdnLast);
    if (!d1 || !d2 || d1->ctx != ctx || d2->ctx != ctx || d1->subline != d2->subline) return lserrInvalidDnode;
    LsSubline *sub = d1->subline;
    auto it1 = std::find(sub->dnodes.begin(), sub->dnodes.end(), d1);
    auto it2 = std::find(sub->dnodes.begin(), sub->dnodes.end(), d2);
    if (it1 == sub->dnodes.end() || it2 == sub->dnodes.end() || it1 > it2) return lserrInvalidDnode;
    size_t cnt = (size_t)(it2 - it1) + 1;
    LONG per = dupDistribute / (LONG)cnt;
    LONG rem = dupDistribute % (LONG)cnt;
    for (auto it = it1; it <= it2; ++it) {
        (*it)->dup += per + (it == it2 ? rem : 0);
    }
    recalc_subline_locked(sub);
    return lserrNone;
}

static WINAPI LSERR tt_LsdnGetCurTabInfo(void *plsc, LSTABINFO_ *plstabinfo)
{
    if (!plstabinfo || !tt_mem_writable(plstabinfo, sizeof(LSTABINFO_))) return lserrNullOutputParameter;
    LSTABINFO_ info = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        if (!ctx->tab_pending) return lserrCurrentDnodeIsNotTab;
        info = ctx->cur_tab;
    }
    *plstabinfo = info;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnGetDup(void *plsc, void *plsdn, LONG *pdup)
{
    if (!pdup || !tt_mem_writable(pdup, sizeof(LONG))) return lserrNullOutputParameter;
    LONG dup = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsDnode *d = valid_dnode_locked(plsdn);
        if (!d || d->ctx != ctx) return lserrInvalidDnode;
        dup = d->dup;
    }
    *pdup = dup;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnGetFormatDepth(void *plsc, DWORD *pnDepthFormatLine)
{
    if (!pnDepthFormatLine || !tt_mem_writable(pnDepthFormatLine, sizeof(DWORD))) return lserrNullOutputParameter;
    DWORD depth = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        depth = (DWORD)ctx->subline_stack.size();
    }
    *pnDepthFormatLine = depth;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnModifyParaEnding(void *plsc, DWORD endr)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->para_ending = endr;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnQueryObjDimRange(void *plsc, void *plsdnFirst, void *plsdnLast, OBJDIM_ *pobjdim)
{
    if (!pobjdim || !tt_mem_writable(pobjdim, sizeof(OBJDIM_))) return lserrNullOutputParameter;
    OBJDIM_ acc = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsDnode *d1 = valid_dnode_locked(plsdnFirst);
        LsDnode *d2 = valid_dnode_locked(plsdnLast);
        if (!d1 || !d2 || d1->ctx != ctx || d2->ctx != ctx || d1->subline != d2->subline) return lserrInvalidDnode;
        LsSubline *sub = d1->subline;
        auto it1 = std::find(sub->dnodes.begin(), sub->dnodes.end(), d1);
        auto it2 = std::find(sub->dnodes.begin(), sub->dnodes.end(), d2);
        if (it1 == sub->dnodes.end() || it2 == sub->dnodes.end() || it1 > it2) return lserrInvalidDnode;
        for (auto it = it1; it <= it2; ++it) {
            const OBJDIM_ &o = (*it)->objdim;
            acc.dur += (*it)->is_pen ? (*it)->dur_pen : o.dur;
            acc.heightsRef.dvAscent   = std::max(acc.heightsRef.dvAscent,   o.heightsRef.dvAscent);
            acc.heightsRef.dvDescent  = std::max(acc.heightsRef.dvDescent,  o.heightsRef.dvDescent);
            acc.heightsPres.dvAscent  = std::max(acc.heightsPres.dvAscent,  o.heightsPres.dvAscent);
            acc.heightsPres.dvDescent = std::max(acc.heightsPres.dvDescent, o.heightsPres.dvDescent);
        }
    }
    *pobjdim = acc;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnQueryPenNode(void *plsc, void *plsdn, LONG *pdvp, LONG *pdur, LONG *pdvr)
{
    if (!pdvp || !pdur || !pdvr
        || !tt_mem_writable(pdvp, sizeof(LONG)) || !tt_mem_writable(pdur, sizeof(LONG))
        || !tt_mem_writable(pdvr, sizeof(LONG)))
        return lserrNullOutputParameter;
    LONG dvp = 0, dur = 0, dvr = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsContext *ctx = valid_ctx_locked(plsc);
        if (!ctx) return lserrInvalidContext;
        LsDnode *d = valid_dnode_locked(plsdn);
        if (!d || d->ctx != ctx) return lserrInvalidDnode;
        if (!d->is_pen) return lserrInvalidPenDnode;
        dvp = d->dvp_pen;
        dur = d->dur_pen;
        dvr = d->dvr_pen;
    }
    *pdvp = dvp;
    *pdur = dur;
    *pdvr = dvr;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnResetObjDim(void *plsc, void *plsdn, const OBJDIM_ *pobjdim)
{
    if (!pobjdim || !tt_mem_readable(pobjdim, sizeof(OBJDIM_))) return lserrInvalidParameter;
    OBJDIM_ dim = *pobjdim;
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsDnode *d = valid_dnode_locked(plsdn);
    if (!d || d->ctx != ctx) return lserrInvalidDnode;
    d->objdim = dim;
    if (!d->rigid_dup) d->dup = dim.dur;
    if (d->subline) recalc_subline_locked(d->subline);
    return lserrNone;
}

static WINAPI LSERR tt_LsdnResetPenNode(void *plsc, void *plsdn, LONG dvp, LONG dur, LONG dvr)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsDnode *d = valid_dnode_locked(plsdn);
    if (!d || d->ctx != ctx) return lserrInvalidDnode;
    if (!d->is_pen) return lserrInvalidPenDnode;
    d->dvp_pen = dvp;
    d->dur_pen = dur;
    d->dvr_pen = dvr;
    d->dup = dur;
    if (d->subline) recalc_subline_locked(d->subline);
    return lserrNone;
}

static WINAPI LSERR tt_LsdnResolvePrevTab(void *plsc)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->tab_pending = false;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnSetAbsBaseLine(void *plsc, LONG vaAdvance)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->abs_baseline = vaAdvance;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnSetRigidDup(void *plsc, void *plsdn, LONG dup)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsDnode *d = valid_dnode_locked(plsdn);
    if (!d || d->ctx != ctx) return lserrInvalidDnode;
    d->dup = dup;
    d->rigid_dup = true;
    if (d->subline) recalc_subline_locked(d->subline);
    return lserrNone;
}

static WINAPI LSERR tt_LsdnSkipCurTab(void *plsc)
{
    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    ctx->tab_pending = false;
    return lserrNone;
}

static WINAPI LSERR tt_LsdnSubmitSublines(void *plsc, void *plsdn, DWORD cSublines, void *const *rgplssubl,
                                          BOOL fUseForJustification, BOOL fUseForCompression,
                                          BOOL fUseForDisplay, BOOL fUseForDecimalTab, BOOL fUseForTrailingArea)
{
    (void)fUseForJustification; (void)fUseForCompression; (void)fUseForDisplay;
    (void)fUseForDecimalTab; (void)fUseForTrailingArea;
    size_t cb = 0;
    if (cSublines && (!rgplssubl || !tt::checked_mul((size_t)cSublines, sizeof(void *), &cb) || !tt_mem_readable(rgplssubl, cb)))
        return lserrInvalidParameter;
    std::vector<void *> tmp;
    if (cSublines) {
        if (!tt::try_vec_grow(tmp, cSublines)) return lserrOutOfMemory;
        tmp.resize(cSublines);
        if (!tt_probe_peek_copy(tmp.data(), rgplssubl, cb)) return lserrInvalidParameter;
    }

    tt::SysvScopedLock lk(g_msls_lock);
    LsContext *ctx = valid_ctx_locked(plsc);
    if (!ctx) return lserrInvalidContext;
    LsDnode *d = valid_dnode_locked(plsdn);
    if (!d || d->ctx != ctx) return lserrInvalidDnode;
    for (void *sp : tmp) {
        LsSubline *s = valid_subline_locked(sp);
        if (!s) return lserrInvalidSubline;
        if (s->ctx != ctx) return lserrInvalidSublineContext;
    }
    size_t want = 0;
    if (!tt::checked_add(d->child_sublines.size(), tmp.size(), &want) || !tt::try_vec_grow(d->child_sublines, want))
        return lserrOutOfMemory;
    for (void *sp : tmp)
        d->child_sublines.push_back(valid_subline_locked(sp));
    return lserrNone;
}

/* ================================================================== Lssb* (Subline query APIs) */

static WINAPI LSERR tt_LssbFDoneDisplay(void *plssubl, BOOL *pfDoneDisplay)
{
    if (!pfDoneDisplay || !tt_mem_writable(pfDoneDisplay, sizeof(BOOL))) return lserrNullOutputParameter;
    BOOL done = FALSE;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        done = sub->done_display ? TRUE : FALSE;
    }
    *pfDoneDisplay = done;
    return lserrNone;
}

static WINAPI LSERR tt_LssbFDonePresSubline(void *plssubl, BOOL *pfDonePres)
{
    if (!pfDonePres || !tt_mem_writable(pfDonePres, sizeof(BOOL))) return lserrNullOutputParameter;
    BOOL done = FALSE;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        done = sub->done_pres ? TRUE : FALSE;
    }
    *pfDonePres = done;
    return lserrNone;
}

static WINAPI LSERR tt_LssbFIsSublineEmpty(void *plssubl, BOOL *pfEmpty)
{
    if (!pfEmpty || !tt_mem_writable(pfEmpty, sizeof(BOOL))) return lserrNullOutputParameter;
    BOOL empty = TRUE;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        empty = sub->dnodes.empty() ? TRUE : FALSE;
    }
    *pfEmpty = empty;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetDupSubline(void *plssubl, LONG *pdup)
{
    if (!pdup || !tt_mem_writable(pdup, sizeof(LONG))) return lserrNullOutputParameter;
    LONG dup = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        dup = sub->dup;
    }
    *pdup = dup;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetDurTrailInSubline(void *plssubl, LONG *pdurTrail)
{
    if (!pdurTrail || !tt_mem_writable(pdurTrail, sizeof(LONG))) return lserrNullOutputParameter;
    LONG tr = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        tr = sub->dur_trail;
    }
    *pdurTrail = tr;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetDurTrailWithPensInSubline(void *plssubl, LONG *pdurTrail)
{
    if (!pdurTrail || !tt_mem_writable(pdurTrail, sizeof(LONG))) return lserrNullOutputParameter;
    LONG tr = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        tr = sub->dur_trail_pens;
    }
    *pdurTrail = tr;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetNumberDnodesInSubline(void *plssubl, DWORD *pcDnodes)
{
    if (!pcDnodes || !tt_mem_writable(pcDnodes, sizeof(DWORD))) return lserrNullOutputParameter;
    DWORD cnt = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        cnt = (DWORD)sub->dnodes.size();
    }
    *pcDnodes = cnt;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetObjDimSubline(void *plssubl, LSTFLOW *plstflow, OBJDIM_ *pobjdim)
{
    if (!plstflow || !tt_mem_writable(plstflow, sizeof(LSTFLOW))
        || !pobjdim || !tt_mem_writable(pobjdim, sizeof(OBJDIM_)))
        return lserrNullOutputParameter;
    LSTFLOW tf = 0;
    OBJDIM_ dim = {};
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        tf = sub->lstflow;
        dim = sub->objdim;
    }
    *plstflow = tf;
    *pobjdim = dim;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetPlsrunsFromSubline(void *plssubl, DWORD cDnodes, void **rgplsrun)
{
    size_t cb = 0;
    if (cDnodes && (!rgplsrun || !tt::checked_mul((size_t)cDnodes, sizeof(void *), &cb) || !tt_mem_writable(rgplsrun, cb)))
        return lserrNullOutputParameter;
    std::vector<void *> runs;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        if (cDnodes < sub->dnodes.size()) return lserrInvalidParameter;
        if (!tt::try_vec_grow(runs, sub->dnodes.size())) return lserrOutOfMemory;
        for (const LsDnode *d : sub->dnodes) runs.push_back(d->plsrun);
    }
    if (!runs.empty() && !tt_poke_copy(rgplsrun, runs.data(), runs.size() * sizeof(void *)))
        return lserrNullOutputParameter;
    return lserrNone;
}

static WINAPI LSERR tt_LssbGetVisibleDcpInSubline(void *plssubl, DWORD *pdcp)
{
    if (!pdcp || !tt_mem_writable(pdcp, sizeof(DWORD))) return lserrNullOutputParameter;
    DWORD dcp = 0;
    {
        tt::SysvScopedLock lk(g_msls_lock);
        LsSubline *sub = valid_subline_locked(plssubl);
        if (!sub) return lserrInvalidSubline;
        dcp = (DWORD)(sub->cp_lim - sub->cp_first);
    }
    *pdcp = dcp;
    return lserrNone;
}

} /* namespace */

TT_EXPORTS("msls31", msls31,
    TT_X(LsAppendRunToCurrentSubline),
    TT_X(LsCompressSubline),
    TT_X(LsCreateContext),
    TT_X(LsCreateLine),
    TT_X(LsCreateSubline),
    TT_X(LsDestroyContext),
    TT_X(LsDestroyLine),
    TT_X(LsDestroySubline),
    TT_X(LsDisplayLine),
    TT_X(LsDisplaySubline),
    TT_X(LsEnumLine),
    TT_X(LsEnumSubline),
    TT_X(LsExpandSubline),
    TT_X(LsFetchAppendToCurrentSubline),
    TT_X(LsFetchAppendToCurrentSublineResume),
    TT_X(LsFindNextBreakSubline),
    TT_X(LsFindPrevBreakSubline),
    TT_X(LsFinishCurrentSubline),
    TT_X(LsForceBreakSubline),
    TT_X(LsGetHihLsimethods),
    TT_X(LsGetLineDur),
    TT_X(LsGetMinDurBreaks),
    TT_X(LsGetReverseLsimethods),
    TT_X(LsGetRubyLsimethods),
    TT_X(LsGetSpecialEffectsSubline),
    TT_X(LsGetTatenakayokoLsimethods),
    TT_X(LsGetWarichuLsimethods),
    TT_X(LsLwMultDivR),
    TT_X(LsMatchPresSubline),
    TT_X(LsModifyLineHeight),
    TT_X(LsPointUV2FromPointUV1),
    TT_X(LsPointXYFromPointUV),
    TT_X(LsQueryCpPpointSubline),
    TT_X(LsQueryFLineEmpty),
    TT_X(LsQueryLineCpPpoint),
    TT_X(LsQueryLineDup),
    TT_X(LsQueryLinePointPcp),
    TT_X(LsQueryPointPcpSubline),
    TT_X(LsQueryTextCellDetails),
    TT_X(LsResetRMInCurrentSubline),
    TT_X(LsSetBreakSubline),
    TT_X(LsSetBreaking),
    TT_X(LsSetCompression),
    TT_X(LsSetDoc),
    TT_X(LsSetExpansion),
    TT_X(LsSetModWidthPairs),
    TT_X(LsSqueezeSubline),
    TT_X(LsTruncateSubline),
    TT_X(LsdnDistribute),
    TT_X(LsdnFinishByOneChar),
    TT_X(LsdnFinishByPen),
    TT_X(LsdnFinishBySubline),
    TT_X(LsdnFinishDelete),
    TT_X(LsdnFinishDeleteAll),
    TT_X(LsdnFinishRegular),
    TT_X(LsdnFinishRegularAddAdvancePen),
    TT_X(LsdnGetCurTabInfo),
    TT_X(LsdnGetDup),
    TT_X(LsdnGetFormatDepth),
    TT_X(LsdnModifyParaEnding),
    TT_X(LsdnQueryObjDimRange),
    TT_X(LsdnQueryPenNode),
    TT_X(LsdnResetObjDim),
    TT_X(LsdnResetPenNode),
    TT_X(LsdnResolvePrevTab),
    TT_X(LsdnSetAbsBaseLine),
    TT_X(LsdnSetRigidDup),
    TT_X(LsdnSkipCurTab),
    TT_X(LsdnSubmitSublines),
    TT_X(LssbFDoneDisplay),
    TT_X(LssbFDonePresSubline),
    TT_X(LssbFIsSublineEmpty),
    TT_X(LssbGetDupSubline),
    TT_X(LssbGetDurTrailInSubline),
    TT_X(LssbGetDurTrailWithPensInSubline),
    TT_X(LssbGetNumberDnodesInSubline),
    TT_X(LssbGetObjDimSubline),
    TT_X(LssbGetPlsrunsFromSubline),
    TT_X(LssbGetVisibleDcpInSubline))

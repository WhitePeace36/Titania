/*
 * sweep246_oracle.c - suite "q1440fwpm": question 287: what FwpmFilterAdd0 takes. Every filter is added in a dynamic session and deleted at once; every
 * filter is for 192.0.2.1 only.
 *   flags    (a) each flag alone, with a provider context key that is zero, unknown, or that of a context added before
 *   action   (b) callout actions with an unknown callout
 *   callouts (c) the callouts that the system has
 *   ipsec    (d) IPsec calls about an association or tunnel that does not exist
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <initguid.h>
#include <rpc.h>
#include <fwpmu.h>
static HMODULE fw; static HANDLE eng;
#define FW(n) GET(fw, n)
typedef DWORD (WINAPI *open_t_)(const WCHAR *, UINT32, void *, const FWPM_SESSION0 *, HANDLE *); typedef DWORD (WINAPI *add_t_)(HANDLE, const FWPM_FILTER0 *, void *, UINT64 *); typedef DWORD (WINAPI *delid_t)(HANDLE, UINT64); typedef DWORD (WINAPI *getk_t)(HANDLE, const GUID *, FWPM_FILTER0 **); typedef DWORD (WINAPI *getid_t)(HANDLE, UINT64, FWPM_FILTER0 **); typedef void (WINAPI *free_t_)(void **); typedef DWORD (WINAPI *ctx_t)(HANDLE, const void *, void *, UINT64 *); typedef DWORD (WINAPI *delk_t)(HANDLE, const GUID *);
/* layer FWPM_LAYER_ALE_AUTH_CONNECT_V4, its sublayer FWPM_SUBLAYER_UNIVERSAL, FWPM_GENERAL_CONTEXT */
static const GUID l_v4 = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } }, l_out = { 0x1e5c9fae, 0x8a84, 0x4135, { 0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd } }, sub = { 0xeebecc03, 0xced4, 0x4380, { 0x81, 0x9a, 0x27, 0x34, 0x39, 0x7b, 0x2b, 0x74 } }, nobody = { 0x14401440, 0x1440, 0x1440, { 1, 4, 4, 0, 1, 4, 4, 1 } }, mine = { 0x14401440, 0x1440, 0x1440, { 1, 4, 4, 0, 1, 4, 4, 2 } }, fkey = { 0x14401440, 0x1440, 0x1440, { 1, 4, 4, 0, 1, 4, 4, 3 } };
static int lasting;      /* the IPsec calls refuse a dynamic session (push 20: 8032000B) */
static DWORD up(void) { FWPM_SESSION0 s; if (eng) return 0; fw = LoadLibraryW(L"fwpuclnt.dll"); memset(&s, 0, sizeof s); s.flags = lasting ? 0 : 1 /* dynamic */; return ((open_t_)FW("FwpmEngineOpen0"))(NULL, RPC_C_AUTHN_WINNT, NULL, &s, &eng); }
/* only for connections to 192.0.2.1, an address that nobody has: a callout that is missing blocks */
static void f_new(FWPM_FILTER0 *f, DWORD action)
{
    static FWPM_FILTER_CONDITION0 c; static const GUID remote = { 0xb235ae9a, 0x1d64, 0x49b8, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 } }; c.fieldKey = remote; c.matchType = FWP_MATCH_EQUAL; c.conditionValue.type = FWP_UINT32; c.conditionValue.uint32 = 0xC0000201;
    memset(f, 0, sizeof *f); f->filterKey = fkey; f->displayData.name = (WCHAR *)L"q1440"; f->layerKey = l_v4; f->subLayerKey = sub; f->weight.type = FWP_EMPTY; f->action.type = action; f->numFilterConditions = 1; f->filterCondition = &c; }
static void f_row(FWPM_FILTER0 *f, int out) { UINT64 id = 0; FWPM_FILTER0 *g = NULL; LONGLONG r; char o[400]; if (out) f->layerKey = l_out; CALL(((add_t_)FW("FwpmFilterAdd0"))(eng, f, NULL, &id)); r = g_ret; strcpy(o, "-"); if (!r && !g_exc) { DWORD e = ((getk_t)FW("FwpmFilterGetByKey0"))(eng, &fkey, &g); if (e) sprintf(o, "GetByKey=%lX", e); else { sprintf(o, "flags_read=%lX action_read=%lX context_key=%s weight_type=%d", (DWORD)g->flags, (DWORD)g->action.type, IsEqualGUID(&g->providerContextKey, &nobody) ? "unknown_one" : IsEqualGUID(&g->providerContextKey, &mine) ? "mine" : g->providerContextKey.Data1 ? "other" : "zero", (int)g->effectiveWeight.type); ((free_t_)FW("FwpmFreeMemory0"))((void **)&g); } sprintf(o + strlen(o), " delete=%lX", ((delid_t)FW("FwpmFilterDeleteById0"))(eng, id)); } g_ret = r; ROWST("%s", o); }
static void grp_flags(int arg)
{
    static const char *const cn[] = { "context_key_zero", "context_key_unknown", "context_key_of_a_general_context" }; int c, b, l; DWORD e = up(); FWPM_FILTER0 f; (void)arg; if (e) { if (CASE("all")) { g_ret = e; ROWST("no engine"); } return; }
    if (CASE("FwpmProviderContextAdd0")) { FWPM_PROVIDER_CONTEXT0 p; FWP_BYTE_BLOB b_ = { 4, (UINT8 *)"q144" }; UINT64 id = 0; memset(&p, 0, sizeof p); p.providerContextKey = mine; p.displayData.name = (WCHAR *)L"q1440"; p.type = FWPM_GENERAL_CONTEXT; p.dataBuffer = &b_; CALL(((ctx_t)FW("FwpmProviderContextAdd0"))(eng, &p, NULL, &id)); ROWST("-"); }
    for (l = 0; l < 2; l++) for (c = 0; c < 3; c++) for (b = -1; b < 16; b++) { if (l && b > 7) continue; if (!CASE("%s.%s.flags_%lX", l ? "OUTBOUND_TRANSPORT_V4" : "ALE_AUTH_CONNECT_V4", cn[c], b < 0 ? 0ul : 1ul << b)) continue; f_new(&f, FWP_ACTION_PERMIT); f.flags = b < 0 ? 0 : 1u << b; if (c) f.providerContextKey = c == 1 ? nobody : mine; f_row(&f, l); }
    for (c = 0; c < 2; c++) if (CASE("rawContext_1440.flags_%d", c)) { f_new(&f, FWP_ACTION_PERMIT); f.rawContext = 0x1440; f.flags = (UINT32)c * 4; f_row(&f, 0); }
}
static void grp_action(int arg)
{
    static const struct { const char *n; DWORD a; } t[] = { { "CALLOUT_TERMINATING", 0x5003 }, { "CALLOUT_INSPECTION", 0x6004 }, { "CALLOUT_UNKNOWN", 0x4005 }, { "CONTINUE", 0x2006 }, { "NONE", 0x7 }, { "NONE_NO_MATCH", 0x8 }, { "PERMIT", 0x1002 }, { "0", 0 }, { "number_1009", 0x1009 } }; int i, k; DWORD e = up(); FWPM_FILTER0 f; (void)arg; if (e) { if (CASE("all")) { g_ret = e; ROWST("no engine"); } return; }
    for (i = 0; i < 9; i++) for (k = 0; k < 2; k++) if (CASE("%s.%s", t[i].n, k ? "calloutKey_unknown" : "calloutKey_zero")) { f_new(&f, t[i].a); if (k) f.action.calloutKey = nobody; f_row(&f, 0); }
}
static void grp_callouts(int arg)
{
    typedef DWORD (WINAPI *mk_t)(HANDLE, const void *, HANDLE *); typedef DWORD (WINAPI *en_t)(HANDLE, HANDLE, UINT32, FWPM_CALLOUT0 ***, UINT32 *); FWPM_CALLOUT0 **c = NULL; UINT32 n = 0, i; HANDLE h = NULL; DWORD e = up(), r; (void)arg; if (e) { if (CASE("all")) { g_ret = e; ROWST("no engine"); } return; }
    r = ((mk_t)FW("FwpmCalloutCreateEnumHandle0"))(eng, NULL, &h); if (!r) r = ((en_t)FW("FwpmCalloutEnum0"))(eng, h, 500, &c, &n); if (CASE("count")) { g_ret = r; g_exc = 0; ROWST("%u", n); }
    for (i = 0; !r && i < n; i++) { const GUID *g = &c[i]->calloutKey, *l = &c[i]->applicableLayer; if (!CASE("%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", g->Data1, g->Data2, g->Data3, g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7])) continue; g_ret = c[i]->flags; g_exc = 0; ROWST("name=%ls layer=%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X provider=%s", c[i]->displayData.name ? c[i]->displayData.name : L"(null)", l->Data1, l->Data2, l->Data3, l->Data4[0], l->Data4[1], l->Data4[2], l->Data4[3], l->Data4[4], l->Data4[5], l->Data4[6], l->Data4[7], c[i]->providerKey ? "set" : "none"); }
}
static void grp_ipsec(int arg)
{
    typedef DWORD (WINAPI *p3_t)(HANDLE, UINT64, const void *); typedef DWORD (WINAPI *spi_t)(HANDLE, UINT64, const void *, UINT32); static BYTE z[2000]; void *out = NULL; static const char *const nm[] = { "IPsecSaContextAddInbound0", "IPsecSaContextAddOutbound0", "IPsecSaContextSetSpi0", "IPsecSaContextUpdate0", "IPsecSaContextGetById0", "IPsecSaContextExpire0", "IPsecSaContextDeleteById0", "IPsecSaContextGetSpi0" }; static const UINT64 ids[] = { 1, 0, 0x7FFFFFFFFFFFull }; int i, k; DWORD e = up(); (void)arg; if (e) { if (CASE("all")) { g_ret = e; ROWST("no engine"); } return; }
    for (i = 0; i < 8; i++) for (k = 0; k < 3; k++) if (CASE("%s.id_%llX", nm[i], ids[k])) { void *p = FW(nm[i]); if (!p) { SKIPROW("no_export"); continue; } out = NULL; memset(z, 0, sizeof z);
        switch (i) { case 0: case 1: CALL(((p3_t)p)(eng, ids[k], z)); break; case 2: CALL(((spi_t)p)(eng, ids[k], z, 0x1440)); break; case 3: CALL(((DWORD(WINAPI *)(HANDLE, UINT64, const void *))p)(eng, 0, z)); break; case 4: CALL(((DWORD(WINAPI *)(HANDLE, UINT64, void **))p)(eng, ids[k], &out)); break; case 5: case 6: CALL(((DWORD(WINAPI *)(HANDLE, UINT64))p)(eng, ids[k])); break; default: CALL(((DWORD(WINAPI *)(HANDLE, UINT64, const void *, UINT32 *))p)(eng, ids[k], z, (UINT32 *)(z + 1000))); } ROWST("-"); }
    if (CASE("FwpmIPsecTunnelDeleteByKey0.unknown")) { CALL(((delk_t)FW("FwpmIPsecTunnelDeleteByKey0"))(eng, &nobody)); ROWST("-"); }
    /* no prototype is published for these: only how many bytes of parameters they take away (x86), from the first ret N that is followed by int 3 */
    { static const char *const un[] = { "FwpmIPsecTunnelAddConditions0", "IPsecKeyModuleUpdateAcquire0", "IPsecKeyModuleAdd0", "IPsecKeyModuleDelete0", "IPsecKeyModuleCompleteAcquire0", "IPsecSaContextUpdate0" }; for (i = 0; i < 6; i++) if (CASE("%s.bytes_of_parameters", un[i])) { const BYTE *p = FW(un[i]); int n = -1; if (!p) { SKIPROW("no_export"); continue; } if (sizeof(void *) == 8) { SKIPROW("x86_only"); continue; } TRY for (k = 0; k < 3000 && n < 0; k++) if (p[k] == 0xC2 && !p[k + 2] && p[k + 3] == 0xCC && !(p[k + 1] & 3)) n = p[k + 1]; CATCH g_ret = n; g_exc = 0; ROW("-"); } }
}
static const Group groups[] = { { "ipsec", grp_ipsec, 0, 0, 20000 } };      /* (push 20 had flags, action and callouts too) */
int main(int argc, char **argv) { (void)guarded; (void)grp_flags; (void)grp_action; (void)grp_callouts; lasting = 1; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440fwpm"); }

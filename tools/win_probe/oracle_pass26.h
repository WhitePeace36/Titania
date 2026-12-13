/*
 * oracle_pass26.h: Oracle Pass 26 — Security, NT Deep, WinRT Core, System Utils & UCRT.
 *
 *   p26.ldap.*      wldap32.dll BER roundtrip, DN/UFN, filter escape/check, options
 *   p26.ktm.*       ktmw32.dll + CreateFileTransactedW rollback/commit/info/errors
 *   p26.ntdeep.*    ntdll AtomTable, Private Heap, WNF, Timer2, Culture/LCID, ALPC
 *   p26.advdeep.*   advapi32 LSA lookup roundtrip, Safer, EFS, ETW + tdh.dll
 *   p26.sec.*       secur32/sspicli Negotiate, Schannel, LsaConnectUntrusted, SASL
 *   p26.netmpr.*    netapi32 buffers/validate/join/enum/user + mpr WNet APIs
 *   p26.taskschd.*  taskschd.dll COM ITaskService/ITaskDefinition XML roundtrip
 *   p26.sysutil.*   rstrtmgr, wer, credui, lz32, imagehlp, dbgeng, apphelp
 *   p26.winrt.*     combase RoInitialize, HSTRING, Uri/PropertyValue/HostName/Lang/Crypto
 *   p26.crt.*       ucrtbase locales, _strtod_l, fenv rounding, IEEE-754 libm, vsnprintf_s, time
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass26_all()
 */

#define P26_MISSING 0xDEADFEEDu
#define P26_VTBL(p) (*(void ***)(p))
#define P26_M(p, slot, ret, args) ((ret (WINAPI *) args)(P26_VTBL(p)[slot]))

static void p26_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P26_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p26_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P26_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static const char *p26_wa(const WCHAR *w)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!w) return "(null)";
    for (; w[i] && i < 63; i++) d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

static const char *p26_ca(const char *s)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!s) return "(null)";
    for (; s[i] && i < 63; i++) d[i] = (s[i] >= 32 && s[i] < 127) ? s[i] : '.';
    d[i] = 0;
    return d;
}

static void p26_us_init(TT_UNICODE_STRING *us, WCHAR *buf, size_t max_chars)
{
    size_t len = buf ? wcslen(buf) : 0;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)(max_chars * sizeof(WCHAR));
    us->Buffer = buf;
}

static const GUID p26_guid_bogus = {0xdead2626u, 0x2626u, 0x4262u, {0x81,0x26,0x26,0x26,0x26,0x26,0x26,0x01}};

/* ================================================================== 1. wldap32.dll */

typedef struct {
    ULONG bv_len;
    char *bv_val;
} P26_BERVAL;

static void probe_pass26_ldap(void)
{
    typedef void *(__cdecl *fn_ber_alloc_t)(int);
    typedef int   (__cdecl *fn_ber_printf)(void *, const char *, ...);
    typedef int   (__cdecl *fn_ber_flatten)(void *, P26_BERVAL **);
    typedef void *(__cdecl *fn_ber_init)(P26_BERVAL *);
    typedef ULONG (__cdecl *fn_ber_peek_tag)(void *, ULONG *);
    typedef ULONG (__cdecl *fn_ber_skip_tag)(void *, ULONG *);
    typedef ULONG (__cdecl *fn_ber_scanf)(void *, const char *, ...);
    typedef void  (__cdecl *fn_ber_free)(void *, int);
    typedef void  (__cdecl *fn_ber_bvfree)(P26_BERVAL *);
    typedef WCHAR **(__cdecl *fn_ldap_explode_dnW)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *fn_ldap_value_freeW)(WCHAR **);
    typedef WCHAR *(__cdecl *fn_ldap_dn2ufnW)(WCHAR *);
    typedef ULONG (__cdecl *fn_ldap_ufn2dnW)(WCHAR *, WCHAR **);
    typedef void  (__cdecl *fn_ldap_memfreeW)(WCHAR *);
    typedef ULONG (__cdecl *fn_ldap_escape_filter_elementW)(char *, ULONG, WCHAR *, ULONG);
    typedef ULONG (__cdecl *fn_ldap_check_filterW)(void *, WCHAR *);
    typedef WCHAR *(__cdecl *fn_ldap_err2stringW)(ULONG);
    typedef void *(__cdecl *fn_ldap_initW)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *fn_ldap_get_optionW)(void *, int, void *);
    typedef ULONG (__cdecl *fn_ldap_set_optionW)(void *, int, const void *);
    typedef ULONG (__cdecl *fn_ldap_unbind)(void *);

    fn_ber_alloc_t   pBerAlloc   = (fn_ber_alloc_t)gpa("wldap32.dll", "ber_alloc_t");
    fn_ber_printf    pBerPrintf  = (fn_ber_printf)gpa("wldap32.dll", "ber_printf");
    fn_ber_flatten   pBerFlatten = (fn_ber_flatten)gpa("wldap32.dll", "ber_flatten");
    fn_ber_init      pBerInit    = (fn_ber_init)gpa("wldap32.dll", "ber_init");
    fn_ber_peek_tag  pBerPeek    = (fn_ber_peek_tag)gpa("wldap32.dll", "ber_peek_tag");
    fn_ber_skip_tag  pBerSkip    = (fn_ber_skip_tag)gpa("wldap32.dll", "ber_skip_tag");
    fn_ber_scanf     pBerScanf   = (fn_ber_scanf)gpa("wldap32.dll", "ber_scanf");
    fn_ber_free      pBerFree    = (fn_ber_free)gpa("wldap32.dll", "ber_free");
    fn_ber_bvfree    pBerBvFree  = (fn_ber_bvfree)gpa("wldap32.dll", "ber_bvfree");
    fn_ldap_explode_dnW pExplode = (fn_ldap_explode_dnW)gpa("wldap32.dll", "ldap_explode_dnW");
    fn_ldap_value_freeW pValFree = (fn_ldap_value_freeW)gpa("wldap32.dll", "ldap_value_freeW");
    fn_ldap_dn2ufnW  pDn2Ufn     = (fn_ldap_dn2ufnW)gpa("wldap32.dll", "ldap_dn2ufnW");
    fn_ldap_ufn2dnW  pUfn2Dn     = (fn_ldap_ufn2dnW)gpa("wldap32.dll", "ldap_ufn2dnW");
    fn_ldap_memfreeW pMemFree    = (fn_ldap_memfreeW)gpa("wldap32.dll", "ldap_memfreeW");
    fn_ldap_escape_filter_elementW pEsc = (fn_ldap_escape_filter_elementW)gpa("wldap32.dll", "ldap_escape_filter_elementW");
    fn_ldap_check_filterW pChkFlt = (fn_ldap_check_filterW)gpa("wldap32.dll", "ldap_check_filterW");
    fn_ldap_err2stringW pErrStr  = (fn_ldap_err2stringW)gpa("wldap32.dll", "ldap_err2stringW");
    fn_ldap_initW    pInit       = (fn_ldap_initW)gpa("wldap32.dll", "ldap_initW");
    fn_ldap_get_optionW pGetOpt  = (fn_ldap_get_optionW)gpa("wldap32.dll", "ldap_get_optionW");
    fn_ldap_set_optionW pSetOpt  = (fn_ldap_set_optionW)gpa("wldap32.dll", "ldap_set_optionW");
    fn_ldap_unbind   pUnbind     = (fn_ldap_unbind)gpa("wldap32.dll", "ldap_unbind");

    void *ber = NULL;
    P26_BERVAL *bv = NULL;
    void *rber = NULL;

    PROBE_BEGIN("p26.ldap.ber_alloc");
        if (!pBerAlloc) { _ret = P26_MISSING; }
        else { ber = pBerAlloc(1 /* LBER_USE_DER */); _ret = ber ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_printf_seq");
        if (!pBerPrintf || !ber) { _ret = P26_MISSING; }
        else {
            int r = pBerPrintf(ber, "{isb}", (int)42, "hello", (int)1);
            _ret = (r >= 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rc=%d", r);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_flatten");
        if (!pBerFlatten || !ber) { _ret = P26_MISSING; }
        else {
            int r = pBerFlatten(ber, &bv);
            unsigned b0 = (r == 0 && bv && bv->bv_val && bv->bv_len > 0) ? (unsigned)(unsigned char)bv->bv_val[0] : 0u;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "len=%lu b0=0x%02x", (unsigned long)(bv ? bv->bv_len : 0), b0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_init");
        if (!pBerInit || !bv) { _ret = P26_MISSING; }
        else { rber = pBerInit(bv); _ret = rber ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_peek_tag");
        if (!pBerPeek || !rber) { _ret = P26_MISSING; }
        else {
            ULONG tlen = 0;
            ULONG tag = pBerPeek(rber, &tlen);
            _ret = (uint32_t)tag;
            snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)tlen);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_scanf_roundtrip");
        if (!pBerScanf || !rber) { _ret = P26_MISSING; }
        else {
            int iv = -1, bval = -1;
            char sbuf[32];
            memset(sbuf, 0, sizeof(sbuf));
            P26_BERVAL *sbv = NULL;
            ULONG tag = pBerScanf(rber, "{iOb}", &iv, &sbv, &bval);
            if (sbv && sbv->bv_val) {
                size_t n = sbv->bv_len < sizeof(sbuf) - 1 ? (size_t)sbv->bv_len : sizeof(sbuf) - 1;
                memcpy(sbuf, sbv->bv_val, n);
                sbuf[n] = 0;
            }
            if (sbv && pBerBvFree) pBerBvFree(sbv);
            _ret = (tag != 0xFFFFFFFFu) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "i=%d s=%s b=%d", iv, p26_ca(sbuf), bval ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_skip_tag");
        if (!pBerInit || !pBerSkip || !pBerPeek || !pBerFree || !bv) { _ret = P26_MISSING; }
        else {
            void *r2 = pBerInit(bv);
            ULONG slen = 0, ilen = 0, t1 = 0, t2 = 0;
            if (r2) {
                t1 = pBerSkip(r2, &slen);
                t2 = pBerPeek(r2, &ilen);
                pBerFree(r2, 1);
            }
            _ret = (uint32_t)t2;
            snprintf(_extra, sizeof(_extra), "t1=0x%lx slen=%lu ilen=%lu", (unsigned long)t1, (unsigned long)slen, (unsigned long)ilen);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_printf_null_ber");
        if (!pBerPrintf) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pBerPrintf(NULL, "i", (int)1); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ber_flatten_empty");
        if (!pBerAlloc || !pBerFlatten || !pBerFree || !pBerBvFree) { _ret = P26_MISSING; }
        else {
            void *eb = pBerAlloc(1);
            P26_BERVAL *ebv = NULL;
            int r = eb ? pBerFlatten(eb, &ebv) : -1;
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)(ebv ? ebv->bv_len : 999u));
            if (ebv) pBerBvFree(ebv);
            if (eb) pBerFree(eb, 1);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (rber && pBerFree) pBerFree(rber, 1);
    if (bv && pBerBvFree) pBerBvFree(bv);
    if (ber && pBerFree) pBerFree(ber, 1);

    PROBE_BEGIN("p26.ldap.explode_dn_types");
        if (!pExplode || !pValFree) { _ret = P26_MISSING; }
        else {
            WCHAR dn[] = L"CN=Alice,OU=Users,DC=example,DC=com";
            WCHAR **parts = pExplode(dn, 0);
            int n = 0;
            if (parts) { while (parts[n]) n++; }
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "p0=%s p3=%s",
                     (parts && n > 0) ? p26_wa(parts[0]) : "-",
                     (parts && n > 3) ? p26_wa(parts[3]) : "-");
            if (parts) pValFree(parts);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.explode_dn_notypes");
        if (!pExplode || !pValFree) { _ret = P26_MISSING; }
        else {
            WCHAR dn[] = L"CN=Alice,OU=Users,DC=example,DC=com";
            WCHAR **parts = pExplode(dn, 1);
            int n = 0;
            if (parts) { while (parts[n]) n++; }
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "p0=%s p1=%s",
                     (parts && n > 0) ? p26_wa(parts[0]) : "-",
                     (parts && n > 1) ? p26_wa(parts[1]) : "-");
            if (parts) pValFree(parts);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.explode_dn_null");
        if (!pExplode) { _ret = P26_MISSING; }
        else { _ret = pExplode(NULL, 0) ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.dn2ufn");
        if (!pDn2Ufn || !pMemFree) { _ret = P26_MISSING; }
        else {
            WCHAR dn[] = L"CN=Alice,OU=Users,DC=example,DC=com";
            WCHAR *ufn = pDn2Ufn(dn);
            _ret = ufn ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ufn=%s", p26_wa(ufn));
            if (ufn) pMemFree(ufn);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.ufn2dn");
        if (!pUfn2Dn || !pMemFree) { _ret = P26_MISSING; }
        else {
            WCHAR ufn[] = L"Alice, Users, example.com";
            WCHAR *out = NULL;
            ULONG rc = pUfn2Dn(ufn, &out);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "dn=%s", p26_wa(out));
            if (out) pMemFree(out);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.escape_filter_size");
        if (!pEsc) { _ret = P26_MISSING; }
        else {
            char src[] = "a*b(c)d\\e";
            ULONG req = pEsc(src, (ULONG)(sizeof(src) - 1), NULL, 0);
            _ret = (uint32_t)req;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.escape_filter_val");
        if (!pEsc) { _ret = P26_MISSING; }
        else {
            char src[] = "a*b(c)d\\e";
            WCHAR dst[64];
            memset(dst, 0, sizeof(dst));
            ULONG rc = pEsc(src, (ULONG)(sizeof(src) - 1), dst, sizeof(dst));
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "out=%s", p26_wa(dst));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    void *ld = NULL;
    PROBE_BEGIN("p26.ldap.init_and_get_ver");
        if (!pInit || !pGetOpt) { _ret = P26_MISSING; }
        else {
            ld = pInit(NULL, 389);
            int ver = -1;
            ULONG rc = ld ? pGetOpt(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver) : 0xFFu;
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "ld=%d ver=%d", ld ? 1 : 0, ver);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.set_and_get_ver");
        if (!pSetOpt || !pGetOpt || !ld) { _ret = P26_MISSING; }
        else {
            int v3 = 3, got = -1;
            ULONG r1 = pSetOpt(ld, 0x11, &v3);
            ULONG r2 = pGetOpt(ld, 0x11, &got);
            _ret = (uint32_t)(r1 | r2);
            snprintf(_extra, sizeof(_extra), "got=%d", got);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.check_filter_valid");
        if (!pChkFlt || !ld) { _ret = P26_MISSING; }
        else {
            WCHAR flt[] = L"(&(objectClass=user)(cn=Alice))";
            _ret = (uint32_t)pChkFlt(ld, flt);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.check_filter_invalid");
        if (!pChkFlt || !ld) { _ret = P26_MISSING; }
        else {
            WCHAR flt[] = L"(&(cn=Alice)";
            _ret = (uint32_t)pChkFlt(ld, flt);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.err2string");
        if (!pErrStr) { _ret = P26_MISSING; }
        else {
            WCHAR *s0 = pErrStr(0);
            WCHAR *s57 = pErrStr(0x57);
            int ok = (s0 && s0[0] && s57 && s57[0] && wcscmp(s0, s57) != 0);
            _ret = ok ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ldap.unbind");
        if (!pUnbind || !ld) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pUnbind(ld); ld = NULL; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 2. ktmw32.dll */

static void probe_pass26_ktm(void)
{
    typedef HANDLE (WINAPI *fn_CreateTransaction)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *fn_CommitTransaction)(HANDLE);
    typedef BOOL   (WINAPI *fn_RollbackTransaction)(HANDLE);
    typedef BOOL   (WINAPI *fn_GetTransactionInformation)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *fn_GetTransactionId)(HANDLE, LPGUID);
    typedef BOOL   (WINAPI *fn_SetTransactionInformation)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *fn_OpenTransaction)(DWORD, LPGUID);
    typedef HANDLE (WINAPI *fn_CreateFileTransactedW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);

    fn_CreateTransaction pCreateTx = (fn_CreateTransaction)gpa("ktmw32.dll", "CreateTransaction");
    fn_CommitTransaction pCommit   = (fn_CommitTransaction)gpa("ktmw32.dll", "CommitTransaction");
    fn_RollbackTransaction pRoll   = (fn_RollbackTransaction)gpa("ktmw32.dll", "RollbackTransaction");
    fn_GetTransactionInformation pGetInfo = (fn_GetTransactionInformation)gpa("ktmw32.dll", "GetTransactionInformation");
    fn_GetTransactionId  pGetId    = (fn_GetTransactionId)gpa("ktmw32.dll", "GetTransactionId");
    fn_SetTransactionInformation pSetInfo = (fn_SetTransactionInformation)gpa("ktmw32.dll", "SetTransactionInformation");
    fn_OpenTransaction   pOpenTx   = (fn_OpenTransaction)gpa("ktmw32.dll", "OpenTransaction");
    fn_CreateFileTransactedW pCreateFileTx = (fn_CreateFileTransactedW)gpa("kernel32.dll", "CreateFileTransactedW");

    WCHAR path_rb[MAX_PATH], path_cm[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(path_rb, MAX_PATH, L"%ls\\p26_ktm_rb_%lu.tmp", g_tmp_dir, (unsigned long)pid);
    swprintf(path_cm, MAX_PATH, L"%ls\\p26_ktm_cm_%lu.tmp", g_tmp_dir, (unsigned long)pid);
    DeleteFileW(path_rb);
    DeleteFileW(path_cm);

    HANDLE tx = INVALID_HANDLE_VALUE;
    WCHAR desc1[] = L"p26_tx1";
    WCHAR desc2[] = L"p26_tx1_upd";

    PROBE_BEGIN("p26.ktm.create_tx");
        if (!pCreateTx) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, desc1);
            _ret = (tx != INVALID_HANDLE_VALUE && tx != NULL) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.get_tx_id");
        if (!pGetId || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            GUID gid, zero;
            memset(&gid, 0, sizeof(gid));
            memset(&zero, 0, sizeof(zero));
            BOOL ok = pGetId(tx, &gid);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nz=%d", memcmp(&gid, &zero, sizeof(GUID)) != 0 ? 1 : 0);
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.get_tx_info");
        if (!pGetInfo || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD outc = 0, iso = 0, fl = 0, to = 0;
            WCHAR dbuf[64];
            memset(dbuf, 0, sizeof(dbuf));
            BOOL ok = pGetInfo(tx, &outc, &iso, &fl, &to, 64, dbuf);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "out=%lu desc=%s", (unsigned long)outc, p26_wa(dbuf));
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.set_tx_info");
        if (!pSetInfo || !pGetInfo || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL ok1 = pSetInfo(tx, 0, 0, 5000, desc2);
            DWORD outc = 0, to = 0;
            WCHAR dbuf[64];
            memset(dbuf, 0, sizeof(dbuf));
            BOOL ok2 = pGetInfo(tx, &outc, NULL, NULL, &to, 64, dbuf);
            _ret = (ok1 && ok2) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "to=%lu desc=%s", (unsigned long)to, p26_wa(dbuf));
            if (_ret) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.create_file_tx_rb");
        if (!pCreateFileTx || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            HANDLE hf = pCreateFileTx(path_rb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(hf, "txdata", 6, &nw, NULL);
                CloseHandle(hf);
                _ret = 1u;
                snprintf(_extra, sizeof(_extra), "nw=%lu", (unsigned long)nw);
                SetLastError(GLE_SENTINEL);
            } else {
                _ret = 0u;
            }
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.hidden_before_commit");
        DWORD attr = GetFileAttributesW(path_rb);
        _ret = (attr == INVALID_FILE_ATTRIBUTES) ? 0u : 1u;
    PROBE_END();

    PROBE_BEGIN("p26.ktm.visible_in_tx");
        if (!pCreateFileTx || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            HANDLE hf = pCreateFileTx(path_rb, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                char rbuf[16];
                DWORD nr = 0;
                memset(rbuf, 0, sizeof(rbuf));
                ReadFile(hf, rbuf, 6, &nr, NULL);
                CloseHandle(hf);
                _ret = 1u;
                snprintf(_extra, sizeof(_extra), "nr=%lu data=%s", (unsigned long)nr, p26_ca(rbuf));
                SetLastError(GLE_SENTINEL);
            } else {
                _ret = 0u;
            }
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.rollback");
        if (!pRoll || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL ok = pRoll(tx);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.gone_after_rollback");
        DWORD attr = GetFileAttributesW(path_rb);
        DWORD outc = 0;
        if (pGetInfo && tx != INVALID_HANDLE_VALUE) pGetInfo(tx, &outc, NULL, NULL, NULL, 0, NULL);
        _ret = (attr == INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "out=%lu", (unsigned long)outc);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ktm.rollback_twice");
        if (!pRoll || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else { _ret = pRoll(tx) ? 1u : 0u; }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.commit_after_rollback");
        if (!pCommit || tx == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else { _ret = pCommit(tx) ? 1u : 0u; }
    PROBE_END();

    if (tx != INVALID_HANDLE_VALUE && tx != NULL) CloseHandle(tx);

    HANDLE tx2 = INVALID_HANDLE_VALUE;
    WCHAR desc_c[] = L"p26_tx2";

    PROBE_BEGIN("p26.ktm.create_tx_commit");
        if (!pCreateTx || !pCreateFileTx) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            tx2 = pCreateTx(NULL, NULL, 0, 0, 0, 0, desc_c);
            if (tx2 != INVALID_HANDLE_VALUE && tx2 != NULL) {
                HANDLE hf = pCreateFileTx(path_cm, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx2, NULL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD nw = 0;
                    WriteFile(hf, "commit!", 7, &nw, NULL);
                    CloseHandle(hf);
                    _ret = 1u;
                    SetLastError(GLE_SENTINEL);
                }
            }
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.commit");
        if (!pCommit || tx2 == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL ok = pCommit(tx2);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.persisted_after_commit");
        HANDLE hf = CreateFileW(path_cm, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            char rbuf[16];
            DWORD nr = 0;
            memset(rbuf, 0, sizeof(rbuf));
            ReadFile(hf, rbuf, 7, &nr, NULL);
            CloseHandle(hf);
            _ret = 1u;
            snprintf(_extra, sizeof(_extra), "nr=%lu data=%s", (unsigned long)nr, p26_ca(rbuf));
            SetLastError(GLE_SENTINEL);
        } else {
            _ret = 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.info_after_commit");
        if (!pGetInfo || tx2 == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD outc = 0;
            BOOL ok = pGetInfo(tx2, &outc, NULL, NULL, NULL, 0, NULL);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "out=%lu", (unsigned long)outc);
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.commit_twice");
        if (!pCommit || tx2 == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else { _ret = pCommit(tx2) ? 1u : 0u; }
    PROBE_END();

    PROBE_BEGIN("p26.ktm.rollback_after_commit");
        if (!pRoll || tx2 == INVALID_HANDLE_VALUE) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else { _ret = pRoll(tx2) ? 1u : 0u; }
    PROBE_END();

    if (tx2 != INVALID_HANDLE_VALUE && tx2 != NULL) CloseHandle(tx2);

    PROBE_BEGIN("p26.ktm.open_tx_invalid_guid");
        if (!pOpenTx) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            GUID bg = p26_guid_bogus;
            HANDLE h = pOpenTx(0x12003Fu /* TRANSACTION_ALL_ACCESS */, &bg);
            _ret = (h != INVALID_HANDLE_VALUE && h != NULL) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h);
        }
    PROBE_END();

    DeleteFileW(path_rb);
    DeleteFileW(path_cm);
}

/* ================================================================== 3. ntdll.dll Deep */

typedef struct {
    PVOID DataAddress;
    SIZE_T DataSize;
    UCHAR OverheadBytes;
    UCHAR SegmentIndex;
    USHORT Flags;
    ULONGLONG Pad[8];
} P26_HEAP_WALK_ENTRY;

typedef struct {
    ULONG Version;
    ULONG Reserved;
    LONGLONG NoWakeTolerance;
} P26_T2_SET_PARAMS;

typedef struct {
    ULONG Version;
    ULONG Reserved;
} P26_T2_CANCEL_PARAMS;

static void probe_pass26_ntdeep(void)
{
    typedef NTSTATUS (NTAPI *fn_RtlCreateAtomTable)(ULONG, void **);
    typedef NTSTATUS (NTAPI *fn_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
    typedef NTSTATUS (NTAPI *fn_RtlLookupAtomInAtomTable)(void *, const WCHAR *, USHORT *);
    typedef NTSTATUS (NTAPI *fn_RtlQueryAtomInAtomTable)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
    typedef NTSTATUS (NTAPI *fn_RtlPinAtomInAtomTable)(void *, USHORT);
    typedef NTSTATUS (NTAPI *fn_RtlDeleteAtomFromAtomTable)(void *, USHORT);
    typedef NTSTATUS (NTAPI *fn_RtlDestroyAtomTable)(void *);

    typedef PVOID    (NTAPI *fn_RtlCreateHeap)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, PVOID);
    typedef PVOID    (NTAPI *fn_RtlAllocateHeap)(PVOID, ULONG, SIZE_T);
    typedef SIZE_T   (NTAPI *fn_RtlSizeHeap)(PVOID, ULONG, PVOID);
    typedef PVOID    (NTAPI *fn_RtlReAllocateHeap)(PVOID, ULONG, PVOID, SIZE_T);
    typedef BOOLEAN  (NTAPI *fn_RtlValidateHeap)(PVOID, ULONG, PVOID);
    typedef NTSTATUS (NTAPI *fn_RtlWalkHeap)(PVOID, PVOID);
    typedef BOOLEAN  (NTAPI *fn_RtlFreeHeap)(PVOID, ULONG, PVOID);
    typedef PVOID    (NTAPI *fn_RtlDestroyHeap)(PVOID);

    typedef NTSTATUS (NTAPI *fn_NtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS (NTAPI *fn_NtCreateTimer2)(HANDLE *, void *, TT_OBJECT_ATTRIBUTES *, ULONG, ACCESS_MASK);
    typedef NTSTATUS (NTAPI *fn_NtSetTimer2)(HANDLE, const LONGLONG *, const LONGLONG *, const P26_T2_SET_PARAMS *);
    typedef NTSTATUS (NTAPI *fn_NtCancelTimer2)(HANDLE, const P26_T2_CANCEL_PARAMS *);
    typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
    typedef BOOLEAN  (NTAPI *fn_RtlLCIDToCultureName)(ULONG, TT_UNICODE_STRING *);
    typedef BOOLEAN  (NTAPI *fn_RtlCultureNameToLCID)(const TT_UNICODE_STRING *, ULONG *);
    typedef NTSTATUS (NTAPI *fn_NtAlpcCreatePort)(HANDLE *, TT_OBJECT_ATTRIBUTES *, void *);

    fn_RtlCreateAtomTable pAtCreate = (fn_RtlCreateAtomTable)gpa("ntdll.dll", "RtlCreateAtomTable");
    fn_RtlAddAtomToAtomTable pAtAdd = (fn_RtlAddAtomToAtomTable)gpa("ntdll.dll", "RtlAddAtomToAtomTable");
    fn_RtlLookupAtomInAtomTable pAtFind = (fn_RtlLookupAtomInAtomTable)gpa("ntdll.dll", "RtlLookupAtomInAtomTable");
    fn_RtlQueryAtomInAtomTable pAtQuery = (fn_RtlQueryAtomInAtomTable)gpa("ntdll.dll", "RtlQueryAtomInAtomTable");
    fn_RtlPinAtomInAtomTable pAtPin = (fn_RtlPinAtomInAtomTable)gpa("ntdll.dll", "RtlPinAtomInAtomTable");
    fn_RtlDeleteAtomFromAtomTable pAtDel = (fn_RtlDeleteAtomFromAtomTable)gpa("ntdll.dll", "RtlDeleteAtomFromAtomTable");
    fn_RtlDestroyAtomTable pAtDestroy = (fn_RtlDestroyAtomTable)gpa("ntdll.dll", "RtlDestroyAtomTable");

    fn_RtlCreateHeap pHpCreate = (fn_RtlCreateHeap)gpa("ntdll.dll", "RtlCreateHeap");
    fn_RtlAllocateHeap pHpAlloc = (fn_RtlAllocateHeap)gpa("ntdll.dll", "RtlAllocateHeap");
    fn_RtlSizeHeap pHpSize = (fn_RtlSizeHeap)gpa("ntdll.dll", "RtlSizeHeap");
    fn_RtlReAllocateHeap pHpRealloc = (fn_RtlReAllocateHeap)gpa("ntdll.dll", "RtlReAllocateHeap");
    fn_RtlValidateHeap pHpVal = (fn_RtlValidateHeap)gpa("ntdll.dll", "RtlValidateHeap");
    fn_RtlWalkHeap pHpWalk = (fn_RtlWalkHeap)gpa("ntdll.dll", "RtlWalkHeap");
    fn_RtlFreeHeap pHpFree = (fn_RtlFreeHeap)gpa("ntdll.dll", "RtlFreeHeap");
    fn_RtlDestroyHeap pHpDestroy = (fn_RtlDestroyHeap)gpa("ntdll.dll", "RtlDestroyHeap");

    fn_NtQueryWnfStateData pWnf = (fn_NtQueryWnfStateData)gpa("ntdll.dll", "NtQueryWnfStateData");
    fn_NtCreateTimer2 pT2Create = (fn_NtCreateTimer2)gpa("ntdll.dll", "NtCreateTimer2");
    fn_NtSetTimer2 pT2Set = (fn_NtSetTimer2)gpa("ntdll.dll", "NtSetTimer2");
    fn_NtCancelTimer2 pT2Cancel = (fn_NtCancelTimer2)gpa("ntdll.dll", "NtCancelTimer2");
    fn_NtClose pNtClose = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    fn_RtlLCIDToCultureName pLcid2Cult = (fn_RtlLCIDToCultureName)gpa("ntdll.dll", "RtlLCIDToCultureName");
    fn_RtlCultureNameToLCID pCult2Lcid = (fn_RtlCultureNameToLCID)gpa("ntdll.dll", "RtlCultureNameToLCID");
    fn_NtAlpcCreatePort pAlpcCreate = (fn_NtAlpcCreatePort)gpa("ntdll.dll", "NtAlpcCreatePort");

    /* --- Atom Table --- */
    void *atbl = NULL;
    USHORT a1 = 0;

    PROBE_BEGIN("p26.ntdeep.atom_create");
        if (!pAtCreate) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pAtCreate(37, &atbl); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_add");
        if (!pAtAdd || !atbl) { _ret = P26_MISSING; }
        else {
            _ret = (uint32_t)pAtAdd(atbl, L"P26AtomAlpha", &a1);
            snprintf(_extra, sizeof(_extra), "ge_c000=%d", a1 >= 0xC000u ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_case_insens");
        if (!pAtFind || !atbl) { _ret = P26_MISSING; }
        else {
            USHORT a2 = 0;
            _ret = (uint32_t)pAtFind(atbl, L"p26atomalpha", &a2);
            snprintf(_extra, sizeof(_extra), "eq=%d", a2 == a1 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_add_ref_query");
        if (!pAtAdd || !pAtQuery || !atbl) { _ret = P26_MISSING; }
        else {
            USHORT a3 = 0;
            ULONG ref = 0, pin = 0, nlen = 64 * sizeof(WCHAR);
            WCHAR nbuf[64];
            memset(nbuf, 0, sizeof(nbuf));
            NTSTATUS s1 = pAtAdd(atbl, L"P26ATOMALPHA", &a3);
            NTSTATUS s2 = pAtQuery(atbl, a1, &ref, &pin, nbuf, &nlen);
            _ret = (uint32_t)(s1 ? s1 : s2);
            snprintf(_extra, sizeof(_extra), "eq=%d ref=%lu pin=%lu name=%s",
                     a3 == a1 ? 1 : 0, (unsigned long)ref, (unsigned long)pin, p26_wa(nbuf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_int");
        if (!pAtAdd || !pAtFind || !atbl) { _ret = P26_MISSING; }
        else {
            USHORT ai1 = 0, ai2 = 0;
            NTSTATUS s1 = pAtAdd(atbl, L"#1234", &ai1);
            NTSTATUS s2 = pAtFind(atbl, L"#1234", &ai2);
            _ret = (uint32_t)(s1 ? s1 : s2);
            snprintf(_extra, sizeof(_extra), "a1=%u a2=%u", (unsigned)ai1, (unsigned)ai2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_int_oob");
        if (!pAtAdd || !atbl) { _ret = P26_MISSING; }
        else {
            USHORT ao = 0;
            _ret = (uint32_t)pAtAdd(atbl, L"#49152", &ao);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_pin");
        if (!pAtPin || !pAtQuery || !atbl) { _ret = P26_MISSING; }
        else {
            NTSTATUS s1 = pAtPin(atbl, a1);
            ULONG ref = 0, pin = 0;
            NTSTATUS s2 = pAtQuery(atbl, a1, &ref, &pin, NULL, NULL);
            _ret = (uint32_t)(s1 ? s1 : s2);
            snprintf(_extra, sizeof(_extra), "ref=%lu pin=%lu", (unsigned long)ref, (unsigned long)pin);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_delete_pinned");
        if (!pAtDel || !pAtFind || !atbl) { _ret = P26_MISSING; }
        else {
            NTSTATUS s1 = pAtDel(atbl, a1);
            NTSTATUS s2 = pAtDel(atbl, a1);
            USHORT chk = 0;
            NTSTATUS sf = pAtFind(atbl, L"P26AtomAlpha", &chk);
            _ret = (uint32_t)s1;
            snprintf(_extra, sizeof(_extra), "s2=0x%lx found=%d", (unsigned long)(uint32_t)s2, (sf == 0 && chk == a1) ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.atom_delete_and_destroy");
        if (!pAtAdd || !pAtDel || !pAtFind || !pAtDestroy || !atbl) { _ret = P26_MISSING; }
        else {
            USHORT tmp = 0, chk = 0;
            NTSTATUS sa = pAtAdd(atbl, L"P26TempAtom", &tmp);
            NTSTATUS sd = pAtDel(atbl, tmp);
            NTSTATUS sf = pAtFind(atbl, L"P26TempAtom", &chk);
            NTSTATUS sx = pAtDestroy(atbl);
            atbl = NULL;
            _ret = (uint32_t)(sa ? sa : (sd ? sd : sx));
            snprintf(_extra, sizeof(_extra), "after_del=0x%lx", (unsigned long)(uint32_t)sf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    if (atbl && pAtDestroy) pAtDestroy(atbl);

    /* --- Private Heap --- */
    PVOID hp = NULL, p1 = NULL, p2 = NULL;

    PROBE_BEGIN("p26.ntdeep.heap_create");
        if (!pHpCreate) { _ret = P26_MISSING; }
        else { hp = pHpCreate(HEAP_GROWABLE, NULL, 0, 0, NULL, NULL); _ret = hp ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_alloc_zero");
        if (!pHpAlloc || !hp) { _ret = P26_MISSING; }
        else {
            p1 = pHpAlloc(hp, HEAP_ZERO_MEMORY, 128);
            int allz = (p1 != NULL);
            if (p1) {
                const unsigned char *b = (const unsigned char *)p1;
                for (size_t i = 0; i < 128; i++) if (b[i]) { allz = 0; break; }
            }
            _ret = allz ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_size");
        if (!pHpSize || !hp || !p1) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pHpSize(hp, 0, p1); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_realloc_grow");
        if (!pHpRealloc || !pHpSize || !hp || !p1) { _ret = P26_MISSING; }
        else {
            memset(p1, 0xA5, 128);
            PVOID np = pHpRealloc(hp, HEAP_ZERO_MEMORY, p1, 512);
            if (np) p1 = np;
            SIZE_T sz = np ? pHpSize(hp, 0, np) : 0;
            int ok = (np != NULL && sz == 512);
            if (ok) {
                const unsigned char *b = (const unsigned char *)np;
                for (size_t i = 0; i < 128; i++) if (b[i] != 0xA5) { ok = 0; break; }
                for (size_t i = 128; i < 512; i++) if (b[i] != 0) { ok = 0; break; }
            }
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "sz=%lu", (unsigned long)sz);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_realloc_inplace_fail");
        if (!pHpAlloc || !pHpRealloc || !hp || !p1) { _ret = P26_MISSING; }
        else {
            p2 = pHpAlloc(hp, 0, 128);
            PVOID failp = pHpRealloc(hp, HEAP_REALLOC_IN_PLACE_ONLY, p1, 256u * 1024u);
            _ret = (failp == NULL) ? 1u : 0u;
            if (failp) p1 = failp;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_validate");
        if (!pHpVal || !hp) { _ret = P26_MISSING; }
        else { _ret = pHpVal(hp, 0, NULL) ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_walk");
        if (!pHpWalk || !hp) { _ret = P26_MISSING; }
        else {
            P26_HEAP_WALK_ENTRY ent;
            memset(&ent, 0, sizeof(ent));
            int n = 0;
            NTSTATUS st = 0;
            while (n < 512) {
                st = pHpWalk(hp, &ent);
                if (st != 0) break;
                n++;
            }
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "has_ent=%d", n > 0 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.heap_free_destroy");
        if (!pHpFree || !pHpDestroy || !hp) { _ret = P26_MISSING; }
        else {
            BOOLEAN f1 = p1 ? pHpFree(hp, 0, p1) : TRUE;
            BOOLEAN f2 = p2 ? pHpFree(hp, 0, p2) : TRUE;
            p1 = p2 = NULL;
            PVOID rem = pHpDestroy(hp);
            hp = NULL;
            _ret = (f1 && f2 && rem == NULL) ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    if (hp && pHpDestroy) pHpDestroy(hp);

    /* --- WNF --- */
    PROBE_BEGIN("p26.ntdeep.wnf_nonexistent");
        if (!pWnf) { _ret = P26_MISSING; }
        else {
            ULONGLONG st_name = 0x41C64E6D12345678ULL;
            ULONG stamp = 0xDEADu, sz = 64;
            BYTE wbuf[64];
            memset(wbuf, 0, sizeof(wbuf));
            _ret = (uint32_t)pWnf(&st_name, NULL, NULL, &stamp, wbuf, &sz);
            snprintf(_extra, sizeof(_extra), "stamp=%lu sz=%lu", (unsigned long)stamp, (unsigned long)sz);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.wnf_null_state");
        if (!pWnf) { _ret = P26_MISSING; }
        else {
            ULONG stamp = 0, sz = 64;
            BYTE wbuf[64];
            _ret = (uint32_t)pWnf(NULL, NULL, NULL, &stamp, wbuf, &sz);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.wnf_null_size");
        if (!pWnf) { _ret = P26_MISSING; }
        else {
            ULONGLONG st_name = 0x41C64E6D12345678ULL;
            ULONG stamp = 0;
            BYTE wbuf[64];
            _ret = (uint32_t)pWnf(&st_name, NULL, NULL, &stamp, wbuf, NULL);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- Timer2 --- */
    HANDLE ht2 = NULL;
    PROBE_BEGIN("p26.ntdeep.timer2_create");
        if (!pT2Create) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pT2Create(&ht2, NULL, NULL, 0, 0x1F0003u /* TIMER_ALL_ACCESS */); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.timer2_set");
        if (!pT2Set || !ht2) { _ret = P26_MISSING; }
        else {
            LONGLONG due = -100000000LL; /* 10s relative */
            P26_T2_SET_PARAMS sp = { 0, 0, 0 };
            _ret = (uint32_t)pT2Set(ht2, &due, NULL, &sp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.timer2_cancel");
        if (!pT2Cancel || !ht2) { _ret = P26_MISSING; }
        else {
            P26_T2_CANCEL_PARAMS cp = { 0, 0 };
            _ret = (uint32_t)pT2Cancel(ht2, &cp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.timer2_bad_ver");
        if (!pT2Set || !ht2) { _ret = P26_MISSING; }
        else {
            LONGLONG due = -100000000LL;
            P26_T2_SET_PARAMS sp = { 99, 0, 0 };
            _ret = (uint32_t)pT2Set(ht2, &due, NULL, &sp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    if (ht2 && pNtClose) pNtClose(ht2);

    /* --- Culture / LCID --- */
    PROBE_BEGIN("p26.ntdeep.lcid_to_culture_enus");
        if (!pLcid2Cult) { _ret = P26_MISSING; }
        else {
            WCHAR cbuf[32];
            memset(cbuf, 0, sizeof(cbuf));
            TT_UNICODE_STRING us = { 0, sizeof(cbuf), cbuf };
            BOOLEAN ok = pLcid2Cult(0x0409u, &us);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cult=%s", p26_wa(cbuf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.lcid_to_culture_dede");
        if (!pLcid2Cult) { _ret = P26_MISSING; }
        else {
            WCHAR cbuf[32];
            memset(cbuf, 0, sizeof(cbuf));
            TT_UNICODE_STRING us = { 0, sizeof(cbuf), cbuf };
            BOOLEAN ok = pLcid2Cult(0x0407u, &us);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cult=%s", p26_wa(cbuf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.culture_to_lcid_valid");
        if (!pCult2Lcid) { _ret = P26_MISSING; }
        else {
            WCHAR s[] = L"en-US";
            TT_UNICODE_STRING us;
            p26_us_init(&us, s, 6);
            ULONG lcid = 0;
            BOOLEAN ok = pCult2Lcid(&us, &lcid);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "lcid=0x%04lx", (unsigned long)lcid);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.culture_to_lcid_invalid");
        if (!pCult2Lcid) { _ret = P26_MISSING; }
        else {
            WCHAR s[] = L"zz-ZZ-bogus";
            TT_UNICODE_STRING us;
            p26_us_init(&us, s, 12);
            ULONG lcid = 0xDEADu;
            BOOLEAN ok = pCult2Lcid(&us, &lcid);
            _ret = ok ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- ALPC --- */
    PROBE_BEGIN("p26.ntdeep.alpc_create_anon");
        if (!pAlpcCreate || !pNtClose) { _ret = P26_MISSING; }
        else {
            HANDLE hp_alpc = NULL;
            NTSTATUS st = pAlpcCreate(&hp_alpc, NULL, NULL);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "h=%d", hp_alpc ? 1 : 0);
            if (st == 0 && hp_alpc) pNtClose(hp_alpc);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.ntdeep.alpc_create_null_out");
        if (!pAlpcCreate) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pAlpcCreate(NULL, NULL, NULL); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 4. advapi32 Deep + tdh */

typedef struct {
    DWORD Use;
    PSID  Sid;
    LONG  DomainIndex;
    ULONG Flags;
} P26_LSA_TRANSLATED_SID2;

typedef struct {
    DWORD Use;
    TT_UNICODE_STRING Name;
    LONG  DomainIndex;
} P26_LSA_TRANSLATED_NAME;

typedef struct {
    USHORT Id;
    UCHAR  Version;
    UCHAR  Channel;
    UCHAR  Level;
    UCHAR  Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} P26_EVENT_DESCRIPTOR;

typedef struct {
    ULONG NumberOfProviders;
    ULONG Reserved;
} P26_TDH_ENUM_HDR;

static void probe_pass26_advdeep(void)
{
    typedef NTSTATUS (NTAPI *fn_LsaOpenPolicy)(TT_UNICODE_STRING *, TT_OBJECT_ATTRIBUTES *, ACCESS_MASK, PVOID *);
    typedef NTSTATUS (NTAPI *fn_LsaLookupNames2)(PVOID, ULONG, ULONG, TT_UNICODE_STRING *, PVOID *, P26_LSA_TRANSLATED_SID2 **);
    typedef NTSTATUS (NTAPI *fn_LsaLookupSids)(PVOID, ULONG, PSID *, PVOID *, P26_LSA_TRANSLATED_NAME **);
    typedef NTSTATUS (NTAPI *fn_LsaFreeMemory)(PVOID);
    typedef NTSTATUS (NTAPI *fn_LsaClose)(PVOID);

    typedef BOOL (WINAPI *fn_SaferCreateLevel)(DWORD, DWORD, DWORD, HANDLE *, PVOID);
    typedef BOOL (WINAPI *fn_SaferGetLevelInformation)(HANDLE, DWORD, PVOID, DWORD, LPDWORD);
    typedef BOOL (WINAPI *fn_SaferComputeTokenFromLevel)(HANDLE, HANDLE, PHANDLE, DWORD, PVOID);
    typedef BOOL (WINAPI *fn_SaferCloseLevel)(HANDLE);

    typedef BOOL (WINAPI *fn_FileEncryptionStatusW)(LPCWSTR, LPDWORD);

    typedef ULONG   (WINAPI *fn_EventRegister)(const GUID *, PVOID, PVOID, ULONGLONG *);
    typedef BOOLEAN (WINAPI *fn_EventEnabled)(ULONGLONG, const P26_EVENT_DESCRIPTOR *);
    typedef ULONG   (WINAPI *fn_EventWriteString)(ULONGLONG, UCHAR, ULONGLONG, LPCWSTR);
    typedef ULONG   (WINAPI *fn_EventUnregister)(ULONGLONG);

    typedef ULONG (WINAPI *fn_TdhEnumerateProviders)(PVOID, ULONG *);

    fn_LsaOpenPolicy pLsaOpen = (fn_LsaOpenPolicy)gpa("advapi32.dll", "LsaOpenPolicy");
    fn_LsaLookupNames2 pLsaLookupNames2 = (fn_LsaLookupNames2)gpa("advapi32.dll", "LsaLookupNames2");
    fn_LsaLookupSids pLsaLookupSids = (fn_LsaLookupSids)gpa("advapi32.dll", "LsaLookupSids");
    fn_LsaFreeMemory pLsaFree = (fn_LsaFreeMemory)gpa("advapi32.dll", "LsaFreeMemory");
    fn_LsaClose pLsaClose = (fn_LsaClose)gpa("advapi32.dll", "LsaClose");

    fn_SaferCreateLevel pSaferCreate = (fn_SaferCreateLevel)gpa("advapi32.dll", "SaferCreateLevel");
    fn_SaferGetLevelInformation pSaferGetInfo = (fn_SaferGetLevelInformation)gpa("advapi32.dll", "SaferGetLevelInformation");
    fn_SaferComputeTokenFromLevel pSaferToken = (fn_SaferComputeTokenFromLevel)gpa("advapi32.dll", "SaferComputeTokenFromLevel");
    fn_SaferCloseLevel pSaferClose = (fn_SaferCloseLevel)gpa("advapi32.dll", "SaferCloseLevel");

    fn_FileEncryptionStatusW pEfsStatus = (fn_FileEncryptionStatusW)gpa("advapi32.dll", "FileEncryptionStatusW");

    fn_EventRegister pEvtReg = (fn_EventRegister)gpa("advapi32.dll", "EventRegister");
    fn_EventEnabled pEvtEn = (fn_EventEnabled)gpa("advapi32.dll", "EventEnabled");
    fn_EventWriteString pEvtWriteStr = (fn_EventWriteString)gpa("advapi32.dll", "EventWriteString");
    fn_EventUnregister pEvtUnreg = (fn_EventUnregister)gpa("advapi32.dll", "EventUnregister");

    fn_TdhEnumerateProviders pTdhEnum = (fn_TdhEnumerateProviders)gpa("tdh.dll", "TdhEnumerateProviders");

    /* --- LSA --- */
    PVOID pol = NULL;
    TT_OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);

    PROBE_BEGIN("p26.advdeep.lsa_open_policy");
        if (!pLsaOpen) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pLsaOpen(NULL, &oa, 0x00000800u /* POLICY_LOOKUP_NAMES */, &pol); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_lookup_everyone");
        if (!pLsaLookupNames2 || !pLsaFree || !pol) { _ret = P26_MISSING; }
        else {
            WCHAR n[] = L"Everyone";
            TT_UNICODE_STRING us;
            p26_us_init(&us, n, 9);
            PVOID doms = NULL;
            P26_LSA_TRANSLATED_SID2 *sids = NULL;
            NTSTATUS st = pLsaLookupNames2(pol, 0, 1, &us, &doms, &sids);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "use=%lu sid=%d",
                     (unsigned long)(sids ? sids[0].Use : 0u), (sids && sids[0].Sid) ? 1 : 0);
            if (doms) pLsaFree(doms);
            if (sids) pLsaFree(sids);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_lookup_system");
        if (!pLsaLookupNames2 || !pLsaFree || !pol) { _ret = P26_MISSING; }
        else {
            WCHAR n[] = L"SYSTEM";
            TT_UNICODE_STRING us;
            p26_us_init(&us, n, 7);
            PVOID doms = NULL;
            P26_LSA_TRANSLATED_SID2 *sids = NULL;
            NTSTATUS st = pLsaLookupNames2(pol, 0, 1, &us, &doms, &sids);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "use=%lu sid=%d",
                     (unsigned long)(sids ? sids[0].Use : 0u), (sids && sids[0].Sid) ? 1 : 0);
            if (doms) pLsaFree(doms);
            if (sids) pLsaFree(sids);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_lookup_nonexistent");
        if (!pLsaLookupNames2 || !pLsaFree || !pol) { _ret = P26_MISSING; }
        else {
            WCHAR n[] = L"__P26_NoSuchAccount_XYZ__";
            TT_UNICODE_STRING us;
            p26_us_init(&us, n, 26);
            PVOID doms = NULL;
            P26_LSA_TRANSLATED_SID2 *sids = NULL;
            NTSTATUS st = pLsaLookupNames2(pol, 0, 1, &us, &doms, &sids);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "use=%lu", (unsigned long)(sids ? sids[0].Use : 0u));
            if (doms) pLsaFree(doms);
            if (sids) pLsaFree(sids);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_lookup_sids_roundtrip");
        if (!pLsaLookupNames2 || !pLsaLookupSids || !pLsaFree || !pol) { _ret = P26_MISSING; }
        else {
            WCHAR n[] = L"Everyone";
            TT_UNICODE_STRING us;
            p26_us_init(&us, n, 9);
            PVOID doms1 = NULL, doms2 = NULL;
            P26_LSA_TRANSLATED_SID2 *sids = NULL;
            P26_LSA_TRANSLATED_NAME *names = NULL;
            NTSTATUS s1 = pLsaLookupNames2(pol, 0, 1, &us, &doms1, &sids);
            if (s1 == 0 && sids && sids[0].Sid) {
                PSID ps = sids[0].Sid;
                NTSTATUS s2 = pLsaLookupSids(pol, 1, &ps, &doms2, &names);
                _ret = (uint32_t)s2;
                int eq = (s2 == 0 && names && names[0].Name.Buffer &&
                          names[0].Name.Length == 8 * sizeof(WCHAR) &&
                          _wcsnicmp(names[0].Name.Buffer, L"Everyone", 8) == 0);
                snprintf(_extra, sizeof(_extra), "use=%lu eq=%d",
                         (unsigned long)(names ? names[0].Use : 0u), eq);
            } else {
                _ret = (uint32_t)s1;
            }
            if (doms2) pLsaFree(doms2);
            if (names) pLsaFree(names);
            if (doms1) pLsaFree(doms1);
            if (sids) pLsaFree(sids);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_open_bad_access");
        if (!pLsaOpen) { _ret = P26_MISSING; }
        else {
            PVOID pol2 = NULL;
            NTSTATUS st = pLsaOpen(NULL, &oa, 0xFFFFFFFFu, &pol2);
            _ret = (uint32_t)st;
            if (st == 0 && pol2 && pLsaClose) pLsaClose(pol2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.lsa_close");
        if (!pLsaClose || !pol) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pLsaClose(pol); pol = NULL; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- Safer --- */
    HANDLE hlvl = NULL;
    PROBE_BEGIN("p26.advdeep.safer_create_level");
        if (!pSaferCreate) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL ok = pSaferCreate(2 /* SAFER_SCOPEID_USER */, 0x20000 /* NORMALUSER */, 1 /* OPEN */, &hlvl, NULL);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.safer_get_info_id");
        if (!pSaferGetInfo || !hlvl) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD lid = 0, outsz = 0;
            BOOL ok = pSaferGetInfo(hlvl, 1 /* SaferObjectLevelId */, &lid, sizeof(lid), &outsz);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "id=0x%lx sz=%lu", (unsigned long)lid, (unsigned long)outsz);
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.safer_get_info_smallbuf");
        if (!pSaferGetInfo || !hlvl) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR smallbuf[1] = { 0 };
            DWORD outsz = 0;
            BOOL ok = pSaferGetInfo(hlvl, 4 /* SaferObjectFriendlyName */, smallbuf, sizeof(smallbuf), &outsz);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "need_gt2=%d", outsz > 2 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.safer_compute_token");
        if (!pSaferToken || !hlvl) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            HANDLE htok = NULL;
            BOOL ok = pSaferToken(hlvl, NULL, &htok, 0, NULL);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "tok=%d", htok ? 1 : 0);
            if (htok) CloseHandle(htok);
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.safer_create_bad_level");
        if (!pSaferCreate) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            HANDLE hbad = NULL;
            BOOL ok = pSaferCreate(2, 0x99999u, 1, &hbad, NULL);
            _ret = ok ? 1u : 0u;
            if (hbad && pSaferClose) pSaferClose(hbad);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.safer_close_level");
        if (!pSaferClose || !hlvl) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL ok = pSaferClose(hlvl);
            hlvl = NULL;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* --- EFS --- */
    PROBE_BEGIN("p26.advdeep.efs_status_tmpfile");
        if (!pEfsStatus) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD st = 0xDEADu;
            BOOL ok = pEfsStatus(g_tmp_file, &st);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "st=0x%lx", (unsigned long)st);
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.efs_status_nonexistent");
        if (!pEfsStatus) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD st = 0;
            _ret = pEfsStatus(L"C:\\__p26_no_such_efs_file__.tmp", &st) ? 1u : 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.efs_status_null");
        if (!pEfsStatus) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else { _ret = pEfsStatus(g_tmp_file, NULL) ? 1u : 0u; }
    PROBE_END();

    /* --- ETW --- */
    static const GUID etw_prov = {0x7b3e2626u, 0x2626u, 0x4262u, {0x8a,0x26,0x26,0x26,0x26,0x26,0x26,0x26}};
    ULONGLONG reg_h = 0;

    PROBE_BEGIN("p26.advdeep.etw_register");
        if (!pEvtReg) { _ret = P26_MISSING; }
        else {
            _ret = (uint32_t)pEvtReg(&etw_prov, NULL, NULL, &reg_h);
            snprintf(_extra, sizeof(_extra), "nz=%d", reg_h != 0 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.etw_enabled_false");
        if (!pEvtEn || !reg_h) { _ret = P26_MISSING; }
        else {
            P26_EVENT_DESCRIPTOR ed = { 1, 0, 0, 4, 0, 0, 0 };
            _ret = pEvtEn(reg_h, &ed) ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.etw_write_string");
        if (!pEvtWriteStr || !reg_h) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pEvtWriteStr(reg_h, 4, 0, L"p26_test_msg"); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.etw_unregister");
        if (!pEvtUnreg || !reg_h) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pEvtUnreg(reg_h); reg_h = 0; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.etw_register_null_out");
        if (!pEvtReg) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pEvtReg(&etw_prov, NULL, NULL, NULL); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- TDH --- */
    ULONG tdh_sz = 4;
    PROBE_BEGIN("p26.advdeep.tdh_enum_tinybuf");
        if (!pTdhEnum) { _ret = P26_MISSING; }
        else {
            BYTE tiny[4];
            ULONG rc = pTdhEnum(tiny, &tdh_sz);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "need_ge8=%d", tdh_sz >= 8 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.tdh_enum_full");
        if (!pTdhEnum || tdh_sz < 8 || tdh_sz > 16u * 1024u * 1024u) { _ret = P26_MISSING; }
        else {
            ULONG alloc_sz = tdh_sz + 4096u;
            void *pbuf = malloc(alloc_sz);
            if (!pbuf) { _ret = 0xFFFFFFFFu; }
            else {
                ULONG rc = pTdhEnum(pbuf, &alloc_sz);
                P26_TDH_ENUM_HDR *hdr = (P26_TDH_ENUM_HDR *)pbuf;
                _ret = (uint32_t)rc;
                snprintf(_extra, sizeof(_extra), "has_provs=%d", (rc == 0 && hdr->NumberOfProviders > 0) ? 1 : 0);
                free(pbuf);
            }
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.advdeep.tdh_enum_null_sz");
        if (!pTdhEnum) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pTdhEnum(NULL, NULL); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 5. secur32 / sspicli */

typedef struct {
    ULONG_PTR dwLower;
    ULONG_PTR dwUpper;
} P26_SECHANDLE;

typedef struct {
    ULONG  fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    ULONG  cbMaxToken;
    WCHAR *Name;
    WCHAR *Comment;
} P26_SECPKG_INFO_W;

typedef struct {
    WCHAR *sUserName;
} P26_SECPKG_CRED_NAMES_W;

typedef struct {
    DWORD  dwVersion;
    DWORD  cCreds;
    void  *paCred;
    void  *hRootStore;
    DWORD  cMappers;
    void  *aphMappers;
    DWORD  cSupportedAlgs;
    void  *palgSupportedAlgs;
    DWORD  grbitEnabledProtocols;
    DWORD  dwMinimumCipherStrength;
    DWORD  dwMaximumCipherStrength;
    DWORD  dwSessionLifespan;
    DWORD  dwFlags;
    DWORD  dwCredFormat;
} P26_SCHANNEL_CRED;

typedef struct {
    DWORD  cSupportedAlgs;
    DWORD *palgSupportedAlgs;
} P26_SUPPORTED_ALGS;

typedef struct {
    DWORD dwMinimumCipherStrength;
    DWORD dwMaximumCipherStrength;
} P26_CIPHER_STRENGTHS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} P26_LSA_STRING;

static void probe_pass26_sec(void)
{
    typedef LONG (WINAPI *fn_EnumSecPkgsW)(ULONG *, P26_SECPKG_INFO_W **);
    typedef LONG (WINAPI *fn_QuerySecPkgInfoW)(WCHAR *, P26_SECPKG_INFO_W **);
    typedef LONG (WINAPI *fn_FreeContextBuffer)(void *);
    typedef LONG (WINAPI *fn_AcquireCredsW)(WCHAR *, WCHAR *, ULONG, void *, void *, void *, void *, P26_SECHANDLE *, LARGE_INTEGER *);
    typedef LONG (WINAPI *fn_QueryCredAttrW)(P26_SECHANDLE *, ULONG, void *);
    typedef LONG (WINAPI *fn_FreeCreds)(P26_SECHANDLE *);
    typedef NTSTATUS (NTAPI *fn_LsaConnectUntrusted)(HANDLE *);
    typedef NTSTATUS (NTAPI *fn_LsaLookupAuthPkg)(HANDLE, P26_LSA_STRING *, ULONG *);
    typedef NTSTATUS (NTAPI *fn_LsaDeregisterLogonProcess)(HANDLE);
    typedef LONG (WINAPI *fn_SaslEnumProfilesW)(WCHAR **, ULONG *);
    typedef LONG (WINAPI *fn_SaslGetProfilePkgW)(WCHAR *, P26_SECPKG_INFO_W **);

    fn_EnumSecPkgsW      pEnumPkgs   = (fn_EnumSecPkgsW)gpa("secur32.dll", "EnumerateSecurityPackagesW");
    fn_QuerySecPkgInfoW  pQueryPkg   = (fn_QuerySecPkgInfoW)gpa("secur32.dll", "QuerySecurityPackageInfoW");
    fn_FreeContextBuffer pFreeCtxBuf = (fn_FreeContextBuffer)gpa("secur32.dll", "FreeContextBuffer");
    fn_AcquireCredsW     pAcqCred    = (fn_AcquireCredsW)gpa("secur32.dll", "AcquireCredentialsHandleW");
    fn_QueryCredAttrW    pQueryCred  = (fn_QueryCredAttrW)gpa("secur32.dll", "QueryCredentialsAttributesW");
    fn_FreeCreds         pFreeCred   = (fn_FreeCreds)gpa("secur32.dll", "FreeCredentialsHandle");
    fn_LsaConnectUntrusted pLsaConn  = (fn_LsaConnectUntrusted)gpa("secur32.dll", "LsaConnectUntrusted");
    fn_LsaLookupAuthPkg  pLsaLookup  = (fn_LsaLookupAuthPkg)gpa("secur32.dll", "LsaLookupAuthenticationPackage");
    fn_LsaDeregisterLogonProcess pLsaDereg = (fn_LsaDeregisterLogonProcess)gpa("secur32.dll", "LsaDeregisterLogonProcess");
    fn_SaslEnumProfilesW pSaslEnum   = (fn_SaslEnumProfilesW)gpa("secur32.dll", "SaslEnumerateProfilesW");
    fn_SaslGetProfilePkgW pSaslGet   = (fn_SaslGetProfilePkgW)gpa("secur32.dll", "SaslGetProfilePackageW");

    PROBE_BEGIN("p26.sec.enum_pkgs");
        if (!pEnumPkgs || !pFreeCtxBuf) { _ret = P26_MISSING; }
        else {
            ULONG cnt = 0;
            P26_SECPKG_INFO_W *pkgs = NULL;
            LONG sc = pEnumPkgs(&cnt, &pkgs);
            unsigned mask = 0;
            if (sc == 0 && pkgs) {
                for (ULONG i = 0; i < cnt; i++) {
                    if (!pkgs[i].Name) continue;
                    if (_wcsicmp(pkgs[i].Name, L"Negotiate") == 0) mask |= 1u;
                    else if (_wcsicmp(pkgs[i].Name, L"NTLM") == 0) mask |= 2u;
                    else if (_wcsicmp(pkgs[i].Name, L"Schannel") == 0) mask |= 4u;
                    else if (_wcsicmp(pkgs[i].Name, L"WDigest") == 0) mask |= 8u;
                }
                pFreeCtxBuf(pkgs);
            }
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "mask=0x%x", mask);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_pkg_negotiate");
        if (!pQueryPkg || !pFreeCtxBuf) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"Negotiate";
            P26_SECPKG_INFO_W *info = NULL;
            LONG sc = pQueryPkg(pn, &info);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "name=%s max_gt0=%d",
                     info ? p26_wa(info->Name) : "-", (info && info->cbMaxToken > 0) ? 1 : 0);
            if (info) pFreeCtxBuf(info);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_pkg_ntlm");
        if (!pQueryPkg || !pFreeCtxBuf) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"NTLM";
            P26_SECPKG_INFO_W *info = NULL;
            LONG sc = pQueryPkg(pn, &info);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "name=%s ver=%u",
                     info ? p26_wa(info->Name) : "-", (unsigned)(info ? info->wVersion : 0));
            if (info) pFreeCtxBuf(info);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_pkg_schannel");
        if (!pQueryPkg || !pFreeCtxBuf) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"Schannel";
            P26_SECPKG_INFO_W *info = NULL;
            LONG sc = pQueryPkg(pn, &info);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "name=%s", info ? p26_wa(info->Name) : "-");
            if (info) pFreeCtxBuf(info);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_pkg_bogus");
        if (!pQueryPkg) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"__P26_NO_PKG__";
            P26_SECPKG_INFO_W *info = NULL;
            LONG sc = pQueryPkg(pn, &info);
            _ret = (uint32_t)sc;
            if (info && pFreeCtxBuf) pFreeCtxBuf(info);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    P26_SECHANDLE neg_cred = { 0, 0 };
    int have_neg = 0;

    PROBE_BEGIN("p26.sec.acq_negotiate");
        if (!pAcqCred) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"Negotiate";
            LARGE_INTEGER exp = { 0 };
            LONG sc = pAcqCred(NULL, pn, 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &neg_cred, &exp);
            if (sc == 0) have_neg = 1;
            _ret = (uint32_t)sc;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_cred_names_neg");
        if (!pQueryCred || !pFreeCtxBuf || !have_neg) { _ret = P26_MISSING; }
        else {
            P26_SECPKG_CRED_NAMES_W nm = { NULL };
            LONG sc = pQueryCred(&neg_cred, 1 /* SECPKG_CRED_ATTR_NAMES */, &nm);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "has_name=%d", (sc == 0 && nm.sUserName && nm.sUserName[0]) ? 1 : 0);
            if (nm.sUserName) pFreeCtxBuf(nm.sUserName);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.query_cred_bad_attr");
        if (!pQueryCred || !have_neg) { _ret = P26_MISSING; }
        else {
            BYTE dummy[32];
            memset(dummy, 0, sizeof(dummy));
            _ret = (uint32_t)pQueryCred(&neg_cred, 0xFFFFu, dummy);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.free_cred_neg");
        if (!pFreeCred || !have_neg) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pFreeCred(&neg_cred); have_neg = 0; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    P26_SECHANDLE sch_cred = { 0, 0 };
    int have_sch = 0;

    PROBE_BEGIN("p26.sec.acq_schannel");
        if (!pAcqCred) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"Schannel";
            P26_SCHANNEL_CRED scd;
            memset(&scd, 0, sizeof(scd));
            scd.dwVersion = 4 /* SCHANNEL_CRED_VERSION */;
            LARGE_INTEGER exp = { 0 };
            LONG sc = pAcqCred(NULL, pn, 2, NULL, &scd, NULL, NULL, &sch_cred, &exp);
            if (sc == 0) have_sch = 1;
            _ret = (uint32_t)sc;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.schannel_supported_algs");
        if (!pQueryCred || !have_sch) { _ret = P26_MISSING; }
        else {
            P26_SUPPORTED_ALGS algs = { 0, NULL };
            LONG sc = pQueryCred(&sch_cred, 0x56 /* SECPKG_ATTR_SUPPORTED_ALGS */, &algs);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "has_algs=%d", (sc == 0 && algs.cSupportedAlgs > 0) ? 1 : 0);
            if (algs.palgSupportedAlgs && pFreeCtxBuf) pFreeCtxBuf(algs.palgSupportedAlgs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.schannel_cipher_strengths");
        if (!pQueryCred || !have_sch) { _ret = P26_MISSING; }
        else {
            P26_CIPHER_STRENGTHS cs = { 0, 0 };
            LONG sc = pQueryCred(&sch_cred, 0x57 /* SECPKG_ATTR_CIPHER_STRENGTHS */, &cs);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "max_ge128=%d", (sc == 0 && cs.dwMaximumCipherStrength >= 128) ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.free_cred_schannel");
        if (!pFreeCred || !have_sch) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pFreeCred(&sch_cred); have_sch = 0; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.acq_bogus_pkg");
        if (!pAcqCred) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"__P26_NO_PKG__";
            P26_SECHANDLE tmp = { 0, 0 };
            LARGE_INTEGER exp = { 0 };
            LONG sc = pAcqCred(NULL, pn, 2, NULL, NULL, NULL, NULL, &tmp, &exp);
            _ret = (uint32_t)sc;
            if (sc == 0 && pFreeCred) pFreeCred(&tmp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    HANDLE hLsa = NULL;
    PROBE_BEGIN("p26.sec.lsa_connect_untrusted");
        if (!pLsaConn) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pLsaConn(&hLsa); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.lsa_lookup_msv10");
        if (!pLsaLookup || !hLsa) { _ret = P26_MISSING; }
        else {
            char name[] = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
            P26_LSA_STRING ls = { (USHORT)(sizeof(name) - 1), (USHORT)sizeof(name), name };
            ULONG pkg = 0;
            NTSTATUS st = pLsaLookup(hLsa, &ls, &pkg);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "nz=%d", pkg != 0 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.lsa_lookup_bogus_pkg");
        if (!pLsaLookup || !hLsa) { _ret = P26_MISSING; }
        else {
            char name[] = "__P26_NO_AUTH_PKG__";
            P26_LSA_STRING ls = { (USHORT)(sizeof(name) - 1), (USHORT)sizeof(name), name };
            ULONG pkg = 0;
            _ret = (uint32_t)pLsaLookup(hLsa, &ls, &pkg);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.lsa_deregister");
        if (!pLsaDereg || !hLsa) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pLsaDereg(hLsa); hLsa = NULL; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.sasl_enum_profiles");
        if (!pSaslEnum || !pFreeCtxBuf) { _ret = P26_MISSING; }
        else {
            WCHAR *plist = NULL;
            ULONG pcnt = 0;
            LONG sc = pSaslEnum(&plist, &pcnt);
            _ret = (uint32_t)sc;
            snprintf(_extra, sizeof(_extra), "has_prof=%d", (sc == 0 && pcnt > 0) ? 1 : 0);
            if (plist) pFreeCtxBuf(plist);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sec.sasl_get_profile_bogus");
        if (!pSaslGet) { _ret = P26_MISSING; }
        else {
            WCHAR pn[] = L"__P26_NO_SASL__";
            P26_SECPKG_INFO_W *info = NULL;
            LONG sc = pSaslGet(pn, &info);
            _ret = (uint32_t)sc;
            if (info && pFreeCtxBuf) pFreeCtxBuf(info);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 6. netapi32 + mpr */

static void probe_pass26_netmpr(void)
{
    typedef DWORD (WINAPI *fn_NetApiBufferAllocate)(DWORD, void **);
    typedef DWORD (WINAPI *fn_NetApiBufferSize)(void *, DWORD *);
    typedef DWORD (WINAPI *fn_NetApiBufferReallocate)(void *, DWORD, void **);
    typedef DWORD (WINAPI *fn_NetApiBufferFree)(void *);
    typedef DWORD (WINAPI *fn_NetValidateName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *fn_NetGetJoinInformation)(LPCWSTR, LPWSTR *, DWORD *);
    typedef DWORD (WINAPI *fn_NetLocalGroupEnum)(LPCWSTR, DWORD, BYTE **, DWORD, DWORD *, DWORD *, ULONG_PTR *);
    typedef DWORD (WINAPI *fn_NetShareEnum)(LPWSTR, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *fn_NetUserGetInfo)(LPCWSTR, LPCWSTR, DWORD, BYTE **);

    typedef DWORD (WINAPI *fn_WNetGetConnectionW)(LPCWSTR, LPWSTR, DWORD *);
    typedef DWORD (WINAPI *fn_WNetGetUniversalNameW)(LPCWSTR, DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *fn_WNetOpenEnumW)(DWORD, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *fn_WNetCloseEnum)(HANDLE);
    typedef DWORD (WINAPI *fn_WNetGetLastErrorW)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);

    fn_NetApiBufferAllocate   pBufAlloc = (fn_NetApiBufferAllocate)gpa("netapi32.dll", "NetApiBufferAllocate");
    fn_NetApiBufferSize       pBufSize  = (fn_NetApiBufferSize)gpa("netapi32.dll", "NetApiBufferSize");
    fn_NetApiBufferReallocate pBufReall = (fn_NetApiBufferReallocate)gpa("netapi32.dll", "NetApiBufferReallocate");
    fn_NetApiBufferFree       pBufFree  = (fn_NetApiBufferFree)gpa("netapi32.dll", "NetApiBufferFree");
    fn_NetValidateName        pValName  = (fn_NetValidateName)gpa("netapi32.dll", "NetValidateName");
    fn_NetGetJoinInformation  pGetJoin  = (fn_NetGetJoinInformation)gpa("netapi32.dll", "NetGetJoinInformation");
    fn_NetLocalGroupEnum      pGrpEnum  = (fn_NetLocalGroupEnum)gpa("netapi32.dll", "NetLocalGroupEnum");
    fn_NetShareEnum           pShrEnum  = (fn_NetShareEnum)gpa("netapi32.dll", "NetShareEnum");
    fn_NetUserGetInfo         pUsrInfo  = (fn_NetUserGetInfo)gpa("netapi32.dll", "NetUserGetInfo");

    fn_WNetGetConnectionW     pWNetConn = (fn_WNetGetConnectionW)gpa("mpr.dll", "WNetGetConnectionW");
    fn_WNetGetUniversalNameW  pWNetUniv = (fn_WNetGetUniversalNameW)gpa("mpr.dll", "WNetGetUniversalNameW");
    fn_WNetOpenEnumW          pWNetOpen = (fn_WNetOpenEnumW)gpa("mpr.dll", "WNetOpenEnumW");
    fn_WNetCloseEnum          pWNetCls  = (fn_WNetCloseEnum)gpa("mpr.dll", "WNetCloseEnum");
    fn_WNetGetLastErrorW      pWNetErr  = (fn_WNetGetLastErrorW)gpa("mpr.dll", "WNetGetLastErrorW");

    void *nbuf = NULL;

    PROBE_BEGIN("p26.netmpr.buf_alloc");
        if (!pBufAlloc) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pBufAlloc(256, &nbuf); snprintf(_extra, sizeof(_extra), "p=%d", nbuf ? 1 : 0); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.buf_size");
        if (!pBufSize || !nbuf) { _ret = P26_MISSING; }
        else {
            DWORD sz = 0;
            _ret = (uint32_t)pBufSize(nbuf, &sz);
            snprintf(_extra, sizeof(_extra), "sz=%lu", (unsigned long)sz);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.buf_realloc");
        if (!pBufReall || !pBufSize || !nbuf) { _ret = P26_MISSING; }
        else {
            memset(nbuf, 0x5Au, 256);
            void *nb2 = NULL;
            DWORD rc = pBufReall(nbuf, 512, &nb2);
            if (rc == 0 && nb2) nbuf = nb2;
            DWORD sz = 0;
            if (rc == 0) pBufSize(nbuf, &sz);
            int ok = (rc == 0 && sz == 512 && ((unsigned char *)nbuf)[0] == 0x5Au && ((unsigned char *)nbuf)[255] == 0x5Au);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "ok=%d sz=%lu", ok, (unsigned long)sz);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.buf_free");
        if (!pBufFree) { _ret = P26_MISSING; }
        else {
            DWORD r1 = nbuf ? pBufFree(nbuf) : 0;
            nbuf = NULL;
            DWORD r2 = pBufFree(NULL);
            _ret = (uint32_t)(r1 | r2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.validate_workgroup_ok");
        if (!pValName) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pValName(NULL, L"WORKGROUP", NULL, NULL, 2 /* NetSetupWorkgroup */); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.validate_workgroup_bad");
        if (!pValName) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pValName(NULL, L"BAD/NAME*?", NULL, NULL, 2); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.validate_machine_ok");
        if (!pValName) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pValName(NULL, L"P26HOST", NULL, NULL, 1 /* NetSetupMachine */); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.validate_bad_type");
        if (!pValName) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pValName(NULL, L"WORKGROUP", NULL, NULL, 99); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.get_join_info");
        if (!pGetJoin || !pBufFree) { _ret = P26_MISSING; }
        else {
            LPWSTR jname = NULL;
            DWORD jst = 99;
            DWORD rc = pGetJoin(NULL, &jname, &jst);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "valid_st=%d has_name=%d",
                     (jst <= 3) ? 1 : 0, (jname && jname[0]) ? 1 : 0);
            if (jname) pBufFree(jname);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.localgroup_enum");
        if (!pGrpEnum || !pBufFree) { _ret = P26_MISSING; }
        else {
            BYTE *buf = NULL;
            DWORD rd = 0, tot = 0;
            DWORD rc = pGrpEnum(NULL, 0, &buf, (DWORD)-1, &rd, &tot, NULL);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "has_grp=%d", rd > 0 ? 1 : 0);
            if (buf) pBufFree(buf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.localgroup_bad_level");
        if (!pGrpEnum) { _ret = P26_MISSING; }
        else {
            BYTE *buf = NULL;
            DWORD rd = 0, tot = 0;
            DWORD rc = pGrpEnum(NULL, 99, &buf, (DWORD)-1, &rd, &tot, NULL);
            _ret = (uint32_t)rc;
            if (buf && pBufFree) pBufFree(buf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.share_enum");
        if (!pShrEnum || !pBufFree) { _ret = P26_MISSING; }
        else {
            BYTE *buf = NULL;
            DWORD rd = 0, tot = 0;
            DWORD rc = pShrEnum(NULL, 0, &buf, (DWORD)-1, &rd, &tot, NULL);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "has_shr=%d", rd > 0 ? 1 : 0);
            if (buf) pBufFree(buf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.user_not_found");
        if (!pUsrInfo) { _ret = P26_MISSING; }
        else {
            BYTE *buf = NULL;
            DWORD rc = pUsrInfo(NULL, L"__nonexistent_tt_user__", 0, &buf);
            _ret = (uint32_t)rc;
            if (buf && pBufFree) pBufFree(buf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- mpr.dll --- */
    PROBE_BEGIN("p26.netmpr.wnet_conn_local_c");
        if (!pWNetConn) { _ret = P26_MISSING; }
        else {
            WCHAR rem[128];
            DWORD len = 128;
            _ret = (uint32_t)pWNetConn(L"C:", rem, &len);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_conn_bad_dev");
        if (!pWNetConn) { _ret = P26_MISSING; }
        else {
            WCHAR rem[128];
            DWORD len = 128;
            _ret = (uint32_t)pWNetConn(L"ZZ", rem, &len);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_conn_null");
        if (!pWNetConn) { _ret = P26_MISSING; }
        else {
            WCHAR rem[128];
            DWORD len = 128;
            _ret = (uint32_t)pWNetConn(NULL, rem, &len);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_univ_local");
        if (!pWNetUniv) { _ret = P26_MISSING; }
        else {
            BYTE ubuf[512];
            DWORD ulen = sizeof(ubuf);
            _ret = (uint32_t)pWNetUniv(L"C:\\Windows", 1 /* UNIVERSAL_NAME_INFO_LEVEL */, ubuf, &ulen);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_univ_bad_lvl");
        if (!pWNetUniv) { _ret = P26_MISSING; }
        else {
            BYTE ubuf[512];
            DWORD ulen = sizeof(ubuf);
            _ret = (uint32_t)pWNetUniv(L"C:\\Windows", 99, ubuf, &ulen);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_open_enum_bad");
        if (!pWNetOpen) { _ret = P26_MISSING; }
        else {
            HANDLE he = NULL;
            DWORD rc = pWNetOpen(0x9999u, 0x9999u, 0, NULL, &he);
            _ret = (uint32_t)rc;
            if (rc == 0 && he && pWNetCls) pWNetCls(he);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.netmpr.wnet_get_last_err");
        if (!pWNetErr) { _ret = P26_MISSING; }
        else {
            DWORD err = 0xDEADu;
            WCHAR eb[64], nb[64];
            eb[0] = nb[0] = 0;
            _ret = (uint32_t)pWNetErr(&err, eb, 64, nb, 64);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 7. taskschd.dll */

typedef struct {
    WORD vt, r1, r2, r3;
    union {
        LONGLONG llVal;
        double   dblVal;
        struct { void *a; void *b; } pad;
    } u;
} P26_VARIANT;

#if defined(_WIN64)
_Static_assert(sizeof(P26_VARIANT) == 24, "P26_VARIANT must be 24 bytes on x64");
#else
_Static_assert(sizeof(P26_VARIANT) == 16, "P26_VARIANT must be 16 bytes on x86");
#endif

static void probe_pass26_taskschd(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef WCHAR  *(WINAPI *fn_SysAllocString)(const WCHAR *);
    typedef void    (WINAPI *fn_SysFreeString)(WCHAR *);

    fn_CoInitEx        pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit        pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCreateInstance pCoCreate = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
    fn_SysAllocString  pSysAlloc = (fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFreeString   pSysFree  = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

    static const GUID clsid_ts = {0x0f87369fu, 0xa4e5u, 0x4cfcu, {0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd}};
    static const GUID iid_tsvc = {0x2faba4c7u, 0x4da9u, 0x4013u, {0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85}};
    static const GUID iid_exec = {0x4c3d624du, 0xfd6bu, 0x49a3u, {0xb9,0xb7,0x09,0xcb,0x3c,0xd3,0xf0,0x47}};

    HRESULT hr_co = pCoInit ? pCoInit(NULL, 0 /* COINIT_MULTITHREADED */) : (HRESULT)0x80004005u;
    int need_uninit = (hr_co == 0 || hr_co == 1);

    void *svc = NULL, *def = NULL, *def2 = NULL;
    WCHAR *xml = NULL;

    PROBE_BEGIN("p26.taskschd.cocreate");
        if (!pCoCreate || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pCoCreate(&clsid_ts, NULL, 1 /* CLSCTX_INPROC_SERVER */, &iid_tsvc, &svc); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.connected_before");
        if (!svc) { _ret = P26_MISSING; }
        else {
            SHORT vb = 123;
            _ret = (uint32_t)P26_M(svc, 11, HRESULT, (void *, SHORT *))(svc, &vb);
            snprintf(_extra, sizeof(_extra), "vb=%d", (int)vb);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.connect");
        if (!svc) { _ret = P26_MISSING; }
        else {
            P26_VARIANT empty;
            memset(&empty, 0, sizeof(empty));
            _ret = (uint32_t)P26_M(svc, 10, HRESULT, (void *, P26_VARIANT, P26_VARIANT, P26_VARIANT, P26_VARIANT))(
                svc, empty, empty, empty, empty);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.connected_after");
        if (!svc) { _ret = P26_MISSING; }
        else {
            SHORT vb = 123;
            _ret = (uint32_t)P26_M(svc, 11, HRESULT, (void *, SHORT *))(svc, &vb);
            snprintf(_extra, sizeof(_extra), "vb=%d", (int)vb);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.get_folder_root");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else {
            WCHAR *bp = pSysAlloc(L"\\");
            void *fld = NULL;
            HRESULT hr = P26_M(svc, 7, HRESULT, (void *, WCHAR *, void **))(svc, bp, &fld);
            WCHAR *fpath = NULL;
            if (hr == 0 && fld) P26_M(fld, 8, HRESULT, (void *, WCHAR **))(fld, &fpath);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "path=%s", p26_wa(fpath));
            if (fpath) pSysFree(fpath);
            p26_rel(&fld);
            if (bp) pSysFree(bp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.get_folder_missing");
        if (!svc || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else {
            WCHAR *bp = pSysAlloc(L"\\__P26_NoSuchFolder__");
            void *fld = NULL;
            HRESULT hr = P26_M(svc, 7, HRESULT, (void *, WCHAR *, void **))(svc, bp, &fld);
            _ret = (uint32_t)hr;
            p26_rel(&fld);
            if (bp) pSysFree(bp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.new_task");
        if (!svc) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)P26_M(svc, 9, HRESULT, (void *, DWORD, void **))(svc, 0, &def); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.new_task_bad_flags");
        if (!svc) { _ret = P26_MISSING; }
        else {
            void *bad = NULL;
            _ret = (uint32_t)P26_M(svc, 9, HRESULT, (void *, DWORD, void **))(svc, 1, &bad);
            p26_rel(&bad);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.reginfo_desc");
        if (!def || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else {
            void *ri = NULL;
            HRESULT hr = P26_M(def, 7, HRESULT, (void *, void **))(def, &ri);
            WCHAR *got = NULL;
            if (hr == 0 && ri) {
                WCHAR *bd = pSysAlloc(L"P26 Desc");
                hr = P26_M(ri, 8, HRESULT, (void *, WCHAR *))(ri, bd);
                if (hr == 0) hr = P26_M(ri, 7, HRESULT, (void *, WCHAR **))(ri, &got);
                if (bd) pSysFree(bd);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "desc=%s", p26_wa(got));
            if (got) pSysFree(got);
            p26_rel(&ri);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.settings_enabled");
        if (!def) { _ret = P26_MISSING; }
        else {
            void *st = NULL;
            SHORT vb = 123;
            HRESULT hr = P26_M(def, 11, HRESULT, (void *, void **))(def, &st);
            if (hr == 0 && st) {
                hr = P26_M(st, 30, HRESULT, (void *, SHORT))(st, 0 /* VARIANT_FALSE */);
                if (hr == 0) hr = P26_M(st, 29, HRESULT, (void *, SHORT *))(st, &vb);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "en=%d", (int)vb);
            p26_rel(&st);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.triggers_create_time");
        if (!def) { _ret = P26_MISSING; }
        else {
            void *trigs = NULL, *trig = NULL;
            LONG cnt = -1;
            HRESULT hr = P26_M(def, 9, HRESULT, (void *, void **))(def, &trigs);
            if (hr == 0 && trigs) {
                hr = P26_M(trigs, 10, HRESULT, (void *, int, void **))(trigs, 1 /* TASK_TRIGGER_TIME */, &trig);
                if (hr == 0 && trig && pSysAlloc && pSysFree) {
                    WCHAR *sb = pSysAlloc(L"2030-01-01T00:00:00");
                    hr = P26_M(trig, 15, HRESULT, (void *, WCHAR *))(trig, sb); /* ITrigger::put_StartBoundary */
                    if (sb) pSysFree(sb);
                }
                if (hr == 0) P26_M(trigs, 7, HRESULT, (void *, LONG *))(trigs, &cnt);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "cnt=%ld", (long)cnt);
            p26_rel(&trig);
            p26_rel(&trigs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    void *exec_act = NULL;
    PROBE_BEGIN("p26.taskschd.actions_create_exec");
        if (!def) { _ret = P26_MISSING; }
        else {
            void *acts = NULL, *act = NULL;
            HRESULT hr = P26_M(def, 17, HRESULT, (void *, void **))(def, &acts);
            if (hr == 0 && acts) {
                hr = P26_M(acts, 12, HRESULT, (void *, int, void **))(acts, 0 /* TASK_ACTION_EXEC */, &act);
                if (hr == 0 && act) hr = p26_qi(act, &iid_exec, &exec_act);
            }
            _ret = (uint32_t)hr;
            p26_rel(&act);
            p26_rel(&acts);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.exec_put_path");
        if (!exec_act || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else {
            WCHAR *bp = pSysAlloc(L"C:\\Windows\\System32\\cmd.exe");
            WCHAR *got = NULL;
            HRESULT hr = P26_M(exec_act, 11, HRESULT, (void *, WCHAR *))(exec_act, bp);
            if (hr == 0) hr = P26_M(exec_act, 10, HRESULT, (void *, WCHAR **))(exec_act, &got);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "path=%s", p26_wa(got));
            if (got) pSysFree(got);
            if (bp) pSysFree(bp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&exec_act);

    PROBE_BEGIN("p26.taskschd.get_xml");
        if (!def) { _ret = P26_MISSING; }
        else {
            HRESULT hr = P26_M(def, 19, HRESULT, (void *, WCHAR **))(def, &xml);
            int has_d = (hr == 0 && xml && wcsstr(xml, L"P26 Desc") != NULL);
            int has_c = (hr == 0 && xml && wcsstr(xml, L"cmd.exe") != NULL);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "has_d=%d has_c=%d", has_d, has_c);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.xml_roundtrip");
        if (!svc || !xml || !pSysFree) { _ret = P26_MISSING; }
        else {
            HRESULT hr = P26_M(svc, 9, HRESULT, (void *, DWORD, void **))(svc, 0, &def2);
            WCHAR *got_d = NULL;
            LONG act_cnt = -1;
            if (hr == 0 && def2) {
                hr = P26_M(def2, 20, HRESULT, (void *, WCHAR *))(def2, xml);
                if (hr == 0) {
                    void *ri = NULL, *acts = NULL;
                    if (P26_M(def2, 7, HRESULT, (void *, void **))(def2, &ri) == 0 && ri) {
                        P26_M(ri, 7, HRESULT, (void *, WCHAR **))(ri, &got_d);
                        p26_rel(&ri);
                    }
                    if (P26_M(def2, 17, HRESULT, (void *, void **))(def2, &acts) == 0 && acts) {
                        P26_M(acts, 7, HRESULT, (void *, LONG *))(acts, &act_cnt);
                        p26_rel(&acts);
                    }
                }
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "desc=%s acts=%ld", p26_wa(got_d), (long)act_cnt);
            if (got_d) pSysFree(got_d);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.taskschd.put_bad_xml");
        if (!def2 || !pSysAlloc || !pSysFree) { _ret = P26_MISSING; }
        else {
            WCHAR *bx = pSysAlloc(L"<not_valid_task_xml");
            _ret = (uint32_t)P26_M(def2, 20, HRESULT, (void *, WCHAR *))(def2, bx);
            if (bx) pSysFree(bx);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (xml && pSysFree) pSysFree(xml);
    p26_rel(&def2);
    p26_rel(&def);
    p26_rel(&svc);
    if (need_uninit && pCoUninit) pCoUninit();
}

/* ================================================================== 8. System Utilities */

typedef struct {
    DWORD    dwProcessId;
    FILETIME ProcessStartTime;
    WCHAR    strAppName[256];
    WCHAR    strServiceShortName[64];
    DWORD    ApplicationType;
    ULONG    AppStatus;
    DWORD    TSSessionId;
    BOOL     bRestartable;
} P26_RM_PROCESS_INFO;

static void p26_build_synth_pe(BYTE *buf, DWORD sz)
{
    memset(buf, 0, sz);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = 0x5A4Du; /* MZ */
    dos->e_lfanew = 0x40;
    DWORD *sig = (DWORD *)(buf + 0x40);
    *sig = 0x00004550u; /* PE\0\0 */
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(buf + 0x44);
    fh->Machine = 0x014Cu; /* i386 */
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics = 0x0102u;
    IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(buf + 0x44 + sizeof(IMAGE_FILE_HEADER));
    oh->Magic = 0x010Bu; /* PE32 */
    oh->SectionAlignment = 0x1000u;
    oh->FileAlignment = 0x200u;
    oh->SizeOfImage = 0x2000u;
    oh->SizeOfHeaders = 0x200u;
    oh->NumberOfRvaAndSizes = 16;
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((BYTE *)oh + sizeof(IMAGE_OPTIONAL_HEADER32));
    memcpy(sec->Name, ".text\0\0\0", 8);
    sec->Misc.VirtualSize = 0x100u;
    sec->VirtualAddress = 0x1000u;
    sec->SizeOfRawData = 0x200u;
    sec->PointerToRawData = 0x200u;
    buf[0x200] = 0xC3u; /* ret */
    buf[0x210] = 0x90u; /* nop */
}

static void probe_pass26_sysutil(void)
{
    /* --- rstrtmgr.dll --- */
    typedef DWORD (WINAPI *fn_RmStartSession)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *fn_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, void *, UINT, LPCWSTR *);
    typedef DWORD (WINAPI *fn_RmGetList)(DWORD, UINT *, UINT *, P26_RM_PROCESS_INFO *, DWORD *);
    typedef DWORD (WINAPI *fn_RmEndSession)(DWORD);

    fn_RmStartSession pRmStart = (fn_RmStartSession)gpa("rstrtmgr.dll", "RmStartSession");
    fn_RmRegisterResources pRmReg = (fn_RmRegisterResources)gpa("rstrtmgr.dll", "RmRegisterResources");
    fn_RmGetList pRmList = (fn_RmGetList)gpa("rstrtmgr.dll", "RmGetList");
    fn_RmEndSession pRmEnd = (fn_RmEndSession)gpa("rstrtmgr.dll", "RmEndSession");

    DWORD rm_sess = 0xFFFFFFFFu;
    int rm_open = 0;

    PROBE_BEGIN("p26.sysutil.rm_start");
        if (!pRmStart) { _ret = P26_MISSING; }
        else {
            WCHAR key[64];
            memset(key, 0, sizeof(key));
            DWORD rc = pRmStart(&rm_sess, 0, key);
            if (rc == 0) rm_open = 1;
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "klen=%zu", wcslen(key));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.rm_register");
        if (!pRmReg || !rm_open) { _ret = P26_MISSING; }
        else {
            LPCWSTR files[1] = { g_tmp_file };
            _ret = (uint32_t)pRmReg(rm_sess, 1, files, 0, NULL, 0, NULL);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.rm_getlist");
        if (!pRmList || !rm_open) { _ret = P26_MISSING; }
        else {
            UINT needed = 0, cnt = 4;
            P26_RM_PROCESS_INFO infos[4];
            DWORD reason = 0xDEADu;
            DWORD rc = pRmList(rm_sess, &needed, &cnt, infos, &reason);
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "needed=%u reason=%lu", needed, (unsigned long)reason);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.rm_end");
        if (!pRmEnd || !rm_open) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pRmEnd(rm_sess); rm_open = 0; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.rm_end_invalid");
        if (!pRmEnd) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pRmEnd(0x7FFF1234u); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- wer.dll --- */
    typedef HRESULT (WINAPI *fn_WerRegMem)(PVOID, DWORD);
    typedef HRESULT (WINAPI *fn_WerUnregMem)(PVOID);
    typedef HRESULT (WINAPI *fn_WerRegFile)(LPCWSTR, DWORD, DWORD);
    typedef HRESULT (WINAPI *fn_WerUnregFile)(LPCWSTR);
    typedef HRESULT (WINAPI *fn_WerSetFlags)(DWORD);
    typedef HRESULT (WINAPI *fn_WerGetFlags)(HANDLE, DWORD *);

    fn_WerRegMem   pWerRegMem   = (fn_WerRegMem)gpa("wer.dll", "WerRegisterMemoryBlock");
    fn_WerUnregMem pWerUnregMem = (fn_WerUnregMem)gpa("wer.dll", "WerUnregisterMemoryBlock");
    fn_WerRegFile  pWerRegFile  = (fn_WerRegFile)gpa("wer.dll", "WerRegisterFile");
    fn_WerUnregFile pWerUnregFile = (fn_WerUnregFile)gpa("wer.dll", "WerUnregisterFile");
    fn_WerSetFlags pWerSetFlags = (fn_WerSetFlags)gpa("wer.dll", "WerSetFlags");
    fn_WerGetFlags pWerGetFlags = (fn_WerGetFlags)gpa("wer.dll", "WerGetFlags");
    /* Win7+ exports Wer* in kernel32.dll as well as wer.dll; fallback if wer.dll omits */
    if (!pWerRegMem)   pWerRegMem   = (fn_WerRegMem)gpa("kernel32.dll", "WerRegisterMemoryBlock");
    if (!pWerUnregMem) pWerUnregMem = (fn_WerUnregMem)gpa("kernel32.dll", "WerUnregisterMemoryBlock");
    if (!pWerRegFile)  pWerRegFile  = (fn_WerRegFile)gpa("kernel32.dll", "WerRegisterFile");
    if (!pWerUnregFile) pWerUnregFile = (fn_WerUnregFile)gpa("kernel32.dll", "WerUnregisterFile");
    if (!pWerSetFlags) pWerSetFlags = (fn_WerSetFlags)gpa("kernel32.dll", "WerSetFlags");
    if (!pWerGetFlags) pWerGetFlags = (fn_WerGetFlags)gpa("kernel32.dll", "WerGetFlags");

    static BYTE wer_blk[64];
    PROBE_BEGIN("p26.sysutil.wer_reg_mem");
        if (!pWerRegMem) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pWerRegMem(wer_blk, sizeof(wer_blk)); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.wer_unreg_mem");
        if (!pWerUnregMem) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pWerUnregMem(wer_blk); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.wer_unreg_mem_twice");
        if (!pWerUnregMem) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pWerUnregMem(wer_blk); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.wer_reg_file");
        if (!pWerRegFile) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pWerRegFile(g_tmp_file, 2 /* WerRegFileTypeOther */, 0); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.wer_unreg_file");
        if (!pWerUnregFile) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pWerUnregFile(g_tmp_file); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.wer_flags_roundtrip");
        if (!pWerGetFlags || !pWerSetFlags) { _ret = P26_MISSING; }
        else {
            DWORD orig = 0, mid = 0, end = 0;
            HRESULT h1 = pWerGetFlags(GetCurrentProcess(), &orig);
            HRESULT h2 = (h1 == 0) ? pWerSetFlags(orig | 32u /* WER_FAULT_REPORTING_NO_UI */) : h1;
            HRESULT h3 = (h2 == 0) ? pWerGetFlags(GetCurrentProcess(), &mid) : h2;
            HRESULT h4 = (h1 == 0) ? pWerSetFlags(orig) : h1;
            HRESULT h5 = (h4 == 0) ? pWerGetFlags(GetCurrentProcess(), &end) : h4;
            _ret = (uint32_t)(h1 ? h1 : (h2 ? h2 : (h3 ? h3 : (h4 ? h4 : h5))));
            snprintf(_extra, sizeof(_extra), "set=%d rest=%d", (mid & 32u) ? 1 : 0, (end == orig) ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- credui.dll --- */
    typedef BOOL (WINAPI *fn_CredPackW)(DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *);
    typedef BOOL (WINAPI *fn_CredUnPackW)(DWORD, void *, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *);

    fn_CredPackW   pCredPack   = (fn_CredPackW)gpa("credui.dll", "CredPackAuthenticationBufferW");
    fn_CredUnPackW pCredUnPack = (fn_CredUnPackW)gpa("credui.dll", "CredUnPackAuthenticationBufferW");

    BYTE cbuf[512];
    DWORD cb_basic = 0;

    PROBE_BEGIN("p26.sysutil.cred_pack_basic_size");
        if (!pCredPack) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[] = L"p26dom\\alice", p[] = L"S3cret!";
            cb_basic = 0;
            BOOL ok = pCredPack(0, u, p, NULL, &cb_basic);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cb_gt0=%d", cb_basic > 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.cred_pack_basic");
        if (!pCredPack || cb_basic == 0 || cb_basic > sizeof(cbuf)) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[] = L"p26dom\\alice", p[] = L"S3cret!";
            BOOL ok = pCredPack(0, u, p, cbuf, &cb_basic);
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.cred_unpack_basic_small");
        if (!pCredUnPack || cb_basic == 0) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[2], d[2], p[2];
            DWORD cu = 2, cd = 2, cp = 2;
            _ret = pCredUnPack(0, cbuf, cb_basic, u, &cu, d, &cd, p, &cp) ? 1u : 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.cred_unpack_basic");
        if (!pCredUnPack || cb_basic == 0) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[64], d[64], p[64];
            DWORD cu = 64, cd = 64, cp = 64;
            u[0] = d[0] = p[0] = 0;
            BOOL ok = pCredUnPack(0, cbuf, cb_basic, u, &cu, d, &cd, p, &cp);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "u=%s d=%s p=%s", p26_wa(u), p26_wa(d), p26_wa(p));
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    DWORD cb_gen = 0;
    PROBE_BEGIN("p26.sysutil.cred_pack_generic");
        if (!pCredPack) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[] = L"genuser", p[] = L"genpass";
            cb_gen = sizeof(cbuf);
            BOOL ok = pCredPack(4 /* CRED_PACK_GENERIC_CREDENTIALS */, u, p, cbuf, &cb_gen);
            if (!ok) cb_gen = 0;
            _ret = ok ? 1u : 0u;
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.cred_unpack_generic");
        if (!pCredUnPack || cb_gen == 0) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            WCHAR u[64], d[64], p[64];
            DWORD cu = 64, cd = 64, cp = 64;
            u[0] = d[0] = p[0] = 0;
            BOOL ok = pCredUnPack(0, cbuf, cb_gen, u, &cu, d, &cd, p, &cp);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "u=%s p=%s", p26_wa(u), p26_wa(p));
            if (ok) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* --- lz32.dll --- */
    typedef INT  (WINAPI *fn_LZOpenFileW)(LPWSTR, LPOFSTRUCT, WORD);
    typedef LONG (WINAPI *fn_LZSeek)(INT, LONG, INT);
    typedef INT  (WINAPI *fn_LZRead)(INT, LPSTR, INT);
    typedef LONG (WINAPI *fn_LZCopy)(INT, INT);
    typedef VOID (WINAPI *fn_LZClose)(INT);
    typedef INT  (WINAPI *fn_GetExpandedNameW)(LPWSTR, LPWSTR);

    fn_LZOpenFileW pLzOpen = (fn_LZOpenFileW)gpa("lz32.dll", "LZOpenFileW");
    fn_LZSeek      pLzSeek = (fn_LZSeek)gpa("lz32.dll", "LZSeek");
    fn_LZRead      pLzRead = (fn_LZRead)gpa("lz32.dll", "LZRead");
    fn_LZCopy      pLzCopy = (fn_LZCopy)gpa("lz32.dll", "LZCopy");
    fn_LZClose     pLzClose = (fn_LZClose)gpa("lz32.dll", "LZClose");
    fn_GetExpandedNameW pGetExp = (fn_GetExpandedNameW)gpa("lz32.dll", "GetExpandedNameW");

    WCHAR lz_src[MAX_PATH], lz_dst[MAX_PATH], lz_szdd[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(lz_src,  MAX_PATH, L"%ls\\p26_lz_src_%lu.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(lz_dst,  MAX_PATH, L"%ls\\p26_lz_dst_%lu.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(lz_szdd, MAX_PATH, L"%ls\\p26_lz_%lu.tx_",     g_tmp_dir, (unsigned long)pid);
    {
        HANDLE h = CreateFileW(lz_src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "LZ32_TEST_DATA!!", 16, &w, NULL); CloseHandle(h); }
        h = CreateFileW(lz_szdd, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            static const BYTE hdr[14] = { 'S','Z','D','D',0x88,0xF0,0x27,0x33,'A','t',4,0,0,0 };
            DWORD w = 0; WriteFile(h, hdr, sizeof(hdr), &w, NULL); CloseHandle(h);
        }
    }

    INT lzh = -1;
    PROBE_BEGIN("p26.sysutil.lz_open_read");
        if (!pLzOpen || !pLzRead) { _ret = P26_MISSING; }
        else {
            OFSTRUCT ofs;
            memset(&ofs, 0, sizeof(ofs));
            lzh = pLzOpen(lz_src, &ofs, 0 /* OF_READ */);
            char rbuf[20];
            memset(rbuf, 0, sizeof(rbuf));
            INT nr = (lzh >= 0) ? pLzRead(lzh, rbuf, 16) : -1;
            _ret = (lzh >= 0 && nr == 16) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nr=%d data=%s", nr, p26_ca(rbuf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.lz_seek");
        if (!pLzSeek || !pLzRead || lzh < 0) { _ret = P26_MISSING; }
        else {
            LONG pos = pLzSeek(lzh, 5, 0);
            char rbuf[8];
            memset(rbuf, 0, sizeof(rbuf));
            INT nr = pLzRead(lzh, rbuf, 4);
            _ret = (pos == 5 && nr == 4) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "pos=%ld data=%s", (long)pos, p26_ca(rbuf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.lz_copy");
        if (!pLzOpen || !pLzSeek || !pLzCopy || !pLzClose || lzh < 0) { _ret = P26_MISSING; }
        else {
            OFSTRUCT ofs2;
            memset(&ofs2, 0, sizeof(ofs2));
            pLzSeek(lzh, 0, 0);
            INT h2 = pLzOpen(lz_dst, &ofs2, 0x1001 /* OF_CREATE | OF_WRITE */);
            LONG nc = (h2 >= 0) ? pLzCopy(lzh, h2) : -1;
            if (h2 >= 0) pLzClose(h2);
            pLzClose(lzh);
            lzh = -1;
            _ret = (uint32_t)nc;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    if (lzh >= 0 && pLzClose) pLzClose(lzh);

    PROBE_BEGIN("p26.sysutil.lz_bad_handle");
        if (!pLzRead || !pLzSeek) { _ret = P26_MISSING; }
        else {
            char tmp[4];
            INT r1 = pLzRead(-1, tmp, 4);
            LONG r2 = pLzSeek(-1, 0, 0);
            _ret = (uint32_t)r1;
            snprintf(_extra, sizeof(_extra), "seek=%ld", (long)r2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.lz_expanded_name_plain");
        if (!pGetExp) { _ret = P26_MISSING; }
        else {
            WCHAR out[MAX_PATH];
            memset(out, 0, sizeof(out));
            INT rc = pGetExp(lz_src, out);
            const WCHAR *ext = wcsrchr(out, L'.');
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "ext=%s", p26_wa(ext));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.lz_expanded_name_szdd");
        if (!pGetExp) { _ret = P26_MISSING; }
        else {
            WCHAR out[MAX_PATH];
            memset(out, 0, sizeof(out));
            INT rc = pGetExp(lz_szdd, out);
            const WCHAR *ext = wcsrchr(out, L'.');
            _ret = (uint32_t)rc;
            snprintf(_extra, sizeof(_extra), "ext=%s", p26_wa(ext));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    DeleteFileW(lz_src);
    DeleteFileW(lz_dst);
    DeleteFileW(lz_szdd);

    /* --- imagehlp.dll --- */
    typedef PIMAGE_NT_HEADERS (WINAPI *fn_CheckSumMappedFile)(PVOID, DWORD, DWORD *, DWORD *);
    typedef PVOID (WINAPI *fn_ImageDirectoryEntryToData)(PVOID, BOOLEAN, USHORT, ULONG *);
    typedef PVOID (WINAPI *fn_ImageRvaToVa)(PIMAGE_NT_HEADERS, PVOID, ULONG, PIMAGE_SECTION_HEADER *);
    typedef BOOL  (WINAPI *fn_ImageEnumerateCertificates)(HANDLE, WORD, DWORD *, DWORD *, DWORD);

    fn_CheckSumMappedFile pChkSum = (fn_CheckSumMappedFile)gpa("imagehlp.dll", "CheckSumMappedFile");
    fn_ImageDirectoryEntryToData pDirData = (fn_ImageDirectoryEntryToData)gpa("imagehlp.dll", "ImageDirectoryEntryToData");
    fn_ImageRvaToVa pRvaToVa = (fn_ImageRvaToVa)gpa("imagehlp.dll", "ImageRvaToVa");
    fn_ImageEnumerateCertificates pEnumCerts = (fn_ImageEnumerateCertificates)gpa("imagehlp.dll", "ImageEnumerateCertificates");

    static BYTE synth_pe[0x400];
    p26_build_synth_pe(synth_pe, sizeof(synth_pe));

    PROBE_BEGIN("p26.sysutil.img_checksum_synth");
        if (!pChkSum) { _ret = P26_MISSING; }
        else {
            DWORD hsum = 0xDEADu, csum = 0;
            PIMAGE_NT_HEADERS nt = pChkSum(synth_pe, sizeof(synth_pe), &hsum, &csum);
            _ret = nt ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "hsum=0x%lx csum=0x%lx", (unsigned long)hsum, (unsigned long)csum);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.img_checksum_trunc");
        if (!pChkSum) { _ret = P26_MISSING; }
        else {
            BYTE tiny[16] = { 'M', 'Z' };
            DWORD hsum = 0, csum = 0;
            PIMAGE_NT_HEADERS nt = pChkSum(tiny, sizeof(tiny), &hsum, &csum);
            _ret = nt ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.img_dir_entry");
        if (!pDirData) { _ret = P26_MISSING; }
        else {
            ULONG sz = 0;
            PVOID p = pDirData(GetModuleHandleW(NULL), TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz);
            _ret = (p != NULL && sz > 0) ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.img_dir_entry_oob");
        if (!pDirData) { _ret = P26_MISSING; }
        else {
            ULONG sz = 0xDEADu;
            PVOID p = pDirData(GetModuleHandleW(NULL), TRUE, 99, &sz);
            _ret = p ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.img_rva_to_va");
        if (!pRvaToVa) { _ret = P26_MISSING; }
        else {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(synth_pe + 0x40);
            PVOID p_ok = pRvaToVa(nt, synth_pe, 0x1010u, NULL);
            PVOID p_bad = pRvaToVa(nt, synth_pe, 0x7FFF0000u, NULL);
            int off_ok = (p_ok == (PVOID)(synth_pe + 0x210));
            _ret = (off_ok && p_bad == NULL) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "off_ok=%d bad_null=%d", off_ok, p_bad == NULL ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.img_enum_certs");
        if (!pEnumCerts) { _ret = P26_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf == INVALID_HANDLE_VALUE) { _ret = 0xFFFFFFFFu; }
            else {
                DWORD cnt = 0xDEADu;
                BOOL ok = pEnumCerts(hf, 0xFFFFu /* CERT_SECTION_TYPE_ANY */, &cnt, NULL, 0);
                CloseHandle(hf);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%lu", (unsigned long)cnt);
                if (ok) SetLastError(GLE_SENTINEL);
            }
        }
    PROBE_END();

    /* --- dbgeng.dll --- */
    typedef HRESULT (WINAPI *fn_DebugCreate)(const GUID *, void **);
    fn_DebugCreate pDbgCreate = (fn_DebugCreate)gpa("dbgeng.dll", "DebugCreate");
    static const GUID iid_dbgcli = {0x27fe5639u, 0x8407u, 0x4f47u, {0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8}};

    void *dbgcli = NULL;
    PROBE_BEGIN("p26.sysutil.dbgeng_create");
        if (!pDbgCreate) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pDbgCreate(&iid_dbgcli, &dbgcli); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.dbgeng_outmask");
        if (!dbgcli) { _ret = P26_MISSING; }
        else {
            ULONG orig = 0, m2 = 0, m3 = 0;
            HRESULT h1 = P26_M(dbgcli, 35, HRESULT, (void *, ULONG *))(dbgcli, &orig);
            HRESULT h2 = (h1 == 0) ? P26_M(dbgcli, 36, HRESULT, (void *, ULONG))(dbgcli, 0x3Fu) : h1;
            HRESULT h3 = (h2 == 0) ? P26_M(dbgcli, 35, HRESULT, (void *, ULONG *))(dbgcli, &m2) : h2;
            if (h1 == 0) P26_M(dbgcli, 36, HRESULT, (void *, ULONG))(dbgcli, orig);
            if (h1 == 0) P26_M(dbgcli, 35, HRESULT, (void *, ULONG *))(dbgcli, &m3);
            _ret = (uint32_t)(h1 ? h1 : (h2 ? h2 : h3));
            snprintf(_extra, sizeof(_extra), "m2=0x%lx rest=%d", (unsigned long)m2, (m3 == orig) ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&dbgcli);

    PROBE_BEGIN("p26.sysutil.dbgeng_bad_iid");
        if (!pDbgCreate) { _ret = P26_MISSING; }
        else {
            void *bad = NULL;
            _ret = (uint32_t)pDbgCreate(&p26_guid_bogus, &bad);
            p26_rel(&bad);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- apphelp.dll --- */
    typedef LPCWSTR (WINAPI *fn_SdbTagToString)(WORD);
    typedef DWORD   (WINAPI *fn_SdbGetTagDataSize)(PVOID, DWORD);
    typedef BOOL    (WINAPI *fn_ApphelpCheckShellObject)(const GUID *, BOOL, ULONGLONG *);

    fn_SdbTagToString pTagStr = (fn_SdbTagToString)gpa("apphelp.dll", "SdbTagToString");
    fn_SdbGetTagDataSize pTagSz = (fn_SdbGetTagDataSize)gpa("apphelp.dll", "SdbGetTagDataSize");
    fn_ApphelpCheckShellObject pChkShell = (fn_ApphelpCheckShellObject)gpa("apphelp.dll", "ApphelpCheckShellObject");

    PROBE_BEGIN("p26.sysutil.apphelp_tag_db");
        if (!pTagStr) { _ret = P26_MISSING; }
        else {
            LPCWSTR s = pTagStr(0x7001u /* TAG_DATABASE */);
            _ret = s ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s=%s", p26_wa(s));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.apphelp_tag_name");
        if (!pTagStr) { _ret = P26_MISSING; }
        else {
            LPCWSTR s = pTagStr(0x6001u /* TAG_NAME */);
            _ret = s ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s=%s", p26_wa(s));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.apphelp_tag_invalid");
        if (!pTagStr) { _ret = P26_MISSING; }
        else {
            LPCWSTR s = pTagStr(0xFFFFu);
            _ret = s ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s=%s", p26_wa(s));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.apphelp_tag_datasize");
        if (!pTagSz) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pTagSz(NULL, 0); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.sysutil.apphelp_check_shell_obj");
        if (!pChkShell) { _ret = P26_MISSING; }
        else {
            ULONGLONG fl = 0xDEADu;
            BOOL ok = pChkShell(&p26_guid_bogus, FALSE, &fl);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "fl=0x%llx", (unsigned long long)fl);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 9. WinRT Core */

static DWORD WINAPI p26_winrt_thread(LPVOID param)
{
    (void)param;
    typedef HRESULT (WINAPI *fn_RoInit)(int);
    typedef void    (WINAPI *fn_RoUninit)(void);
    typedef HRESULT (WINAPI *fn_RoGetActFac)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_WinCreateStr)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_WinDupStr)(void *, void **);
    typedef HRESULT (WINAPI *fn_WinConcatStr)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_WinSubstr)(void *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_WinTrimStart)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_WinCmpOrd)(void *, void *, INT32 *);
    typedef HRESULT (WINAPI *fn_WinHasNull)(void *, BOOL *);
    typedef HRESULT (WINAPI *fn_WinDelStr)(void *);
    typedef UINT32  (WINAPI *fn_WinGetLen)(void *);
    typedef LPCWSTR (WINAPI *fn_WinGetRaw)(void *, UINT32 *);

    fn_RoInit       pRoInit  = (fn_RoInit)gpa("combase.dll", "RoInitialize");
    fn_RoUninit     pRoUnin  = (fn_RoUninit)gpa("combase.dll", "RoUninitialize");
    fn_RoGetActFac  pRoFac   = (fn_RoGetActFac)gpa("combase.dll", "RoGetActivationFactory");
    fn_WinCreateStr pWCreate = (fn_WinCreateStr)gpa("combase.dll", "WindowsCreateString");
    fn_WinDupStr    pWDup    = (fn_WinDupStr)gpa("combase.dll", "WindowsDuplicateString");
    fn_WinConcatStr pWConcat = (fn_WinConcatStr)gpa("combase.dll", "WindowsConcatString");
    fn_WinSubstr    pWSub    = (fn_WinSubstr)gpa("combase.dll", "WindowsSubstring");
    fn_WinTrimStart pWTrim   = (fn_WinTrimStart)gpa("combase.dll", "WindowsTrimStringStart");
    fn_WinCmpOrd    pWCmp    = (fn_WinCmpOrd)gpa("combase.dll", "WindowsCompareStringOrdinal");
    fn_WinHasNull   pWNull   = (fn_WinHasNull)gpa("combase.dll", "WindowsStringHasEmbeddedNull");
    fn_WinDelStr    pWDel    = (fn_WinDelStr)gpa("combase.dll", "WindowsDeleteString");
    fn_WinGetLen    pWLen    = (fn_WinGetLen)gpa("combase.dll", "WindowsGetStringLen");
    fn_WinGetRaw    pWRaw    = (fn_WinGetRaw)gpa("combase.dll", "WindowsGetStringRawBuffer");

    static const GUID iid_insp    = {0xaf86e2e0u, 0xb12du, 0x4c6au, {0x9c,0x5a,0xd7,0xaa,0x65,0x10,0x1e,0x90}};
    static const GUID iid_urifac  = {0x44a9796fu, 0x723eu, 0x4fdfu, {0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84}};
    static const GUID iid_pvstat  = {0x629bdbc8u, 0xd932u, 0x4ff4u, {0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58}};
    static const GUID iid_pv      = {0x4bd682ddu, 0x7554u, 0x40e9u, {0x9a,0x9b,0x82,0x65,0x4e,0xde,0x7e,0x62}};
    static const GUID iid_hnfac   = {0x458c23edu, 0x712fu, 0x4576u, {0xad,0xf1,0xc2,0x0b,0x2c,0x64,0x35,0x58}};
    static const GUID iid_langst  = {0xb23cd557u, 0x0865u, 0x46d4u, {0x89,0xb8,0xd5,0x9b,0xe8,0x99,0x0f,0x0d}};
    static const GUID iid_cbstat  = {0x320b7e22u, 0x3cb0u, 0x4cdfu, {0x86,0x63,0x1d,0x28,0x91,0x00,0x65,0xeb}};

    int ro_ok = 0;
    PROBE_BEGIN("p26.winrt.ro_init");
        if (!pRoInit) { _ret = P26_MISSING; }
        else {
            HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            if (hr == 0 || hr == 1) ro_ok = 1;
            _ret = (uint32_t)hr;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    void *h1 = NULL, *h2 = NULL, *hcat = NULL;
    PROBE_BEGIN("p26.winrt.hstr_create");
        if (!pWCreate || !pWLen || !pWRaw) { _ret = P26_MISSING; }
        else {
            HRESULT hr = pWCreate(L"Hello", 5, &h1);
            UINT32 len = (hr == 0) ? pWLen(h1) : 0;
            LPCWSTR raw = (hr == 0) ? pWRaw(h1, NULL) : NULL;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "len=%u s=%s", (unsigned)len, p26_wa(raw));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_dup");
        if (!pWDup || !pWLen || !h1) { _ret = P26_MISSING; }
        else {
            HRESULT hr = pWDup(h1, &h2);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "len=%u", (unsigned)(hr == 0 ? pWLen(h2) : 0));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_concat");
        if (!pWCreate || !pWConcat || !pWRaw || !pWDel || !h1) { _ret = P26_MISSING; }
        else {
            void *hw = NULL;
            pWCreate(L"World", 5, &hw);
            HRESULT hr = hw ? pWConcat(h1, hw, &hcat) : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "s=%s", hr == 0 ? p26_wa(pWRaw(hcat, NULL)) : "-");
            if (hw) pWDel(hw);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_substr");
        if (!pWSub || !pWRaw || !pWDel || !hcat) { _ret = P26_MISSING; }
        else {
            void *hsub = NULL;
            HRESULT hr = pWSub(hcat, 5, &hsub);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "s=%s", hr == 0 ? p26_wa(pWRaw(hsub, NULL)) : "-");
            if (hsub) pWDel(hsub);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_substr_oob");
        if (!pWSub || !hcat) { _ret = P26_MISSING; }
        else {
            void *hsub = NULL;
            HRESULT hr = pWSub(hcat, 99, &hsub);
            _ret = (uint32_t)hr;
            if (hsub && pWDel) pWDel(hsub);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_trim_start");
        if (!pWCreate || !pWTrim || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL, *ht = NULL, *ho = NULL;
            pWCreate(L"xxHello", 7, &hs);
            pWCreate(L"x", 1, &ht);
            HRESULT hr = (hs && ht) ? pWTrim(hs, ht, &ho) : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "s=%s", hr == 0 ? p26_wa(pWRaw(ho, NULL)) : "-");
            if (ho) pWDel(ho);
            if (ht) pWDel(ht);
            if (hs) pWDel(hs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_compare");
        if (!pWCreate || !pWCmp || !pWDel || !h1 || !h2) { _ret = P26_MISSING; }
        else {
            INT32 c1 = 99, c2 = 99;
            void *ha = NULL, *hb = NULL;
            pWCreate(L"abc", 3, &ha);
            pWCreate(L"abd", 3, &hb);
            HRESULT r1 = pWCmp(h1, h2, &c1);
            HRESULT r2 = (ha && hb) ? pWCmp(ha, hb, &c2) : (HRESULT)0x80004005u;
            _ret = (uint32_t)(r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "c1=%d c2_lt0=%d", (int)c1, c2 < 0 ? 1 : 0);
            if (ha) pWDel(ha);
            if (hb) pWDel(hb);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hstr_embedded_null");
        if (!pWCreate || !pWNull || !pWDel || !h1) { _ret = P26_MISSING; }
        else {
            WCHAR nulstr[3] = { L'a', 0, L'b' };
            void *hn = NULL;
            pWCreate(nulstr, 3, &hn);
            BOOL b1 = -1, b2 = -1;
            HRESULT r1 = hn ? pWNull(hn, &b1) : (HRESULT)0x80004005u;
            HRESULT r2 = pWNull(h1, &b2);
            _ret = (uint32_t)(r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "has=%d no=%d", b1 ? 1 : 0, b2 ? 1 : 0);
            if (hn) pWDel(hn);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (hcat && pWDel) pWDel(hcat);
    if (h2 && pWDel) pWDel(h2);
    if (h1 && pWDel) pWDel(h1);

    /* --- Windows.Foundation.Uri --- */
    void *ufac = NULL, *uri = NULL;
    PROBE_BEGIN("p26.winrt.uri_factory");
        if (!pRoFac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *cid = NULL;
            pWCreate(L"Windows.Foundation.Uri", 22, &cid);
            _ret = (uint32_t)pRoFac(cid, &iid_urifac, &ufac);
            if (cid) pWDel(cid);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.uri_create");
        if (!ufac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL;
            pWCreate(L"https://example.com:8443/path/to?k=v", 36, &hs);
            _ret = (uint32_t)P26_M(ufac, 6, HRESULT, (void *, void *, void **))(ufac, hs, &uri);
            if (hs) pWDel(hs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.uri_props");
        if (!uri || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hsch = NULL, *hhst = NULL, *hpth = NULL;
            INT32 port = -1;
            HRESULT r1 = P26_M(uri, 17, HRESULT, (void *, void **))(uri, &hsch);
            HRESULT r2 = P26_M(uri, 11, HRESULT, (void *, void **))(uri, &hhst);
            HRESULT r3 = P26_M(uri, 19, HRESULT, (void *, INT32 *))(uri, &port);
            HRESULT r4 = P26_M(uri, 13, HRESULT, (void *, void **))(uri, &hpth);
            _ret = (uint32_t)(r1 ? r1 : (r2 ? r2 : (r3 ? r3 : r4)));
            snprintf(_extra, sizeof(_extra), "%s://%s:%d%s",
                     hsch ? p26_wa(pWRaw(hsch, NULL)) : "-",
                     hhst ? p26_wa(pWRaw(hhst, NULL)) : "-",
                     (int)port,
                     hpth ? p26_wa(pWRaw(hpth, NULL)) : "-");
            if (hsch) pWDel(hsch);
            if (hhst) pWDel(hhst);
            if (hpth) pWDel(hpth);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.uri_invalid");
        if (!ufac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL, *ub = NULL;
            pWCreate(L"not a valid uri ://", 19, &hs);
            _ret = (uint32_t)P26_M(ufac, 6, HRESULT, (void *, void *, void **))(ufac, hs, &ub);
            p26_rel(&ub);
            if (hs) pWDel(hs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&uri);
    p26_rel(&ufac);

    /* --- Windows.Foundation.PropertyValue --- */
    void *pvfac = NULL;
    if (pRoFac && pWCreate && pWDel) {
        void *cid = NULL;
        pWCreate(L"Windows.Foundation.PropertyValue", 32, &cid);
        if (cid) { pRoFac(cid, &iid_pvstat, &pvfac); pWDel(cid); }
    }

    PROBE_BEGIN("p26.winrt.propval_int32");
        if (!pvfac) { _ret = P26_MISSING; }
        else {
            void *insp = NULL, *pv = NULL;
            INT32 val = -1;
            int ptype = -1;
            HRESULT hr = P26_M(pvfac, 10, HRESULT, (void *, INT32, void **))(pvfac, 42, &insp);
            if (hr == 0 && insp) hr = p26_qi(insp, &iid_pv, &pv);
            if (hr == 0 && pv) {
                P26_M(pv, 6, HRESULT, (void *, int *))(pv, &ptype);
                hr = P26_M(pv, 11, HRESULT, (void *, INT32 *))(pv, &val);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "t=%d v=%d", ptype, (int)val);
            p26_rel(&pv);
            p26_rel(&insp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.propval_string");
        if (!pvfac || !pWCreate || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL, *insp = NULL, *pv = NULL, *hout = NULL;
            int ptype = -1;
            pWCreate(L"p26str", 6, &hs);
            HRESULT hr = hs ? P26_M(pvfac, 18, HRESULT, (void *, void *, void **))(pvfac, hs, &insp) : (HRESULT)0x80004005u;
            if (hr == 0 && insp) hr = p26_qi(insp, &iid_pv, &pv);
            if (hr == 0 && pv) {
                P26_M(pv, 6, HRESULT, (void *, int *))(pv, &ptype);
                hr = P26_M(pv, 19, HRESULT, (void *, void **))(pv, &hout);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "t=%d s=%s", ptype, hout ? p26_wa(pWRaw(hout, NULL)) : "-");
            if (hout) pWDel(hout);
            if (hs) pWDel(hs);
            p26_rel(&pv);
            p26_rel(&insp);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&pvfac);

    /* --- Windows.Networking.HostName --- */
    void *hnfac = NULL, *hn = NULL;
    if (pRoFac && pWCreate && pWDel) {
        void *cid = NULL;
        pWCreate(L"Windows.Networking.HostName", 27, &cid);
        if (cid) { pRoFac(cid, &iid_hnfac, &hnfac); pWDel(cid); }
    }

    PROBE_BEGIN("p26.winrt.hostname_create");
        if (!hnfac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL;
            pWCreate(L"example.com", 11, &hs);
            _ret = (uint32_t)P26_M(hnfac, 6, HRESULT, (void *, void *, void **))(hnfac, hs, &hn);
            if (hs) pWDel(hs);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hostname_props");
        if (!hn || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hcan = NULL;
            int htype = -1;
            HRESULT r1 = P26_M(hn, 9, HRESULT, (void *, void **))(hn, &hcan);
            HRESULT r2 = P26_M(hn, 10, HRESULT, (void *, int *))(hn, &htype);
            _ret = (uint32_t)(r1 ? r1 : r2);
            snprintf(_extra, sizeof(_extra), "can=%s t=%d", hcan ? p26_wa(pWRaw(hcan, NULL)) : "-", htype);
            if (hcan) pWDel(hcan);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.hostname_ipv4");
        if (!hnfac || !pWCreate || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hs = NULL, *hn2 = NULL, *hcan = NULL;
            int htype = -1;
            pWCreate(L"127.0.0.1", 9, &hs);
            HRESULT hr = hs ? P26_M(hnfac, 6, HRESULT, (void *, void *, void **))(hnfac, hs, &hn2) : (HRESULT)0x80004005u;
            if (hr == 0 && hn2) {
                P26_M(hn2, 9, HRESULT, (void *, void **))(hn2, &hcan);
                P26_M(hn2, 10, HRESULT, (void *, int *))(hn2, &htype);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "can=%s t=%d", hcan ? p26_wa(pWRaw(hcan, NULL)) : "-", htype);
            if (hcan) pWDel(hcan);
            if (hs) pWDel(hs);
            p26_rel(&hn2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&hn);
    p26_rel(&hnfac);

    /* --- Windows.Globalization.Language --- */
    PROBE_BEGIN("p26.winrt.lang_wellformed");
        if (!pRoFac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *cid = NULL, *lstat = NULL, *hgood = NULL, *hbad = NULL;
            pWCreate(L"Windows.Globalization.Language", 30, &cid);
            HRESULT hr = cid ? pRoFac(cid, &iid_langst, &lstat) : (HRESULT)0x80004005u;
            BYTE ok1 = 2, ok2 = 2;
            if (hr == 0 && lstat) {
                pWCreate(L"en-US", 5, &hgood);
                pWCreate(L"not_a_lang_!!!", 14, &hbad);
                P26_M(lstat, 6, HRESULT, (void *, void *, BYTE *))(lstat, hgood, &ok1);
                P26_M(lstat, 6, HRESULT, (void *, void *, BYTE *))(lstat, hbad, &ok2);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "en=%u bad=%u", (unsigned)ok1, (unsigned)ok2);
            if (hgood) pWDel(hgood);
            if (hbad) pWDel(hbad);
            if (cid) pWDel(cid);
            p26_rel(&lstat);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- Windows.Security.Cryptography.CryptographicBuffer --- */
    void *cbfac = NULL;
    if (pRoFac && pWCreate && pWDel) {
        void *cid = NULL;
        pWCreate(L"Windows.Security.Cryptography.CryptographicBuffer", 49, &cid);
        if (cid) { pRoFac(cid, &iid_cbstat, &cbfac); pWDel(cid); }
    }

    PROBE_BEGIN("p26.winrt.crypto_b64_roundtrip");
        if (!cbfac || !pWCreate || !pWRaw || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hin = NULL, *ibuf = NULL, *hout = NULL;
            UINT32 blen = 0;
            pWCreate(L"SGVsbG8=", 8, &hin);
            HRESULT hr = hin ? P26_M(cbfac, 13, HRESULT, (void *, void *, void **))(cbfac, hin, &ibuf) : (HRESULT)0x80004005u;
            if (hr == 0 && ibuf) {
                P26_M(ibuf, 7, HRESULT, (void *, UINT32 *))(ibuf, &blen);
                hr = P26_M(cbfac, 14, HRESULT, (void *, void *, void **))(cbfac, ibuf, &hout);
            }
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "len=%u b64=%s", (unsigned)blen, hout ? p26_wa(pWRaw(hout, NULL)) : "-");
            if (hout) pWDel(hout);
            if (hin) pWDel(hin);
            p26_rel(&ibuf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.winrt.crypto_b64_invalid");
        if (!cbfac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *hin = NULL, *ibuf = NULL;
            pWCreate(L"!!!invalid!!!", 13, &hin);
            _ret = (uint32_t)P26_M(cbfac, 13, HRESULT, (void *, void *, void **))(cbfac, hin, &ibuf);
            if (hin) pWDel(hin);
            p26_rel(&ibuf);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    p26_rel(&cbfac);

    PROBE_BEGIN("p26.winrt.nonexistent_class");
        if (!pRoFac || !pWCreate || !pWDel) { _ret = P26_MISSING; }
        else {
            void *cid = NULL, *bad = NULL;
            pWCreate(L"Windows.P26.DoesNotExist", 24, &cid);
            _ret = (uint32_t)pRoFac(cid, &iid_insp, &bad);
            if (cid) pWDel(cid);
            p26_rel(&bad);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (ro_ok && pRoUnin) pRoUnin();
    return 0;
}

static void probe_pass26_winrt(void)
{
    HANDLE th = CreateThread(NULL, 0, p26_winrt_thread, NULL, 0, NULL);
    if (th) {
        WaitForSingleObject(th, 30000);
        CloseHandle(th);
    } else {
        p26_winrt_thread(NULL);
    }
}

/* ================================================================== 10. ucrtbase.dll */

typedef struct {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
} P26_TM;

typedef void (__cdecl *P26_IPH)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned int, uintptr_t);

static volatile int g_p26_iph_hits = 0;
static void __cdecl p26_noop_iph(const WCHAR *e, const WCHAR *f, const WCHAR *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
    g_p26_iph_hits++;
}

typedef int (__cdecl *P26_FN_VSNPRINTF_S)(uint64_t, char *, size_t, size_t, const char *, void *, va_list);

static int p26_call_vsnprintf_s(P26_FN_VSNPRINTF_S fn, char *buf, size_t bufsz, size_t maxcnt, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(0, buf, bufsz, maxcnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static uint64_t p26_d2u(double d)
{
    uint64_t u = 0;
    memcpy(&u, &d, 8);
    return u;
}

static int p26_isnan(double d)
{
    uint64_t u = p26_d2u(d);
    return ((u >> 52) & 0x7FFu) == 0x7FFu && (u & 0xFFFFFFFFFFFFFULL) != 0;
}

static int p26_isinf(double d)
{
    uint64_t u = p26_d2u(d);
    return ((u >> 52) & 0x7FFu) == 0x7FFu && (u & 0xFFFFFFFFFFFFFULL) == 0;
}

static int p26_signbit(double d)
{
    return (int)(p26_d2u(d) >> 63);
}

static void probe_pass26_crt(void)
{
    typedef void  *(__cdecl *fn_create_locale)(int, const char *);
    typedef void   (__cdecl *fn_free_locale)(void *);
    typedef double (__cdecl *fn_strtod_l)(const char *, char **, void *);
    typedef int   *(__cdecl *fn_errno)(void);
    typedef int    (__cdecl *fn_fegetround)(void);
    typedef int    (__cdecl *fn_fesetround)(int);
    typedef double (__cdecl *fn_d1)(double);
    typedef double (__cdecl *fn_d2)(double, double);
    typedef double (__cdecl *fn_d3)(double, double, double);
    typedef double (__cdecl *fn_remquo)(double, double, int *);
    typedef double (__cdecl *fn_nan)(const char *);
    typedef P26_IPH (__cdecl *fn_set_tl_iph)(P26_IPH);
    typedef size_t (__cdecl *fn_strftime)(char *, size_t, const char *, const P26_TM *);
    typedef int64_t (__cdecl *fn_mkgmtime64)(P26_TM *);

    fn_create_locale pCreateLoc = (fn_create_locale)gpa("ucrtbase.dll", "_create_locale");
    fn_free_locale   pFreeLoc   = (fn_free_locale)gpa("ucrtbase.dll", "_free_locale");
    fn_strtod_l      pStrtodL   = (fn_strtod_l)gpa("ucrtbase.dll", "_strtod_l");
    fn_errno         pErrno     = (fn_errno)gpa("ucrtbase.dll", "_errno");
    fn_fegetround    pFeGet     = (fn_fegetround)gpa("ucrtbase.dll", "fegetround");
    fn_fesetround    pFeSet     = (fn_fesetround)gpa("ucrtbase.dll", "fesetround");
    fn_d1            pNearbyint = (fn_d1)gpa("ucrtbase.dll", "nearbyint");
    fn_d1            pRint      = (fn_d1)gpa("ucrtbase.dll", "rint");
    fn_d3            pFma       = (fn_d3)gpa("ucrtbase.dll", "fma");
    fn_remquo        pRemquo    = (fn_remquo)gpa("ucrtbase.dll", "remquo");
    fn_d1            pLgamma    = (fn_d1)gpa("ucrtbase.dll", "lgamma");
    fn_d2            pNextafter = (fn_d2)gpa("ucrtbase.dll", "nextafter");
    fn_d2            pCopysign  = (fn_d2)gpa("ucrtbase.dll", "copysign");
    fn_nan           pNan       = (fn_nan)gpa("ucrtbase.dll", "nan");
    P26_FN_VSNPRINTF_S pVsnS    = (P26_FN_VSNPRINTF_S)gpa("ucrtbase.dll", "__stdio_common_vsnprintf_s");
    fn_set_tl_iph    pSetIph    = (fn_set_tl_iph)gpa("ucrtbase.dll", "_set_thread_local_invalid_parameter_handler");
    fn_strftime      pStrftime  = (fn_strftime)gpa("ucrtbase.dll", "strftime");
    fn_mkgmtime64    pMkgmtime  = (fn_mkgmtime64)gpa("ucrtbase.dll", "_mkgmtime64");

    void *loc_c = NULL;

    PROBE_BEGIN("p26.crt.locale_c");
        if (!pCreateLoc) { _ret = P26_MISSING; }
        else { loc_c = pCreateLoc(0 /* LC_ALL */, "C"); _ret = loc_c ? 1u : 0u; }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.locale_enus");
        if (!pCreateLoc || !pFreeLoc) { _ret = P26_MISSING; }
        else {
            void *l = pCreateLoc(0, "en-US");
            _ret = l ? 1u : 0u;
            if (l) pFreeLoc(l);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.locale_invalid");
        if (!pCreateLoc) { _ret = P26_MISSING; }
        else {
            void *l = pCreateLoc(0, "invalid_locale_xyz");
            _ret = l ? 1u : 0u;
            if (l && pFreeLoc) pFreeLoc(l);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.strtod_basic_hex");
        if (!pStrtodL || !loc_c) { _ret = P26_MISSING; }
        else {
            char *e1 = NULL, *e2 = NULL;
            double d1 = pStrtodL("1.5", &e1, loc_c);
            double d2 = pStrtodL("0x1.8p+1", &e2, loc_c);
            _ret = (d1 == 1.5 && d2 == 3.0 && *e1 == 0 && *e2 == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "d1=%.1f d2=%.1f", d1, d2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.strtod_inf_nan");
        if (!pStrtodL || !loc_c) { _ret = P26_MISSING; }
        else {
            char *e1 = NULL, *e2 = NULL;
            double di = pStrtodL("inf", &e1, loc_c);
            double dn = pStrtodL("nan", &e2, loc_c);
            _ret = (p26_isinf(di) && !p26_signbit(di) && p26_isnan(dn)) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "inf=%d nan=%d", p26_isinf(di), p26_isnan(dn));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.strtod_overflow");
        if (!pStrtodL || !pErrno || !loc_c) { _ret = P26_MISSING; }
        else {
            *pErrno() = 0;
            char *e = NULL;
            double d = pStrtodL("1e500", &e, loc_c);
            int er = *pErrno();
            _ret = (p26_isinf(d) && er == 34 /* ERANGE */) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "inf=%d errno=%d", p26_isinf(d), er);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (loc_c && pFreeLoc) pFreeLoc(loc_c);

    /* --- fenv rounding (ALWAYS restore FE_TONEAREST = 0) --- */
    PROBE_BEGIN("p26.crt.fegetround_default");
        if (!pFeGet) { _ret = P26_MISSING; }
        else { _ret = (uint32_t)pFeGet(); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.fesetround_upward");
        if (!pFeSet || !pFeGet || !pNearbyint) { _ret = P26_MISSING; }
        else {
            int s = pFeSet(0x200 /* FE_UPWARD */);
            int g = pFeGet();
            double v1 = pNearbyint(2.1);
            double v2 = pNearbyint(-2.1);
            pFeSet(0 /* FE_TONEAREST */);
            _ret = (s == 0 && g == 0x200 && v1 == 3.0 && v2 == -2.0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "g=0x%x v1=%.0f v2=%.0f", g, v1, v2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.fesetround_downward");
        if (!pFeSet || !pFeGet || !pNearbyint) { _ret = P26_MISSING; }
        else {
            int s = pFeSet(0x100 /* FE_DOWNWARD */);
            int g = pFeGet();
            double v1 = pNearbyint(2.9);
            double v2 = pNearbyint(-2.1);
            pFeSet(0);
            _ret = (s == 0 && g == 0x100 && v1 == 2.0 && v2 == -3.0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "g=0x%x v1=%.0f v2=%.0f", g, v1, v2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.fesetround_towardzero");
        if (!pFeSet || !pFeGet || !pRint) { _ret = P26_MISSING; }
        else {
            int s = pFeSet(0x300 /* FE_TOWARDZERO */);
            int g = pFeGet();
            double v1 = pRint(2.9);
            double v2 = pRint(-2.9);
            pFeSet(0);
            _ret = (s == 0 && g == 0x300 && v1 == 2.0 && v2 == -2.0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "g=0x%x v1=%.0f v2=%.0f", g, v1, v2);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.fesetround_invalid");
        if (!pFeSet || !pFeGet) { _ret = P26_MISSING; }
        else {
            int s = pFeSet(0x9999);
            int g = pFeGet();
            pFeSet(0);
            _ret = (s != 0 && g == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s=%d g=0x%x", s, g);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    if (pFeSet) pFeSet(0);

    /* --- IEEE-754 libm --- */
    PROBE_BEGIN("p26.crt.fma");
        if (!pFma) { _ret = P26_MISSING; }
        else {
            /* (1 + 2^-52)*(1 + 3*2^-52) - 1 = 2^-50 + 3*2^-104: fused rounds up (+0.75 ULP), unfused drops 3*2^-104 */
            uint64_t ua = 0x3FF0000000000001ULL, ub = 0x3FF0000000000003ULL;
            double a = 0.0, b = 0.0;
            memcpy(&a, &ua, 8);
            memcpy(&b, &ub, 8);
            double r = pFma(a, b, -1.0);
            double r2 = pFma(3.0, 4.0, 5.0);
            int fused = (p26_d2u(r) == 0x3CD0000000000001ULL);
            _ret = (r2 == 17.0 && fused) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "r2=%.0f fused=%d", r2, fused);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.remquo");
        if (!pRemquo) { _ret = P26_MISSING; }
        else {
            int q = 0;
            double r = pRemquo(10.5, 3.0, &q);
            _ret = (r == -1.5 && (q & 7) == 4) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "r=%.1f q=%d", r, q);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.lgamma_5");
        if (!pLgamma) { _ret = P26_MISSING; }
        else {
            /* lgamma(5.0) = ln(4!) = ln(24) ~= 3.1780538303479458 */
            double r = pLgamma(5.0);
            double diff = r - 3.1780538303479458;
            if (diff < 0) diff = -diff;
            _ret = (diff < 1e-12) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "r=%.6f", r);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.lgamma_poles");
        if (!pLgamma) { _ret = P26_MISSING; }
        else {
            double r0 = pLgamma(0.0);
            double rm1 = pLgamma(-1.0);
            _ret = (p26_isinf(r0) && !p26_signbit(r0) && p26_isinf(rm1) && !p26_signbit(rm1)) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "inf0=%d infm1=%d", p26_isinf(r0), p26_isinf(rm1));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.nextafter");
        if (!pNextafter) { _ret = P26_MISSING; }
        else {
            double up = pNextafter(1.0, 2.0);
            double dn = pNextafter(0.0, -1.0);
            uint64_t u_up = p26_d2u(up), u_dn = p26_d2u(dn);
            _ret = (u_up == 0x3FF0000000000001ULL && u_dn == 0x8000000000000001ULL) ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.copysign");
        if (!pCopysign) { _ret = P26_MISSING; }
        else {
            double a = pCopysign(3.5, -1.0);
            double b = pCopysign(-0.0, 1.0);
            _ret = (a == -3.5 && p26_d2u(b) == 0ULL) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "s1=%d s2=%d", p26_signbit(a), p26_signbit(b));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.nan");
        if (!pNan) { _ret = P26_MISSING; }
        else {
            double d = pNan("");
            _ret = p26_isnan(d) ? 1u : 0u;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- __stdio_common_vsnprintf_s (_TRUNCATE vs small-buffer error) --- */
    PROBE_BEGIN("p26.crt.vsnprintf_s_truncate");
        if (!pVsnS) { _ret = P26_MISSING; }
        else {
            char buf[6];
            memset(buf, 'X', sizeof(buf));
            int rc = p26_call_vsnprintf_s(pVsnS, buf, sizeof(buf), (size_t)-1 /* _TRUNCATE */, "%s", "hello_world");
            _ret = (rc == -1 && strcmp(buf, "hello") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rc=%d buf=%s", rc, p26_ca(buf));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.vsnprintf_s_smallbuf_err");
        if (!pVsnS || !pSetIph || !pErrno) { _ret = P26_MISSING; }
        else {
            char buf[4];
            memset(buf, 'X', sizeof(buf));
            g_p26_iph_hits = 0;
            *pErrno() = 0;
            P26_IPH prev = pSetIph(p26_noop_iph);
            int rc = p26_call_vsnprintf_s(pVsnS, buf, sizeof(buf), 10, "%s", "hello_world");
            pSetIph(prev);
            int er = *pErrno();
            _ret = (rc == -1 && buf[0] == 0 && g_p26_iph_hits > 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rc=%d er=%d iph=%d", rc, er, g_p26_iph_hits);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- strftime & _mkgmtime64 --- */
    PROBE_BEGIN("p26.crt.mkgmtime_epoch");
        if (!pMkgmtime) { _ret = P26_MISSING; }
        else {
            P26_TM t;
            memset(&t, 0, sizeof(t));
            t.tm_year = 70; t.tm_mon = 0; t.tm_mday = 1;
            int64_t ts = pMkgmtime(&t);
            _ret = (ts == 0 && t.tm_wday == 4 && t.tm_yday == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ts=%lld wday=%d", (long long)ts, t.tm_wday);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.mkgmtime_leap2000");
        if (!pMkgmtime) { _ret = P26_MISSING; }
        else {
            P26_TM t;
            memset(&t, 0, sizeof(t));
            t.tm_year = 100; t.tm_mon = 1; t.tm_mday = 29;
            int64_t ts = pMkgmtime(&t);
            _ret = (ts == 951782400LL && t.tm_wday == 2 && t.tm_yday == 59) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ts=%lld wday=%d yday=%d", (long long)ts, t.tm_wday, t.tm_yday);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.mkgmtime_pre1970");
        if (!pMkgmtime) { _ret = P26_MISSING; }
        else {
            P26_TM t;
            memset(&t, 0, sizeof(t));
            t.tm_year = 69; t.tm_mon = 11; t.tm_mday = 31; t.tm_hour = 23; t.tm_min = 59; t.tm_sec = 59;
            int64_t ts = pMkgmtime(&t);
            _ret = (ts == -1LL) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ts=%lld", (long long)ts);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p26.crt.strftime_iso");
        if (!pStrftime) { _ret = P26_MISSING; }
        else {
            P26_TM t;
            memset(&t, 0, sizeof(t));
            t.tm_year = 100; t.tm_mon = 1; t.tm_mday = 29; t.tm_hour = 12; t.tm_min = 34; t.tm_sec = 56;
            t.tm_wday = 2; t.tm_yday = 59;
            char s[32];
            memset(s, 0, sizeof(s));
            size_t n = pStrftime(s, sizeof(s), "%Y-%m-%dT%H:%M:%SZ", &t);
            _ret = (n == 20 && strcmp(s, "2000-02-29T12:34:56Z") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "n=%zu s=%s", n, p26_ca(s));
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

static void probe_pass26_all(void)
{
    probe_pass26_ldap();
    probe_pass26_ktm();
    probe_pass26_ntdeep();
    probe_pass26_advdeep();
    probe_pass26_sec();
    probe_pass26_netmpr();
    probe_pass26_taskschd();
    probe_pass26_sysutil();
    probe_pass26_winrt();
    probe_pass26_crt();
}

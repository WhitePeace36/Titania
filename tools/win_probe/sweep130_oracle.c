/*
 * sweep130_oracle.c - Sweep 130 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (85 probes)
 *
 *   Part A (S130-RP-01..03): 3 mandatory follow-up re-probes
 *     RP-01: RtlSetCurrentDirectory_U empty UNICODE_STRING (Length==0) exact NTSTATUS
 *     RP-02: VariantCopyInd crash-free re-probe (valid byref, bad vt, double-indirection, self-copy)
 *     RP-03: CryptDecodeObjectEx / CryptEncodeObjectEx crash-free re-probe (int struct ID <= 0xFFFF)
 *
 *   Part B (S130-WO-01..82): 82 brand-new weird/lenient & real-OSS Win11 26100 probes across 6 groups:
 *     Grp 2 (WO-01..14): NT / Kernel32 Memory, Sections, Heaps, Atoms, Handles, Sync, IOCP
 *     Grp 3 (WO-15..28): Files, Timestamps, Sharing, Attributes, Volumes, INI, Env
 *     Grp 4 (WO-29..40): Registry, Security, SIDs, SDs, EventLog, Services, Tokens
 *     Grp 5 (WO-41..54): User32 / Windowing / Messaging / Focus / HitTest / Clipboard / DrawText
 *     Grp 6 (WO-55..68): GDI / GDI+ / WIC / DirectWrite / Imaging
 *     Grp 7 (WO-69..82): COM / OLE / Shell / Shlwapi / Winsock / WinHTTP / Crypto / CRT / RTL
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <malloc.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <wincrypt.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "uuid.lib")
#endif

#define S130_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S130_SENT || e == SEED) { strcpy(b, "kept"); return b; }
    snprintf(b, 16, "%lu", (unsigned long)e);
    return b;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void w2a(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static int write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static LRESULT CALLBACK s130_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static ATOM s130_reg_class(const WCHAR *cls, int cls_extra, int wnd_extra)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = s130_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    wc.cbClsExtra = cls_extra;
    wc.cbWndExtra = wnd_extra;
    return RegisterClassW(&wc);
}

/* ============================================================================
 * GROUP 1: Mandatory Follow-Up Re-Probes (S130-RP-01..03)
 * ============================================================================ */

static void grp_s130_reprobes(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* S130-RP-01: RtlSetCurrentDirectory_U with empty UNICODE_STRING (Length == 0) */
    if (CASE("S130-RP-01.nt_rtl_set_current_dir_u_empty_ustr")) {
        typedef NTS (NTAPI *fn_rscd)(const UStr *);
        fn_rscd p_rscd = (fn_rscd)GET(g_nt, "RtlSetCurrentDirectory_U");
        WCHAR saved[MAX_PATH], cur_after[MAX_PATH], empty_buf[2] = { 0, 0 };
        WCHAR nonexist[MAX_PATH];
        UStr u_emp_buf, u_emp_nul, u_nonex, u_saved;
        NTS s_emp_buf = -1, s_emp_nul = -1, s_nul = -1, s_nonex = -1, s_ok = -1;
        DWORD exc_nul = 0;
        int kept = 0;

        saved[0] = 0;
        GetCurrentDirectoryW(MAX_PATH, saved);
        path_in(nonexist, L"s130_no_such_dir_xyz");

        u_emp_buf.Length = 0; u_emp_buf.MaximumLength = sizeof empty_buf; u_emp_buf.Buffer = empty_buf;
        u_emp_nul.Length = 0; u_emp_nul.MaximumLength = 0; u_emp_nul.Buffer = NULL;
        u_nonex.Length = (USHORT)(wcslen(nonexist) * sizeof(WCHAR));
        u_nonex.MaximumLength = (USHORT)(u_nonex.Length + sizeof(WCHAR));
        u_nonex.Buffer = nonexist;
        u_saved.Length = (USHORT)(wcslen(saved) * sizeof(WCHAR));
        u_saved.MaximumLength = (USHORT)(u_saved.Length + sizeof(WCHAR));
        u_saved.Buffer = saved;

        if (p_rscd) {
            s_emp_buf = p_rscd(&u_emp_buf);
            s_emp_nul = p_rscd(&u_emp_nul);
            g_exc = 0;
            TRY { s_nul = p_rscd(NULL); } CATCH
            exc_nul = g_exc; g_exc = 0;
            s_nonex = p_rscd(&u_nonex);
            s_ok = p_rscd(&u_saved);
        }
        cur_after[0] = 0;
        GetCurrentDirectoryW(MAX_PATH, cur_after);
        kept = (_wcsicmp(saved, cur_after) == 0);

        g_ret = 1; g_err = 0;
        ROW("ebuf=%08lX enul=%08lX nul=%08lX/%08lX nonex=%08lX ok=%08lX kept=%d",
            (unsigned long)s_emp_buf, (unsigned long)s_emp_nul,
            (unsigned long)s_nul, (unsigned long)exc_nul,
            (unsigned long)s_nonex, (unsigned long)s_ok, kept);
    }

    /* S130-RP-02: VariantCopyInd crash-free re-probe (valid byrefs, bad vt, double-indirection, self-copy) */
    if (CASE("S130-RP-02.oleaut_variant_copyind_valid_byref_and_badvt")) {
        VARIANT v, dst, src, inner;
        HRESULT h_clr, h_cpb, h_ind_i4, h_ind_bs, h_ind_bs0, h_ind_vv1, h_ind_vv2, h_self_cp, h_self_ind;
        VARTYPE vt_clr, vt_cpb, vt_i4, vt_bs, vt_bs0, vt_vv1, vt_vv2;
        LONG val = 55, val_out = 0, vv1_out = 0;
        BSTR bs = SysAllocString(L"s130");
        BSTR bs_null = NULL;
        int bs_ok = 0, self_cp_ok = 0, self_ind_ok = 0;

        VariantInit(&v); V_VT(&v) = 0x1234;
        h_clr = VariantClear(&v);
        vt_clr = V_VT(&v);

        VariantInit(&dst); V_VT(&dst) = VT_I4; V_I4(&dst) = 77;
        VariantInit(&src); V_VT(&src) = 0x1234;
        h_cpb = VariantCopy(&dst, &src);
        vt_cpb = V_VT(&dst);
        VariantClear(&dst);

        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_I4; V_I4REF(&src) = &val;
        VariantInit(&dst);
        h_ind_i4 = VariantCopyInd(&dst, &src);
        vt_i4 = V_VT(&dst); val_out = (vt_i4 == VT_I4) ? V_I4(&dst) : -1;
        VariantClear(&dst);

        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_BSTR; V_BSTRREF(&src) = &bs;
        VariantInit(&dst);
        h_ind_bs = VariantCopyInd(&dst, &src);
        vt_bs = V_VT(&dst);
        bs_ok = (vt_bs == VT_BSTR && V_BSTR(&dst) && wcscmp(V_BSTR(&dst), L"s130") == 0);
        VariantClear(&dst);

        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_BSTR; V_BSTRREF(&src) = &bs_null;
        VariantInit(&dst);
        h_ind_bs0 = VariantCopyInd(&dst, &src);
        vt_bs0 = V_VT(&dst);
        VariantClear(&dst);

        /* Single indirection: VT_BYREF|VT_VARIANT -> VT_I4 */
        VariantInit(&inner); V_VT(&inner) = VT_I4; V_I4(&inner) = 88;
        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&src) = &inner;
        VariantInit(&dst);
        h_ind_vv1 = VariantCopyInd(&dst, &src);
        vt_vv1 = V_VT(&dst); vv1_out = (vt_vv1 == VT_I4) ? V_I4(&dst) : -1;
        VariantClear(&dst);

        /* Double indirection: VT_BYREF|VT_VARIANT -> VT_BYREF|VT_I4 */
        VariantInit(&inner); V_VT(&inner) = VT_BYREF | VT_I4; V_I4REF(&inner) = &val;
        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&src) = &inner;
        VariantInit(&dst);
        h_ind_vv2 = VariantCopyInd(&dst, &src);
        vt_vv2 = V_VT(&dst);
        VariantClear(&dst);

        /* Self-copy VariantCopy and VariantCopyInd */
        VariantInit(&v); V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"hello");
        h_self_cp = VariantCopy(&v, &v);
        self_cp_ok = (V_VT(&v) == VT_BSTR && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"hello") == 0);
        VariantClear(&v);

        VariantInit(&v); V_VT(&v) = VT_BYREF | VT_I4; V_I4REF(&v) = &val;
        h_self_ind = VariantCopyInd(&v, &v);
        self_ind_ok = (V_VT(&v) == VT_I4 && V_I4(&v) == 55);
        VariantClear(&v);

        if (bs) SysFreeString(bs);

        g_ret = 1; g_err = 0;
        ROW("clr=%08lX:%04X cpb=%08lX:%04X i4=%08lX:%04X:%ld bs=%08lX:%04X:%d bs0=%08lX:%04X vv1=%08lX:%04X:%ld vv2=%08lX:%04X scp=%08lX:%d sind=%08lX:%d",
            (unsigned long)h_clr, (unsigned)vt_clr, (unsigned long)h_cpb, (unsigned)vt_cpb,
            (unsigned long)h_ind_i4, (unsigned)vt_i4, (long)val_out,
            (unsigned long)h_ind_bs, (unsigned)vt_bs, bs_ok,
            (unsigned long)h_ind_bs0, (unsigned)vt_bs0,
            (unsigned long)h_ind_vv1, (unsigned)vt_vv1, (long)vv1_out,
            (unsigned long)h_ind_vv2, (unsigned)vt_vv2,
            (unsigned long)h_self_cp, self_cp_ok,
            (unsigned long)h_self_ind, self_ind_ok);
    }

    /* S130-RP-03: CryptDecodeObjectEx / CryptEncodeObjectEx crash-free re-probe (int struct ID <= 0xFFFF) */
    if (CASE("S130-RP-03.crypt32_decode_encode_int_struct_id_and_trunc")) {
        const BYTE trunc_der[2] = { 0x02, 0x0A }; /* INTEGER claiming 10 bytes, 0 present */
        const BYTE ok_der[3]    = { 0x02, 0x01, 0x2A }; /* INTEGER 42 */
        void *pv = NULL;
        DWORD cb = 0, e_tr, e_unk, e_enc0, e_eunk, e_enul = 0, exc_en = 0;
        int r_tr, r_unk, r_enc0, r_eunk, r_enul = -1, r_rt = 0, r_int = 0;
        LONG dec_int = -1;
        CERT_NAME_VALUE nv;
        BYTE *enc = NULL;
        DWORD cb_enc = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        SetLastError(S130_SENT);
        r_tr = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, trunc_der, 2, CRYPT_DECODE_ALLOC_FLAG, NULL, &pv, &cb) ? 1 : 0;
        e_tr = GetLastError();
        if (pv) { LocalFree(pv); pv = NULL; }

        cb = 0;
        SetLastError(S130_SENT);
        r_unk = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)(ULONG_PTR)65000u, ok_der, 3, 0, NULL, NULL, &cb) ? 1 : 0;
        e_unk = GetLastError();

        cb = 0;
        SetLastError(S130_SENT);
        r_enc0 = CryptDecodeObjectEx(0, X509_INTEGER, ok_der, 3, 0, NULL, NULL, &cb) ? 1 : 0;
        e_enc0 = GetLastError();

        cb = 0;
        SetLastError(S130_SENT);
        r_eunk = CryptEncodeObjectEx(X509_ASN_ENCODING, (LPCSTR)(ULONG_PTR)65000u, &dec_int, 0, NULL, NULL, &cb) ? 1 : 0;
        e_eunk = GetLastError();

        g_exc = 0;
        TRY {
            cb = 0; pv = NULL;
            SetLastError(S130_SENT);
            r_enul = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, NULL, CRYPT_ENCODE_ALLOC_FLAG, NULL, &pv, &cb) ? 1 : 0;
            e_enul = GetLastError();
            if (pv) { LocalFree(pv); pv = NULL; }
        } CATCH
        exc_en = g_exc; g_exc = 0;

        cb = sizeof dec_int;
        if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, ok_der, 3, 0, NULL, &dec_int, &cb))
            r_int = (dec_int == 42);

        memset(&nv, 0, sizeof nv);
        nv.dwValueType = CERT_RDN_PRINTABLE_STRING;
        nv.Value.pbData = (BYTE *)"S130";
        nv.Value.cbData = 4;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME_VALUE, &nv, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &cb_enc) && enc) {
            CERT_NAME_VALUE *dec = NULL;
            DWORD cb_dec = 0;
            if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_NAME_VALUE, enc, cb_enc, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &cb_dec) && dec) {
                r_rt = (dec->dwValueType == CERT_RDN_PRINTABLE_STRING && dec->Value.cbData == 4 && memcmp(dec->Value.pbData, "S130", 4) == 0);
                LocalFree(dec);
            }
            LocalFree(enc);
        }

        g_ret = 1; g_err = 0;
        ROW("tr=%d/%s unk=%d/%s e0=%d/%s eunk=%d/%s enul=%d/%s/%08lX int=%d rt=%d",
            r_tr, fe(e_tr, b1), r_unk, fe(e_unk, b2), r_enc0, fe(e_enc0, b3),
            r_eunk, fe(e_eunk, b4), r_enul, fe(e_enul, b5), (unsigned long)exc_en, r_int, r_rt);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 2: NT / Kernel32 Memory, Sections, Heaps, Atoms, Handles, Sync (WO-01..14)
 * ============================================================================ */

static void grp_s130_mem_sync(int arg)
{
    (void)arg;

    /* S130-WO-01: GlobalAlloc/Lock/Unlock/Flags/Size/Handle/ReAlloc (FIXED vs MOVEABLE, size 0, discard) */
    if (CASE("S130-WO-01.k32_global_alloc_fixed_vs_moveable_flags_lock")) {
        HGLOBAL hf, hm, h0, hmod, hdis;
        void *pf, *pm1, *pm2, *p0;
        UINT ff, fm0, fm1, fm2, f0, fdis;
        SIZE_T sf, sm, s0, sdis;
        BOOL u_unlk, u1, u2;
        DWORD e_u0, e_u2;
        char b1[16], b2[16];

        hf = GlobalAlloc(GMEM_FIXED | GMEM_ZEROINIT, 32);
        ff = GlobalFlags(hf);
        sf = GlobalSize(hf);
        pf = GlobalLock(hf);
        SetLastError(S130_SENT); u_unlk = GlobalUnlock(hf); e_u0 = GetLastError();

        hm = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 32);
        fm0 = GlobalFlags(hm);
        sm = GlobalSize(hm);
        pm1 = GlobalLock(hm);
        fm1 = GlobalFlags(hm);
        pm2 = GlobalLock(hm);
        fm2 = GlobalFlags(hm);
        u1 = GlobalUnlock(hm);
        SetLastError(S130_SENT); u2 = GlobalUnlock(hm); e_u2 = GetLastError();

        h0 = GlobalAlloc(GMEM_MOVEABLE, 0);
        f0 = GlobalFlags(h0);
        s0 = GlobalSize(h0);
        p0 = GlobalLock(h0);

        hmod = GlobalReAlloc(hm, 0, GMEM_MOVEABLE | GMEM_MODIFY);
        hdis = GlobalReAlloc(hm, 0, GMEM_MOVEABLE);
        fdis = GlobalFlags(hdis);
        sdis = GlobalSize(hdis);

        GlobalFree(hf);
        GlobalFree(hdis ? hdis : hm);
        GlobalFree(h0);

        g_ret = 1; g_err = 0;
        ROW("fix=%X:%u:%d:%d/%s mov=%X:%X:%X:%u:%d:%d:%d/%s z=%d:%X:%u:%d mod=%d dis=%d:%X:%u",
            ff, (unsigned)(sf >= 32), pf == (void *)hf, u_unlk ? 1 : 0, fe(e_u0, b1),
            fm0, fm1, fm2, (unsigned)(sm >= 32), pm1 != NULL && pm1 == pm2,
            u1 ? 1 : 0, u2 ? 1 : 0, fe(e_u2, b2),
            h0 != NULL, f0, (unsigned)s0, p0 != NULL,
            hmod == hm, hdis == hm, fdis, (unsigned)sdis);
    }

    /* S130-WO-02: LocalAlloc/Lock/Unlock/Flags/Size/Handle/ReAlloc (LMEM_FIXED vs LMEM_MOVEABLE, discard) */
    if (CASE("S130-WO-02.k32_local_alloc_flags_lock_discard_realloc")) {
        HLOCAL hf, hm, h0, hr, hdis;
        void *pf, *pm;
        UINT ff, fm0, fm1, f0, fdis;
        SIZE_T sf, sm, sr, s0, sdis;
        BOOL u_fixed, u_mov, u_extra;
        DWORD e_ex;
        int z_grow = 0;
        char b1[16];

        hf = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 16);
        ff = LocalFlags(hf);
        sf = LocalSize(hf);
        pf = LocalLock(hf);
        u_fixed = LocalUnlock(hf);

        hm = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 16);
        fm0 = LocalFlags(hm);
        sm = LocalSize(hm);
        pm = LocalLock(hm);
        if (pm) memset(pm, 0xAA, 16);
        fm1 = LocalFlags(hm);
        u_mov = LocalUnlock(hm);
        SetLastError(S130_SENT); u_extra = LocalUnlock(hm); e_ex = GetLastError();

        hr = LocalReAlloc(hm, 64, LMEM_MOVEABLE | LMEM_ZEROINIT);
        sr = hr ? LocalSize(hr) : 0;
        if (hr) {
            BYTE *p = (BYTE *)LocalLock(hr);
            if (p) {
                z_grow = (p[0] == 0xAA && p[15] == 0xAA && p[16] == 0 && p[63] == 0);
                LocalUnlock(hr);
            }
        }
        hdis = LocalReAlloc(hr ? hr : hm, 0, LMEM_MOVEABLE);
        fdis = LocalFlags(hdis);
        sdis = LocalSize(hdis);

        h0 = LocalAlloc(LMEM_MOVEABLE, 0);
        f0 = LocalFlags(h0);
        s0 = LocalSize(h0);

        LocalFree(hf);
        LocalFree(hdis ? hdis : (hr ? hr : hm));
        LocalFree(h0);

        g_ret = 1; g_err = 0;
        ROW("fix=%X:%u:%d:%d mov=%X:%X:%u:%d:%d/%s re=%d:%u:%d dis=%X:%u z=%d:%X:%u",
            ff, (unsigned)(sf >= 16), pf == (void *)hf, u_fixed ? 1 : 0,
            fm0, fm1, (unsigned)(sm >= 16), u_mov ? 1 : 0, u_extra ? 1 : 0, fe(e_ex, b1),
            hr != NULL, (unsigned)(sr >= 64), z_grow, fdis, (unsigned)sdis,
            h0 != NULL, f0, (unsigned)s0);
    }

    /* S130-WO-03: GlobalAddAtomW / AddAtomW integer atoms, case-insensitivity, 255 vs 256 len, refcount */
    if (CASE("S130-WO-03.k32_global_local_atom_int_case_len_refcount")) {
        ATOM a_int, a_0, a_hi, a_hex, a_s1, a_s2, a_f, a_255, a_256, l_1, l_2, d_1, d_2, d_0;
        WCHAR s255[256], s256[257], out[32];
        UINT n_int, n_str;
        DWORD e_0, e_hi, e_256, e_d0;
        char b1[16], b2[16], b3[16], b4[16], ao[32];
        int i;

        for (i = 0; i < 255; i++) s255[i] = L'a';
        s255[255] = 0;
        for (i = 0; i < 256; i++) s256[i] = L'b';
        s256[256] = 0;

        a_int = GlobalAddAtomW(L"#1234");
        SetLastError(S130_SENT); a_0 = GlobalAddAtomW(L"#0"); e_0 = GetLastError();
        SetLastError(S130_SENT); a_hi = GlobalAddAtomW(L"#65536"); e_hi = GetLastError();
        a_hex = GlobalAddAtomW(L"#0x10");

        out[0] = 0;
        n_int = GlobalGetAtomNameW(a_int, out, 32);
        w2a(out, ao, sizeof ao);

        a_s1 = GlobalAddAtomW(L"S130_Atom_Case");
        a_s2 = GlobalAddAtomW(L"s130_atom_case");
        a_f  = GlobalFindAtomW(L"S130_ATOM_CASE");
        n_str = GlobalGetAtomNameW(a_s1, out, 32);

        /* Refcount: added twice -> 1st delete keeps it, 2nd removes it */
        d_1 = GlobalDeleteAtom(a_s1);
        l_1 = GlobalFindAtomW(L"S130_Atom_Case");
        d_2 = GlobalDeleteAtom(a_s1);
        l_2 = GlobalFindAtomW(L"S130_Atom_Case");

        SetLastError(S130_SENT); d_0 = GlobalDeleteAtom(0); e_d0 = GetLastError();

        a_255 = GlobalAddAtomW(s255);
        SetLastError(S130_SENT); a_256 = GlobalAddAtomW(s256); e_256 = GetLastError();

        if (a_hex >= 0xC000) GlobalDeleteAtom(a_hex);
        if (a_255 >= 0xC000) GlobalDeleteAtom(a_255);
        if (a_256 >= 0xC000) GlobalDeleteAtom(a_256);

        g_ret = 1; g_err = 0;
        ROW("int=%u:%u:%s z=%u/%s hi=%u/%s hex=%d eq=%d:%d:%u ref=%u:%d:%u:%d d0=%u/%s l255=%d l256=%d/%s",
            (unsigned)a_int, n_int, ao,
            (unsigned)a_0, fe(e_0, b1), (unsigned)a_hi, fe(e_hi, b2),
            a_hex >= 0xC000, a_s1 >= 0xC000 && a_s1 == a_s2, a_f == a_s1, n_str,
            (unsigned)d_1, l_1 == a_s1, (unsigned)d_2, l_2 == 0,
            (unsigned)d_0, fe(e_d0, b3), a_255 >= 0xC000, a_256 != 0, fe(e_256, b4));
    }

    /* S130-WO-04: VirtualProtect PAGE_NOACCESS/PAGE_GUARD, lpflOldProtect=NULL, reserved page, sz=0 */
    if (CASE("S130-WO-04.k32_virtualprotect_noaccess_guard_null_old")) {
        BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_READWRITE);
        DWORD old = 0, e_nul, e_nag, e_res, e_sz0, e_rwg;
        int r_nul = -1, r_nag = -1, r_res = -1, r_sz0 = -1, r_rwg = -1, r_un = -1;
        MEMORY_BASIC_INFORMATION mbi;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        if (base) {
            VirtualAlloc(base, 0x2000, MEM_COMMIT, PAGE_READWRITE);

            SetLastError(S130_SENT);
            r_nul = VirtualProtect(base, 0x1000, PAGE_READONLY, NULL) ? 1 : 0;
            e_nul = GetLastError();

            SetLastError(S130_SENT);
            r_nag = VirtualProtect(base, 0x1000, PAGE_NOACCESS | PAGE_GUARD, &old) ? 1 : 0;
            e_nag = GetLastError();

            SetLastError(S130_SENT);
            r_rwg = VirtualProtect(base, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old) ? 1 : 0;
            e_rwg = GetLastError();

            /* Unaligned addr/size spanning page 0 and page 1 */
            r_un = VirtualProtect(base + 0xFFE, 4, PAGE_READONLY, &old) ? 1 : 0;
            memset(&mbi, 0, sizeof mbi);
            VirtualQuery(base + 0x1000, &mbi, sizeof mbi);

            /* Page 2 is reserved only */
            SetLastError(S130_SENT);
            r_res = VirtualProtect(base + 0x2000, 0x1000, PAGE_READWRITE, &old) ? 1 : 0;
            e_res = GetLastError();

            SetLastError(S130_SENT);
            r_sz0 = VirtualProtect(base, 0, PAGE_READWRITE, &old) ? 1 : 0;
            e_sz0 = GetLastError();

            VirtualFree(base, 0, MEM_RELEASE);
        } else {
            e_nul = e_nag = e_res = e_sz0 = e_rwg = 0;
            memset(&mbi, 0, sizeof mbi);
        }

        g_ret = 1; g_err = 0;
        ROW("nul=%d/%s nag=%d/%s rwg=%d/%s un=%d:%lX res=%d/%s sz0=%d/%s",
            r_nul, fe(e_nul, b1), r_nag, fe(e_nag, b2), r_rwg, fe(e_rwg, b3),
            r_un, (unsigned long)mbi.Protect, r_res, fe(e_res, b4), r_sz0, fe(e_sz0, b5));
    }

    /* S130-WO-05: VirtualAlloc unaligned MEM_COMMIT rounding, MEM_RESET/UNDO, VirtualFree edges */
    if (CASE("S130-WO-05.k32_virtualalloc_unaligned_commit_and_reset")) {
        BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_NOACCESS);
        void *c1 = NULL, *c2 = NULL, *rst = NULL, *und = NULL;
        int f_rel_sz = -1, f_rel_off = -1, f_dec = -1, f_ok = -1;
        DWORD e_rsz = 0, e_roff = 0;
        MEMORY_BASIC_INFORMATION m0, m1, m2;
        char b1[16], b2[16];

        memset(&m0, 0, sizeof m0); memset(&m1, 0, sizeof m1); memset(&m2, 0, sizeof m2);
        if (base) {
            c1 = VirtualAlloc(base + 0x123, 0x10, MEM_COMMIT, PAGE_READWRITE);
            c2 = VirtualAlloc(base + 0xFFE, 4, MEM_COMMIT, PAGE_READWRITE);
            VirtualQuery(base, &m0, sizeof m0);
            VirtualQuery(base + 0x1000, &m1, sizeof m1);
            VirtualQuery(base + 0x2000, &m2, sizeof m2);

            rst = VirtualAlloc(base, 0x1000, MEM_RESET, PAGE_READWRITE);
            und = VirtualAlloc(base, 0x1000, MEM_RESET_UNDO, PAGE_READWRITE);

            SetLastError(S130_SENT);
            f_rel_sz = VirtualFree(base, 0x1000, MEM_RELEASE) ? 1 : 0;
            e_rsz = GetLastError();

            SetLastError(S130_SENT);
            f_rel_off = VirtualFree(base + 0x1000, 0, MEM_RELEASE) ? 1 : 0;
            e_roff = GetLastError();

            f_dec = VirtualFree(base + 0x100, 0x10, MEM_DECOMMIT) ? 1 : 0;
            f_ok = VirtualFree(base, 0, MEM_RELEASE) ? 1 : 0;
        }

        g_ret = 1; g_err = 0;
        ROW("c1=%d c2=%d st=%lX,%lX,%lX rst=%d und=%d rsz=%d/%s roff=%d/%s dec=%d ok=%d",
            c1 == base, c2 == base,
            (unsigned long)m0.State, (unsigned long)m1.State, (unsigned long)m2.State,
            rst == base, und == base,
            f_rel_sz, fe(e_rsz, b1), f_rel_off, fe(e_roff, b2), f_dec, f_ok);
    }

    /* S130-WO-06: NtQueryVirtualMemory on high kernel-space addresses, bad class, undersized buf */
    if (CASE("S130-WO-06.nt_query_virtual_memory_high_kernel_addr")) {
        typedef NTS (NTAPI *fn_qvm)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
        fn_qvm p_qvm = (fn_qvm)GET(g_nt, "NtQueryVirtualMemory");
        MEMORY_BASIC_INFORMATION mbi;
        BYTE fn_buf[512];
        SIZE_T rl1 = 99, rl2 = 99, rl3 = 99, rl4 = 99, rl5 = 99;
        NTS s_m1 = -1, s_hi = -1, s_cls = -1, s_sml = -1, s_fn = -1;
#ifdef _WIN64
        void *hi_addr = (void *)(ULONG_PTR)0xFFFF800000000000ULL;
#else
        void *hi_addr = (void *)(ULONG_PTR)0xFFFF0000u;
#endif
        void *priv = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

        if (p_qvm) {
            s_m1  = p_qvm(GetCurrentProcess(), (PVOID)(ULONG_PTR)-1, 0, &mbi, sizeof mbi, &rl1);
            s_hi  = p_qvm(GetCurrentProcess(), hi_addr, 0, &mbi, sizeof mbi, &rl2);
            s_cls = p_qvm(GetCurrentProcess(), priv, 99, &mbi, sizeof mbi, &rl3);
            s_sml = p_qvm(GetCurrentProcess(), priv, 0, &mbi, 4, &rl4);
            s_fn  = p_qvm(GetCurrentProcess(), priv, 2 /* MemoryMappedFilenameInformation */, fn_buf, sizeof fn_buf, &rl5);
        }
        if (priv) VirtualFree(priv, 0, MEM_RELEASE);

        g_ret = 1; g_err = 0;
        ROW("m1=%08lX hi=%08lX cls=%08lX sml=%08lX fn=%08lX",
            (unsigned long)s_m1, (unsigned long)s_hi, (unsigned long)s_cls,
            (unsigned long)s_sml, (unsigned long)s_fn);
    }

    /* S130-WO-07: GetOverlappedResult & GetOverlappedResultEx on manual event, pending/success/EOF */
    if (CASE("S130-WO-07.k32_getoverlappedresult_manual_event_and_internal")) {
        typedef BOOL (WINAPI *fn_gorex)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
        fn_gorex p_ex = (fn_gorex)GET(g_k32, "GetOverlappedResultEx");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov;
        DWORD n1 = 99, n2 = 99, n3 = 99, n4 = 99, e1, e2, e3, e4;
        int r1, r2 = -1, r3, r4;
        char b1[16], b2[16], b3[16], b4[16];

        memset(&ov, 0, sizeof ov);
        ov.Internal = (ULONG_PTR)0x00000103u; /* STATUS_PENDING */
        ov.hEvent = ev;
        SetLastError(S130_SENT);
        r1 = GetOverlappedResult(INVALID_HANDLE_VALUE, &ov, &n1, FALSE) ? 1 : 0;
        e1 = GetLastError();

        e2 = 0;
        if (p_ex) {
            SetLastError(S130_SENT);
            r2 = p_ex(INVALID_HANDLE_VALUE, &ov, &n2, 0, FALSE) ? 1 : 0;
            e2 = GetLastError();
        }

        ov.Internal = 0; /* STATUS_SUCCESS */
        ov.InternalHigh = 42;
        ov.hEvent = NULL;
        SetLastError(S130_SENT);
        r3 = GetOverlappedResult(INVALID_HANDLE_VALUE, &ov, &n3, FALSE) ? 1 : 0;
        e3 = GetLastError();

        ov.Internal = (ULONG_PTR)(LONG)0xC0000011u; /* STATUS_END_OF_FILE */
        ov.InternalHigh = 7;
        SetLastError(S130_SENT);
        r4 = GetOverlappedResult(INVALID_HANDLE_VALUE, &ov, &n4, FALSE) ? 1 : 0;
        e4 = GetLastError();

        CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("pend=%d/%s ex0=%d/%s ok=%d/%s:%lu eof=%d/%s:%lu",
            r1, fe(e1, b1), r2, fe(e2, b2),
            r3, fe(e3, b3), (unsigned long)n3,
            r4, fe(e4, b4), (unsigned long)n4);
    }

    /* S130-WO-08: CreateIoCompletionPort invalid combos, PostQueuedCompletionStatus, GQCS timeout & Ex */
    if (CASE("S130-WO-08.k32_iocp_post_get_timeout_and_invalid")) {
        HANDLE cp, cp_bad, cp_sync, hf;
        WCHAR fp[MAX_PATH];
        DWORD e_bad, e_sync, e_t0, e_ex0, e_exz;
        DWORD n = 99;
        ULONG_PTR key = 99;
        OVERLAPPED *pov = (OVERLAPPED *)(ULONG_PTR)0x1234;
        OVERLAPPED_ENTRY ent[2];
        ULONG rem = 99;
        int r_post, r_get, r_t0, r_ex0, r_exz;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        cp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);

        SetLastError(S130_SENT);
        cp_bad = CreateIoCompletionPort(INVALID_HANDLE_VALUE, cp, 0, 0);
        e_bad = GetLastError();

        path_in(fp, L"s130_iocp_sync.dat");
        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        SetLastError(S130_SENT);
        cp_sync = CreateIoCompletionPort(hf, cp, 7, 0);
        e_sync = GetLastError();
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(fp);

        r_post = PostQueuedCompletionStatus(cp, 123, 0x55u, NULL) ? 1 : 0;
        r_get  = GetQueuedCompletionStatus(cp, &n, &key, &pov, 0) ? 1 : 0;

        pov = (OVERLAPPED *)(ULONG_PTR)0x1234;
        SetLastError(S130_SENT);
        r_t0 = GetQueuedCompletionStatus(cp, &n, &key, &pov, 0) ? 1 : 0;
        e_t0 = GetLastError();

        SetLastError(S130_SENT);
        r_exz = GetQueuedCompletionStatusEx(cp, ent, 0, &rem, 0, FALSE) ? 1 : 0;
        e_exz = GetLastError();

        SetLastError(S130_SENT);
        r_ex0 = GetQueuedCompletionStatusEx(cp, ent, 2, &rem, 0, FALSE) ? 1 : 0;
        e_ex0 = GetLastError();

        CloseHandle(cp);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s sync=%d/%s pg=%d,%d:%lu:%u:%d t0=%d/%s:%d exz=%d/%s ex0=%d/%s",
            cp_bad != NULL, fe(e_bad, b1), cp_sync != NULL, fe(e_sync, b2),
            r_post, r_get, (unsigned long)n, (unsigned)key, pov == NULL,
            r_t0, fe(e_t0, b3), pov == NULL,
            r_exz, fe(e_exz, b4), r_ex0, fe(e_ex0, b5));
    }

    /* S130-WO-09: HeapCreate(NO_SERIALIZE), HeapAlloc(0), HeapReAlloc(IN_PLACE_ONLY), Lock/Compact/Validate */
    if (CASE("S130-WO-09.k32_heap_walk_compact_size_and_flags")) {
        HANDLE h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
        void *p0, *p1, *p_sh, *p_gr;
        SIZE_T s0, s1, ss, cmp;
        int lk1, lk2, ul1, ul2, v_p, v_all, z_ok = 0;
        DWORD e_gr;
        char b1[16];

        p0 = HeapAlloc(h, HEAP_ZERO_MEMORY, 0);
        s0 = p0 ? HeapSize(h, 0, p0) : (SIZE_T)-1;

        p1 = HeapAlloc(h, HEAP_ZERO_MEMORY, 128);
        if (p1) z_ok = (((BYTE *)p1)[0] == 0 && ((BYTE *)p1)[127] == 0);
        s1 = p1 ? HeapSize(h, 0, p1) : (SIZE_T)-1;

        p_sh = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p1, 32);
        ss = p_sh ? HeapSize(h, 0, p_sh) : (SIZE_T)-1;

        SetLastError(S130_SENT);
        p_gr = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p_sh ? p_sh : p1, 4 * 1024 * 1024);
        e_gr = GetLastError();

        lk1 = HeapLock(h) ? 1 : 0;
        lk2 = HeapLock(h) ? 1 : 0;
        ul1 = HeapUnlock(h) ? 1 : 0;
        ul2 = HeapUnlock(h) ? 1 : 0;

        v_p = HeapValidate(h, 0, p_sh ? p_sh : p1) ? 1 : 0;
        v_all = HeapValidate(h, 0, NULL) ? 1 : 0;
        cmp = HeapCompact(h, 0);

        HeapFree(h, 0, p0);
        HeapFree(h, 0, p_gr ? p_gr : (p_sh ? p_sh : p1));
        HeapDestroy(h);

        g_ret = 1; g_err = 0;
        ROW("p0=%d:%u p1=%d:%u:%d sh=%d:%u gr=%d/%s lk=%d,%d,%d,%d val=%d,%d cmp=%d",
            p0 != NULL, (unsigned)s0, p1 != NULL, (unsigned)s1, z_ok,
            p_sh == p1, (unsigned)ss, p_gr != NULL, fe(e_gr, b1),
            lk1, lk2, ul1, ul2, v_p, v_all, cmp > 0);
    }

    /* S130-WO-10: Rtl SList InterlockedPush/Pop/Flush/QueryDepth */
    if (CASE("S130-WO-10.k32_rtl_slist_interlocked_depth_flush")) {
        typedef struct { SLIST_ENTRY e; int id; } Node;
        SLIST_HEADER *hdr = (SLIST_HEADER *)_aligned_malloc(sizeof(SLIST_HEADER), 16);
        Node *n1 = (Node *)_aligned_malloc(sizeof(Node), 16);
        Node *n2 = (Node *)_aligned_malloc(sizeof(Node), 16);
        Node *n3 = (Node *)_aligned_malloc(sizeof(Node), 16);
        USHORT d0, d1, d2, d3, df;
        SLIST_ENTRY *pop0, *pop1, *fl;
        int id1 = -1, fl_cnt = 0, fl_first = -1;

        n1->id = 1; n2->id = 2; n3->id = 3;
        InitializeSListHead(hdr);
        d0 = QueryDepthSList(hdr);
        pop0 = InterlockedPopEntrySList(hdr);

        InterlockedPushEntrySList(hdr, &n1->e);
        d1 = QueryDepthSList(hdr);
        InterlockedPushEntrySList(hdr, &n2->e);
        InterlockedPushEntrySList(hdr, &n3->e);
        d3 = QueryDepthSList(hdr);

        pop1 = InterlockedPopEntrySList(hdr);
        if (pop1) id1 = ((Node *)pop1)->id;
        d2 = QueryDepthSList(hdr);

        fl = InterlockedFlushSList(hdr);
        df = QueryDepthSList(hdr);
        if (fl) fl_first = ((Node *)fl)->id;
        while (fl) { fl_cnt++; fl = fl->Next; }

        _aligned_free(hdr);
        _aligned_free(n1); _aligned_free(n2); _aligned_free(n3);

        g_ret = 1; g_err = 0;
        ROW("d=%u,%u,%u,%u,%u pop0=%d id1=%d fl=%d:%d",
            (unsigned)d0, (unsigned)d1, (unsigned)d3, (unsigned)d2, (unsigned)df,
            pop0 == NULL, id1, fl_cnt, fl_first);
    }

    /* S130-WO-11: CreateWaitableTimerW manual vs sync, negative period, NULL due, CancelWaitableTimer */
    if (CASE("S130-WO-11.k32_waitable_timer_manual_vs_sync_and_period")) {
        HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
        HANDLE ts = CreateWaitableTimerW(NULL, FALSE, NULL);
        LARGE_INTEGER due;
        int r_neg, r_nul, r_setm, r_sets, r_can;
        DWORD e_neg, e_nul, wm1, wm2, wm3, ws1, ws2;
        char b1[16], b2[16];

        due.QuadPart = -1; /* 100 ns relative -> immediate */
        SetLastError(S130_SENT); r_neg = SetWaitableTimer(tm, &due, -1, NULL, NULL, FALSE) ? 1 : 0; e_neg = GetLastError();
        SetLastError(S130_SENT); r_nul = SetWaitableTimer(tm, NULL, 0, NULL, NULL, FALSE) ? 1 : 0; e_nul = GetLastError();

        r_setm = SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE) ? 1 : 0;
        wm1 = WaitForSingleObject(tm, 500);
        wm2 = WaitForSingleObject(tm, 0);
        r_can = CancelWaitableTimer(tm) ? 1 : 0;
        wm3 = WaitForSingleObject(tm, 0); /* Cancel does NOT unsignal manual timer! */

        r_sets = SetWaitableTimer(ts, &due, 0, NULL, NULL, FALSE) ? 1 : 0;
        ws1 = WaitForSingleObject(ts, 500);
        ws2 = WaitForSingleObject(ts, 0); /* Auto-reset cleared! */

        CloseHandle(tm);
        CloseHandle(ts);
        g_ret = 1; g_err = 0;
        ROW("neg=%d/%s nul=%d/%s man=%d:%lu,%lu,%d,%lu syn=%d:%lu,%lu",
            r_neg, fe(e_neg, b1), r_nul, fe(e_nul, b2),
            r_setm, (unsigned long)wm1, (unsigned long)wm2, r_can, (unsigned long)wm3,
            r_sets, (unsigned long)ws1, (unsigned long)ws2);
    }

    /* S130-WO-12: PulseEvent, cross-type sync ops, CreateSemaphore invalid init/max */
    if (CASE("S130-WO-12.k32_semaphore_mutex_event_reset_pulse_edges")) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
        HANDLE sm = CreateSemaphoreW(NULL, 1, 2, NULL);
        HANDLE sb1, sb2;
        int r_pul, r_rmx, r_sev, r_rmu, r_rsm;
        DWORD w_pul, e_rmx, e_sev, e_rmu, e_rsm, e_sb1, e_sb2;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        r_pul = PulseEvent(ev) ? 1 : 0;
        w_pul = WaitForSingleObject(ev, 0);

        SetLastError(S130_SENT); r_rmx = ResetEvent(mx) ? 1 : 0; e_rmx = GetLastError();
        SetLastError(S130_SENT); r_sev = SetEvent(sm) ? 1 : 0; e_sev = GetLastError();
        SetLastError(S130_SENT); r_rmu = ReleaseMutex(ev) ? 1 : 0; e_rmu = GetLastError();
        SetLastError(S130_SENT); r_rsm = ReleaseSemaphore(mx, 1, NULL) ? 1 : 0; e_rsm = GetLastError();

        SetLastError(S130_SENT); sb1 = CreateSemaphoreW(NULL, 3, 2, NULL); e_sb1 = GetLastError();
        SetLastError(S130_SENT); sb2 = CreateSemaphoreW(NULL, 0, 0, NULL); e_sb2 = GetLastError();
        if (sb1) CloseHandle(sb1);
        if (sb2) CloseHandle(sb2);

        CloseHandle(ev); CloseHandle(mx); CloseHandle(sm);
        g_ret = 1; g_err = 0;
        ROW("pul=%d:%lu rmx=%d/%s sev=%d/%s rmu=%d/%s rsm=%d/%s sb1=%d/%s sb2=%d/%s",
            r_pul, (unsigned long)w_pul,
            r_rmx, fe(e_rmx, b1), r_sev, fe(e_sev, b2),
            r_rmu, fe(e_rmu, b3), r_rsm, fe(e_rsm, b4),
            sb1 != NULL, fe(e_sb1, b5), sb2 != NULL, fe(e_sb2, b6));
    }

    /* S130-WO-13: Section view VirtualProtect escalation, FILE_MAP_COPY COW, UnmapViewOfFile interior/NULL */
    if (CASE("S130-WO-13.k32_section_view_protect_and_extend_edges")) {
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x2000, NULL);
        BYTE *vro, *vcow, *vrw;
        DWORD old = 0, e_rw, e_wc, e_un0;
        int r_rw = -1, r_wc = -1, r_un_int = -1, r_un0 = -1, cow_iso = 0;
        char b1[16], b2[16], b3[16];

        vrw  = (BYTE *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 0x2000);
        vro  = (BYTE *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0x2000);
        vcow = (BYTE *)MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 0x2000);

        if (vrw && vro && vcow) {
            vrw[0] = 0x11;
            vcow[0] = 0x22;
            cow_iso = (vrw[0] == 0x11 && vro[0] == 0x11 && vcow[0] == 0x22);

            SetLastError(S130_SENT); r_rw = VirtualProtect(vro, 0x1000, PAGE_READWRITE, &old) ? 1 : 0; e_rw = GetLastError();
            SetLastError(S130_SENT); r_wc = VirtualProtect(vro, 0x1000, PAGE_WRITECOPY, &old) ? 1 : 0; e_wc = GetLastError();

            r_un_int = UnmapViewOfFile(vcow + 0x100) ? 1 : 0;
            if (!r_un_int) UnmapViewOfFile(vcow);
            UnmapViewOfFile(vro);
            UnmapViewOfFile(vrw);
        } else {
            e_rw = e_wc = 0;
        }
        SetLastError(S130_SENT); r_un0 = UnmapViewOfFile(NULL) ? 1 : 0; e_un0 = GetLastError();
        if (hm) CloseHandle(hm);

        g_ret = 1; g_err = 0;
        ROW("cow=%d rw=%d/%s wc=%d/%s unint=%d un0=%d/%s",
            cow_iso, r_rw, fe(e_rw, b1), r_wc, fe(e_wc, b2), r_un_int, r_un0, fe(e_un0, b3));
    }

    /* S130-WO-14: NtCreateDirectoryObject / NtCreateSymbolicLinkObject / NtQuerySymbolicLinkObject */
    if (CASE("S130-WO-14.nt_create_directory_symbolic_link_object")) {
        typedef NTS (NTAPI *fn_cdir)(PHANDLE, ACCESS_MASK, OAttr *);
        typedef NTS (NTAPI *fn_csym)(PHANDLE, ACCESS_MASK, OAttr *, UStr *);
        typedef NTS (NTAPI *fn_qsym)(HANDLE, UStr *, PULONG);
        typedef NTS (NTAPI *fn_odir)(PHANDLE, ACCESS_MASK, OAttr *);
        fn_cdir p_cdir = (fn_cdir)GET(g_nt, "NtCreateDirectoryObject");
        fn_csym p_csym = (fn_csym)GET(g_nt, "NtCreateSymbolicLinkObject");
        fn_qsym p_qsym = (fn_qsym)GET(g_nt, "NtQuerySymbolicLinkObject");
        fn_odir p_odir = (fn_odir)GET(g_nt, "NtOpenDirectoryObject");
        HANDLE hdir = NULL, hsym = NULL, hmiss = NULL;
        OAttr oa;
        UStr uname, utgt, uout;
        WCHAR link_name[] = L"S130Link";
        WCHAR tgt_name[] = L"\\Device\\Null";
        WCHAR miss_name[] = L"\\S130_NoSuchDirObj";
        WCHAR qbuf[64];
        ULONG rlen1 = 0, rlen2 = 0;
        NTS s_dir = -1, s_sym = -1, s_qsml = -1, s_qok = -1, s_miss = -1;
        int tgt_eq = 0;

        if (p_cdir && p_csym && p_qsym && p_odir) {
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            s_dir = p_cdir(&hdir, 0x000F000Fu /* DIRECTORY_ALL_ACCESS */, &oa);

            uname.Length = (USHORT)(wcslen(link_name) * 2);
            uname.MaximumLength = (USHORT)(uname.Length + 2);
            uname.Buffer = link_name;
            utgt.Length = (USHORT)(wcslen(tgt_name) * 2);
            utgt.MaximumLength = (USHORT)(utgt.Length + 2);
            utgt.Buffer = tgt_name;

            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.RootDirectory = hdir;
            oa.ObjectName = &uname;
            s_sym = p_csym(&hsym, 0x000F0001u /* SYMBOLIC_LINK_ALL_ACCESS */, &oa, &utgt);

            if (hsym) {
                uout.Length = 0; uout.MaximumLength = 4; uout.Buffer = qbuf;
                s_qsml = p_qsym(hsym, &uout, &rlen1);

                memset(qbuf, 0, sizeof qbuf);
                uout.Length = 0; uout.MaximumLength = sizeof qbuf; uout.Buffer = qbuf;
                s_qok = p_qsym(hsym, &uout, &rlen2);
                tgt_eq = (uout.Length == utgt.Length && memcmp(qbuf, tgt_name, utgt.Length) == 0);
                CloseHandle(hsym);
            }
            if (hdir) CloseHandle(hdir);

            uname.Length = (USHORT)(wcslen(miss_name) * 2);
            uname.MaximumLength = (USHORT)(uname.Length + 2);
            uname.Buffer = miss_name;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.ObjectName = &uname;
            s_miss = p_odir(&hmiss, 0x0001u, &oa);
            if (hmiss) CloseHandle(hmiss);
        }

        g_ret = 1; g_err = 0;
        ROW("dir=%08lX sym=%08lX qsml=%08lX:%lu qok=%08lX:%lu:%d miss=%08lX",
            (unsigned long)s_dir, (unsigned long)s_sym,
            (unsigned long)s_qsml, (unsigned long)rlen1,
            (unsigned long)s_qok, (unsigned long)rlen2, tgt_eq,
            (unsigned long)s_miss);
    }
}

/* ============================================================================
 * GROUP 3: Files, Timestamps, Sharing, Attributes, Volumes, INI, Env (WO-15..28)
 * ============================================================================ */

static void grp_s130_file_env(int arg)
{
    (void)arg;

    /* S130-WO-15: GetFileTime/SetFileTime 0 vs 0xFFFFFFFF special values, RO handle, CompareFileTime, LocalFileTime */
    if (CASE("S130-WO-15.k32_filetime_zero_ffffffff_and_compare")) {
        WCHAR fp[MAX_PATH];
        HANDLE hw, hr;
        FILETIME ft_c, ft_a, ft_w, ft_set, ft_zero, ft_ff, ft_fe, ft_c2, ft_w2, ft_loc, ft_back;
        int r_s1, r_sz, r_sff, r_sfe, r_sro, c_lt, c_eq, c_gt, w_kept, rt_ok;
        DWORD e_ro;
        char b1[16];

        path_in(fp, L"s130_ft.dat");
        write_file_bytes(fp, "abc", 3);

        ft_set.dwLowDateTime = 0x12345000u; ft_set.dwHighDateTime = 0x01D80000u;
        ft_zero.dwLowDateTime = 0; ft_zero.dwHighDateTime = 0;
        ft_ff.dwLowDateTime = 0xFFFFFFFFu; ft_ff.dwHighDateTime = 0xFFFFFFFFu;
        ft_fe.dwLowDateTime = 0xFFFFFFFEu; ft_fe.dwHighDateTime = 0xFFFFFFFFu;

        hw = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        r_s1 = SetFileTime(hw, &ft_set, NULL, &ft_set) ? 1 : 0;
        r_sz = SetFileTime(hw, &ft_zero, &ft_zero, &ft_zero) ? 1 : 0;
        GetFileTime(hw, &ft_c, &ft_a, &ft_w);
        r_sff = SetFileTime(hw, NULL, &ft_ff, NULL) ? 1 : 0;
        r_sfe = SetFileTime(hw, NULL, &ft_fe, NULL) ? 1 : 0;
        GetFileTime(hw, &ft_c2, &ft_a, &ft_w2);
        CloseHandle(hw);

        w_kept = (CompareFileTime(&ft_c, &ft_set) == 0 && CompareFileTime(&ft_w, &ft_set) == 0
                  && CompareFileTime(&ft_c2, &ft_set) == 0 && CompareFileTime(&ft_w2, &ft_set) == 0);

        hr = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(S130_SENT);
        r_sro = SetFileTime(hr, NULL, NULL, &ft_set) ? 1 : 0;
        e_ro = GetLastError();
        CloseHandle(hr);
        DeleteFileW(fp);

        c_lt = (int)CompareFileTime(&ft_zero, &ft_set);
        c_eq = (int)CompareFileTime(&ft_set, &ft_set);
        c_gt = (int)CompareFileTime(&ft_set, &ft_zero);

        rt_ok = (FileTimeToLocalFileTime(&ft_set, &ft_loc)
                 && LocalFileTimeToFileTime(&ft_loc, &ft_back)
                 && CompareFileTime(&ft_set, &ft_back) == 0);

        g_ret = 1; g_err = 0;
        ROW("s=%d,%d,%d,%d kept=%d ro=%d/%s cmp=%d,%d,%d lft=%d",
            r_s1, r_sz, r_sff, r_sfe, w_kept, r_sro, fe(e_ro, b1), c_lt, c_eq, c_gt, rt_ok);
    }

    /* S130-WO-16: SetEndOfFile & FlushFileBuffers on RO file, writable file, dir, pipe, invalid */
    if (CASE("S130-WO-16.k32_setendoffile_and_flushfilebuffers_handles")) {
        WCHAR fp[MAX_PATH], dp[MAX_PATH];
        HANDLE hr, hw, hd, pr = NULL, pw = NULL;
        int eof_ro, eof_dir, eof_pipe, fl_ro, fl_w, fl_dir, fl_pr, fl_pw, fl_inv;
        DWORD e_er, e_ed, e_ep, e_fr, e_fd, e_fpr, e_fpw, e_fi;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16];

        path_in(fp, L"s130_eof.dat");
        path_in(dp, L"s130_eof_dir");
        write_file_bytes(fp, "hello", 5);
        CreateDirectoryW(dp, NULL);

        hr = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        hw = CreateFileW(fp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        hd = CreateFileW(dp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CreatePipe(&pr, &pw, NULL, 0);

        SetLastError(S130_SENT); eof_ro = SetEndOfFile(hr) ? 1 : 0; e_er = GetLastError();
        SetLastError(S130_SENT); eof_dir = SetEndOfFile(hd) ? 1 : 0; e_ed = GetLastError();
        SetLastError(S130_SENT); eof_pipe = SetEndOfFile(pw) ? 1 : 0; e_ep = GetLastError();

        SetLastError(S130_SENT); fl_ro = FlushFileBuffers(hr) ? 1 : 0; e_fr = GetLastError();
        fl_w = FlushFileBuffers(hw) ? 1 : 0;
        SetLastError(S130_SENT); fl_dir = FlushFileBuffers(hd) ? 1 : 0; e_fd = GetLastError();
        SetLastError(S130_SENT); fl_pr = FlushFileBuffers(pr) ? 1 : 0; e_fpr = GetLastError();
        SetLastError(S130_SENT); fl_pw = FlushFileBuffers(pw) ? 1 : 0; e_fpw = GetLastError();
        SetLastError(S130_SENT); fl_inv = FlushFileBuffers(INVALID_HANDLE_VALUE) ? 1 : 0; e_fi = GetLastError();

        CloseHandle(hr); CloseHandle(hw); CloseHandle(hd); CloseHandle(pr); CloseHandle(pw);
        DeleteFileW(fp); RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("eof=ro:%d/%s,dir:%d/%s,p:%d/%s fl=ro:%d/%s,w:%d,dir:%d/%s,pr:%d/%s,pw:%d/%s,inv:%d/%s",
            eof_ro, fe(e_er, b1), eof_dir, fe(e_ed, b2), eof_pipe, fe(e_ep, b3),
            fl_ro, fe(e_fr, b4), fl_w, fl_dir, fe(e_fd, b5),
            fl_pr, fe(e_fpr, b6), fl_pw, fe(e_fpw, b7), fl_inv, fe(e_fi, b8));
    }

    /* S130-WO-17: GetFileSizeEx & SetFilePointerEx on pipe, NUL device, dir, invalid, bad moveMethod */
    if (CASE("S130-WO-17.k32_getfilesizeex_and_setfilepointerex_nonseek")) {
        WCHAR fp[MAX_PATH], dp[MAX_PATH];
        HANDLE pr = NULL, pw = NULL, hnul, hd, hf;
        LARGE_INTEGER sz, pos, zero;
        int sz_p, sz_n, sz_d, sz_i, sk_p, sk_bad;
        DWORD e_sp, e_sn, e_sd, e_si, e_skp, e_skb;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        zero.QuadPart = 0;
        path_in(fp, L"s130_sz.dat");
        path_in(dp, L"s130_sz_dir");
        write_file_bytes(fp, "1234", 4);
        CreateDirectoryW(dp, NULL);

        CreatePipe(&pr, &pw, NULL, 0);
        hnul = CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        hd = CreateFileW(dp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

        SetLastError(S130_SENT); sz_p = GetFileSizeEx(pr, &sz) ? 1 : 0; e_sp = GetLastError();
        SetLastError(S130_SENT); sz_n = GetFileSizeEx(hnul, &sz) ? 1 : 0; e_sn = GetLastError();
        SetLastError(S130_SENT); sz_d = GetFileSizeEx(hd, &sz) ? 1 : 0; e_sd = GetLastError();
        SetLastError(S130_SENT); sz_i = GetFileSizeEx(INVALID_HANDLE_VALUE, &sz) ? 1 : 0; e_si = GetLastError();

        SetLastError(S130_SENT); sk_p = SetFilePointerEx(pr, zero, &pos, FILE_CURRENT) ? 1 : 0; e_skp = GetLastError();
        SetLastError(S130_SENT); sk_bad = SetFilePointerEx(hf, zero, &pos, 99) ? 1 : 0; e_skb = GetLastError();

        CloseHandle(pr); CloseHandle(pw);
        if (hnul != INVALID_HANDLE_VALUE) CloseHandle(hnul);
        CloseHandle(hd); CloseHandle(hf);
        DeleteFileW(fp); RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("sz=p:%d/%s,n:%d/%s,d:%d/%s,i:%d/%s sk=p:%d/%s,bad:%d/%s",
            sz_p, fe(e_sp, b1), sz_n, fe(e_sn, b2), sz_d, fe(e_sd, b3), sz_i, fe(e_si, b4),
            sk_p, fe(e_skp, b5), sk_bad, fe(e_skb, b6));
    }

    /* S130-WO-18: GetShortPathNameW & GetLongPathNameW on nonexistent, undersized buffer, empty, NULL */
    if (CASE("S130-WO-18.k32_short_long_pathname_nonexist_and_shortbuf")) {
        WCHAR fp[MAX_PATH], miss[MAX_PATH], out[MAX_PATH];
        DWORD ns_ok, ns_sm, ns_0, ns_miss, ns_emp, nl_ok, nl_sm, nl_0, nl_miss, nl_emp;
        DWORD es_miss, es_emp, el_miss, el_emp, es_sm, el_sm;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(fp, L"s130_long_file_name_test.txt");
        path_in(miss, L"s130_no_such_file.txt");
        write_file_bytes(fp, "x", 1);

        ns_ok = GetShortPathNameW(fp, out, MAX_PATH);
        SetLastError(S130_SENT); ns_sm = GetShortPathNameW(fp, out, 3); es_sm = GetLastError();
        ns_0  = GetShortPathNameW(fp, NULL, 0);
        SetLastError(S130_SENT); ns_miss = GetShortPathNameW(miss, out, MAX_PATH); es_miss = GetLastError();
        SetLastError(S130_SENT); ns_emp = GetShortPathNameW(L"", out, MAX_PATH); es_emp = GetLastError();

        nl_ok = GetLongPathNameW(fp, out, MAX_PATH);
        SetLastError(S130_SENT); nl_sm = GetLongPathNameW(fp, out, 3); el_sm = GetLastError();
        nl_0  = GetLongPathNameW(fp, NULL, 0);
        SetLastError(S130_SENT); nl_miss = GetLongPathNameW(miss, out, MAX_PATH); el_miss = GetLastError();
        SetLastError(S130_SENT); nl_emp = GetLongPathNameW(L"", out, MAX_PATH); el_emp = GetLastError();

        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("s=ok:%d,sm:%d/%s,z:%d,m:%lu/%s,e:%lu/%s l=ok:%d,sm:%d/%s,z:%d,m:%lu/%s,e:%lu/%s",
            ns_ok > 0, ns_sm == ns_ok + 1, fe(es_sm, b1), ns_0 == ns_ok + 1,
            (unsigned long)ns_miss, fe(es_miss, b2), (unsigned long)ns_emp, fe(es_emp, b3),
            nl_ok > 0, nl_sm == nl_ok + 1, fe(el_sm, b4), nl_0 == nl_ok + 1,
            (unsigned long)nl_miss, fe(el_miss, b5), (unsigned long)nl_emp, fe(el_emp, b6));
    }

    /* S130-WO-19: GetTempPath2W vs GetTempPathW TMP/TEMP/USERPROFILE precedence, trailing \, undersized */
    if (CASE("S130-WO-19.k32_temppath2_vs_temppath_env_precedence")) {
        typedef DWORD (WINAPI *fn_tp2)(DWORD, LPWSTR);
        fn_tp2 p_tp2 = (fn_tp2)GET(g_k32, "GetTempPath2W");
        WCHAR sv_tmp[MAX_PATH], sv_temp[MAX_PATH], sv_up[MAX_PATH];
        DWORD has_tmp, has_temp, has_up;
        WCHAR b[MAX_PATH];
        DWORD n1, n2, n3, n_sm, n_z, n2_1 = 0;
        int bs1 = 0, bs2 = 0, bs3 = 0, tp2_eq = -1;

        has_tmp  = GetEnvironmentVariableW(L"TMP", sv_tmp, MAX_PATH);
        has_temp = GetEnvironmentVariableW(L"TEMP", sv_temp, MAX_PATH);
        has_up   = GetEnvironmentVariableW(L"USERPROFILE", sv_up, MAX_PATH);

        SetEnvironmentVariableW(L"TMP", L"C:\\S130_TMP_A");
        SetEnvironmentVariableW(L"TEMP", L"C:\\S130_TEMP_B");
        n1 = GetTempPathW(MAX_PATH, b);
        bs1 = (n1 > 0 && _wcsicmp(b, L"C:\\S130_TMP_A\\") == 0);
        n_sm = GetTempPathW(4, b);
        n_z  = GetTempPathW(0, NULL);

        if (p_tp2) {
            n2_1 = p_tp2(MAX_PATH, b);
            tp2_eq = (n2_1 == n1 && _wcsicmp(b, L"C:\\S130_TMP_A\\") == 0);
        }

        /* Empty TMP falls through to TEMP */
        SetEnvironmentVariableW(L"TMP", L"");
        n2 = GetTempPathW(MAX_PATH, b);
        bs2 = (n2 > 0 && _wcsicmp(b, L"C:\\S130_TEMP_B\\") == 0);

        /* Both unset -> falls through to USERPROFILE */
        SetEnvironmentVariableW(L"TMP", NULL);
        SetEnvironmentVariableW(L"TEMP", NULL);
        SetEnvironmentVariableW(L"USERPROFILE", L"C:\\S130_UP_C\\");
        n3 = GetTempPathW(MAX_PATH, b);
        bs3 = (n3 > 0 && _wcsicmp(b, L"C:\\S130_UP_C\\") == 0);

        SetEnvironmentVariableW(L"TMP", has_tmp ? sv_tmp : NULL);
        SetEnvironmentVariableW(L"TEMP", has_temp ? sv_temp : NULL);
        SetEnvironmentVariableW(L"USERPROFILE", has_up ? sv_up : NULL);

        g_ret = 1; g_err = 0;
        ROW("p1=%d sm=%d z=%d tp2=%d p2=%d p3=%d",
            bs1, n_sm == n1 + 1, n_z == n1 + 1, tp2_eq, bs2, bs3);
    }

    /* S130-WO-20: WritePrivateProfileStringW NULL value/key/app + GetPrivateProfileStringW enum & trunc */
    if (CASE("S130-WO-20.k32_private_profile_delete_key_section_and_enum")) {
        WCHAR ini[MAX_PATH], buf[64];
        int w1, w2, w3, del_k, del_s, fl;
        DWORD n_s, n_k, n_k2, n_tr_e, n_tr_s, n_after;
        char s_v[32];

        path_in(ini, L"s130_test.ini");
        DeleteFileW(ini);

        w1 = WritePrivateProfileStringW(L"SecA", L"K1", L"Val1", ini) ? 1 : 0;
        w2 = WritePrivateProfileStringW(L"SecA", L"K2", L"Val2", ini) ? 1 : 0;
        w3 = WritePrivateProfileStringW(L"SecB", L"K3", L"LongValueXYZ", ini) ? 1 : 0;

        /* Enumerate sections (lpAppName=NULL) and keys (lpKeyName=NULL) */
        n_s = GetPrivateProfileStringW(NULL, NULL, L"", buf, 64, ini);
        n_k = GetPrivateProfileStringW(L"SecA", NULL, L"", buf, 64, ini);

        /* Undersized enum returns nSize-2; undersized single key returns nSize-1 */
        n_tr_e = GetPrivateProfileStringW(NULL, NULL, L"", buf, 5, ini);
        n_tr_s = GetPrivateProfileStringW(L"SecB", L"K3", L"", buf, 5, ini);

        /* Delete key K1 (lpString=NULL), then delete SecA (lpKeyName=NULL) */
        del_k = WritePrivateProfileStringW(L"SecA", L"K1", NULL, ini) ? 1 : 0;
        n_k2 = GetPrivateProfileStringW(L"SecA", L"K1", L"DEF", buf, 64, ini);
        w2a(buf, s_v, sizeof s_v);

        del_s = WritePrivateProfileStringW(L"SecA", NULL, NULL, ini) ? 1 : 0;
        n_after = GetPrivateProfileStringW(L"SecA", L"K2", L"GONE", buf, 64, ini);
        fl = WritePrivateProfileStringW(NULL, NULL, NULL, ini) ? 1 : 0;

        DeleteFileW(ini);
        g_ret = 1; g_err = 0;
        ROW("w=%d,%d,%d enum=%lu,%lu tr=%lu,%lu dk=%d:%lu:%s ds=%d:%lu fl=%d",
            w1, w2, w3, (unsigned long)n_s, (unsigned long)n_k,
            (unsigned long)n_tr_e, (unsigned long)n_tr_s,
            del_k, (unsigned long)n_k2, s_v, del_s, (unsigned long)n_after, fl);
    }

    /* S130-WO-21: ExpandEnvironmentStringsW/A nSize=0 vs nSize=1, exact fit, unmatched % */
    if (CASE("S130-WO-21.k32_expandenv_nsize0_nsize1_unmatched_pct")) {
        WCHAR dst[32];
        char adst[32], w_s[32];
        DWORD nw0, nw1, nw_ex, nw_m1, nw_emp, nw_um, na0, na1;
        int nul1_w = -1, nul1_a = -1;

        SetEnvironmentVariableW(L"S130_EV", L"XY");

        dst[0] = L'Z'; dst[1] = L'Z';
        nw0 = ExpandEnvironmentStringsW(L"a%S130_EV%b", NULL, 0);
        nw1 = ExpandEnvironmentStringsW(L"a%S130_EV%b", dst, 1);
        nul1_w = (int)dst[0];
        nw_m1 = ExpandEnvironmentStringsW(L"a%S130_EV%b", dst, 4);
        nw_ex = ExpandEnvironmentStringsW(L"a%S130_EV%b", dst, 5);
        w2a(dst, w_s, sizeof w_s);
        nw_emp = ExpandEnvironmentStringsW(L"", dst, 32);
        nw_um = ExpandEnvironmentStringsW(L"%S130_NOPE% %UNM %%", dst, 32);

        adst[0] = 'Z'; adst[1] = 'Z';
        na0 = ExpandEnvironmentStringsA("a%S130_EV%b", NULL, 0);
        na1 = ExpandEnvironmentStringsA("a%S130_EV%b", adst, 1);
        nul1_a = (int)(unsigned char)adst[0];

        SetEnvironmentVariableW(L"S130_EV", NULL);
        g_ret = 1; g_err = 0;
        ROW("w=%lu,%lu:%d,m1:%lu,ex:%lu:%s,emp:%lu,um:%lu a=%lu,%lu:%d",
            (unsigned long)nw0, (unsigned long)nw1, nul1_w,
            (unsigned long)nw_m1, (unsigned long)nw_ex, w_s,
            (unsigned long)nw_emp, (unsigned long)nw_um,
            (unsigned long)na0, (unsigned long)na1, nul1_a);
    }

    /* S130-WO-22: Read-only file CREATE_ALWAYS/TRUNCATE/DeleteFile + RemoveDirectory non-empty/file */
    if (CASE("S130-WO-22.k32_file_attributes_readonly_overwrite_and_del")) {
        WCHAR fp[MAX_PATH], dp[MAX_PATH], sub[MAX_PATH];
        HANDLE h1, h2;
        int d_ro, d_dir, rm_ne, rm_f, d_ok;
        DWORD e_ca, e_tr, e_dro, e_ddir, e_rne, e_rf;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(fp, L"s130_ro.dat");
        path_in(dp, L"s130_ro_dir");
        path_in(sub, L"s130_ro_dir\\child.txt");
        write_file_bytes(fp, "data", 4);
        SetFileAttributesW(fp, FILE_ATTRIBUTE_READONLY);
        CreateDirectoryW(dp, NULL);
        write_file_bytes(sub, "c", 1);

        SetLastError(S130_SENT);
        h1 = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        e_ca = GetLastError();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);

        SetLastError(S130_SENT);
        h2 = CreateFileW(fp, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        e_tr = GetLastError();
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

        SetLastError(S130_SENT); d_ro = DeleteFileW(fp) ? 1 : 0; e_dro = GetLastError();
        SetLastError(S130_SENT); d_dir = DeleteFileW(dp) ? 1 : 0; e_ddir = GetLastError();
        SetLastError(S130_SENT); rm_ne = RemoveDirectoryW(dp) ? 1 : 0; e_rne = GetLastError();
        SetLastError(S130_SENT); rm_f = RemoveDirectoryW(fp) ? 1 : 0; e_rf = GetLastError();

        SetFileAttributesW(fp, FILE_ATTRIBUTE_NORMAL);
        d_ok = DeleteFileW(fp) ? 1 : 0;
        DeleteFileW(sub); RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("ca=%d/%s tr=%d/%s dro=%d/%s ddir=%d/%s rne=%d/%s rf=%d/%s dok=%d",
            h1 != INVALID_HANDLE_VALUE, fe(e_ca, b1),
            h2 != INVALID_HANDLE_VALUE, fe(e_tr, b2),
            d_ro, fe(e_dro, b3), d_dir, fe(e_ddir, b4),
            rm_ne, fe(e_rne, b5), rm_f, fe(e_rf, b6), d_ok);
    }

    /* S130-WO-23: CopyFileW/MoveFileW/MoveFileExW conflict, replace, file->dir, RO target */
    if (CASE("S130-WO-23.k32_copyfileex_movefileex_replace_flags")) {
        WCHAR f1[MAX_PATH], f2[MAX_PATH], f3[MAX_PATH], dp[MAX_PATH], miss[MAX_PATH];
        int c_ex, m_ex, m_rep, m_dir, m_miss, c_ro;
        DWORD e_ce, e_me, e_md, e_mm, e_cro;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        path_in(f1, L"s130_cm1.dat");
        path_in(f2, L"s130_cm2.dat");
        path_in(f3, L"s130_cm3.dat");
        path_in(dp, L"s130_cm_dir");
        path_in(miss, L"s130_cm_miss.dat");
        write_file_bytes(f1, "one", 3);
        write_file_bytes(f2, "two", 3);
        write_file_bytes(f3, "tri", 3);
        SetFileAttributesW(f3, FILE_ATTRIBUTE_READONLY);
        CreateDirectoryW(dp, NULL);

        SetLastError(S130_SENT); c_ex = CopyFileW(f1, f2, TRUE) ? 1 : 0; e_ce = GetLastError();
        SetLastError(S130_SENT); m_ex = MoveFileW(f1, f2) ? 1 : 0; e_me = GetLastError();
        SetLastError(S130_SENT); m_dir = MoveFileExW(f1, dp, MOVEFILE_REPLACE_EXISTING) ? 1 : 0; e_md = GetLastError();
        SetLastError(S130_SENT); m_miss = MoveFileExW(miss, f2, MOVEFILE_REPLACE_EXISTING) ? 1 : 0; e_mm = GetLastError();
        SetLastError(S130_SENT); c_ro = CopyFileW(f1, f3, FALSE) ? 1 : 0; e_cro = GetLastError();
        m_rep = MoveFileExW(f1, f2, MOVEFILE_REPLACE_EXISTING) ? 1 : 0;

        SetFileAttributesW(f3, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f1); DeleteFileW(f2); DeleteFileW(f3); RemoveDirectoryW(dp);

        g_ret = 1; g_err = 0;
        ROW("cex=%d/%s mex=%d/%s mdir=%d/%s mmiss=%d/%s cro=%d/%s mrep=%d",
            c_ex, fe(e_ce, b1), m_ex, fe(e_me, b2),
            m_dir, fe(e_md, b3), m_miss, fe(e_mm, b4), c_ro, fe(e_cro, b5), m_rep);
    }

    /* S130-WO-24: FindFirstFileW empty, trailing \, *.* matches extensionless, FindNext EOF, FindClose invalid */
    if (CASE("S130-WO-24.k32_findfirstfile_empty_dot_wildcards_and_next")) {
        WCHAR dp[MAX_PATH], fnoext[MAX_PATH], pat[MAX_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h_emp, h_tr, h_all;
        DWORD e_emp, e_tr, e_nxt = 0, e_fc;
        int matched_noext = 0, fc_inv;
        char b1[16], b2[16], b3[16], b4[16];

        path_in(dp, L"s130_ff_dir");
        path_in(fnoext, L"s130_ff_dir\\noext");
        CreateDirectoryW(dp, NULL);
        write_file_bytes(fnoext, "z", 1);

        SetLastError(S130_SENT); h_emp = FindFirstFileW(L"", &fd); e_emp = GetLastError();
        if (h_emp != INVALID_HANDLE_VALUE) FindClose(h_emp);

        swprintf(pat, MAX_PATH, L"%ls\\", dp);
        SetLastError(S130_SENT); h_tr = FindFirstFileW(pat, &fd); e_tr = GetLastError();
        if (h_tr != INVALID_HANDLE_VALUE) FindClose(h_tr);

        swprintf(pat, MAX_PATH, L"%ls\\*.*", dp);
        h_all = FindFirstFileW(pat, &fd);
        if (h_all != INVALID_HANDLE_VALUE) {
            do {
                if (_wcsicmp(fd.cFileName, L"noext") == 0) matched_noext = 1;
            } while (FindNextFileW(h_all, &fd));
            e_nxt = GetLastError();
            FindClose(h_all);
        }

        SetLastError(S130_SENT); fc_inv = FindClose(INVALID_HANDLE_VALUE) ? 1 : 0; e_fc = GetLastError();

        DeleteFileW(fnoext); RemoveDirectoryW(dp);
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%s tr=%d/%s noext=%d nxt=%s fc=%d/%s",
            h_emp != INVALID_HANDLE_VALUE, fe(e_emp, b1),
            h_tr != INVALID_HANDLE_VALUE, fe(e_tr, b2),
            matched_noext, fe(e_nxt, b3), fc_inv, fe(e_fc, b4));
    }

    /* S130-WO-25: ReadFile EOF & WO handle, WriteFile 0B on RO handle, LockFile overlap & UnlockFile unlocked */
    if (CASE("S130-WO-25.k32_readfile_writefile_eof_and_validdata")) {
        WCHAR fp[MAX_PATH];
        HANDLE hr, hw, hr2;
        BYTE buf[8];
        DWORD nr = 99, nw = 99, e_eof, e_rwo, e_wro, e_w0ro, e_lk, e_ulk;
        int r_eof, r_rwo, r_wro, r_w0ro, r_lk1, r_lk2, r_ulk;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        path_in(fp, L"s130_rwlk.dat");
        write_file_bytes(fp, "abcd", 4);

        hr  = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        hw  = CreateFileW(fp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        hr2 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

        SetFilePointer(hr, 4, NULL, FILE_BEGIN);
        SetLastError(S130_SENT); r_eof = ReadFile(hr, buf, 4, &nr, NULL) ? 1 : 0; e_eof = GetLastError();

        SetLastError(S130_SENT); r_rwo = ReadFile(hw, buf, 4, &nr, NULL) ? 1 : 0; e_rwo = GetLastError();
        SetLastError(S130_SENT); r_wro = WriteFile(hr, "x", 1, &nw, NULL) ? 1 : 0; e_wro = GetLastError();
        SetLastError(S130_SENT); r_w0ro = WriteFile(hr, "x", 0, &nw, NULL) ? 1 : 0; e_w0ro = GetLastError();

        r_lk1 = LockFile(hr, 0, 0, 2, 0) ? 1 : 0;
        SetLastError(S130_SENT); r_lk2 = LockFile(hr2, 1, 0, 2, 0) ? 1 : 0; e_lk = GetLastError();
        SetLastError(S130_SENT); r_ulk = UnlockFile(hr, 10, 0, 2, 0) ? 1 : 0; e_ulk = GetLastError();
        UnlockFile(hr, 0, 0, 2, 0);

        CloseHandle(hr); CloseHandle(hw); CloseHandle(hr2);
        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("eof=%d/%s:%lu rwo=%d/%s wro=%d/%s w0ro=%d/%s lk=%d,%d/%s ulk=%d/%s",
            r_eof, fe(e_eof, b1), (unsigned long)nr,
            r_rwo, fe(e_rwo, b2), r_wro, fe(e_wro, b3), r_w0ro, fe(e_w0ro, b4),
            r_lk1, r_lk2, fe(e_lk, b5), r_ulk, fe(e_ulk, b6));
    }

    /* S130-WO-26: GetDiskFreeSpaceW, GetVolumeInformationW all-NULL, GetVolumePathNameW smallbuf, GetDriveTypeW */
    if (CASE("S130-WO-26.k32_getdiskfreespace_and_volinfo_root_forms")) {
        DWORD spc = 0, bps = 0, fc = 0, tc = 0, e_q, e_vp;
        WCHAR vp[4];
        int df_c, df_cn, df_nul, df_q, vi_nul, vp_sm;
        UINT dt_nul, dt_c, dt_cn, dt_sub;
        char b1[16], b2[16];

        df_c   = GetDiskFreeSpaceW(L"C:\\", &spc, &bps, &fc, &tc) ? 1 : 0;
        df_cn  = GetDiskFreeSpaceW(L"C:", &spc, &bps, &fc, &tc) ? 1 : 0;
        df_nul = GetDiskFreeSpaceW(NULL, &spc, &bps, &fc, &tc) ? 1 : 0;
        SetLastError(S130_SENT); df_q = GetDiskFreeSpaceW(L"Q:\\", &spc, &bps, &fc, &tc) ? 1 : 0; e_q = GetLastError();

        vi_nul = GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, NULL, 0) ? 1 : 0;

        SetLastError(S130_SENT); vp_sm = GetVolumePathNameW(L"C:\\Windows", vp, 2) ? 1 : 0; e_vp = GetLastError();

        dt_nul = GetDriveTypeW(NULL);
        dt_c   = GetDriveTypeW(L"C:\\");
        dt_cn  = GetDriveTypeW(L"C:");
        dt_sub = GetDriveTypeW(L"C:\\Windows\\");

        g_ret = 1; g_err = 0;
        ROW("df=%d,%d,%d,%d/%s vi=%d vp=%d/%s dt=%u,%u,%u,%u",
            df_c, df_cn, df_nul, df_q, fe(e_q, b1), vi_nul,
            vp_sm, fe(e_vp, b2), dt_nul, dt_c, dt_cn, dt_sub);
    }

    /* S130-WO-27: GetEnvironmentVariableW nSize=0/exact/exact+1, empty name, SetEnvironmentVariableW "=X" */
    if (CASE("S130-WO-27.k32_setenvironmentstrings_and_getenvvar_edge")) {
        WCHAR buf[16];
        DWORD n0, n3, n4, n_emp, e_emp, e_eq;
        int s_eq;
        char b1[16], b2[16];

        SetEnvironmentVariableW(L"S130_GV", L"ABC");
        n0 = GetEnvironmentVariableW(L"S130_GV", NULL, 0);
        n3 = GetEnvironmentVariableW(L"S130_GV", buf, 3);
        n4 = GetEnvironmentVariableW(L"S130_GV", buf, 4);

        SetLastError(S130_SENT); n_emp = GetEnvironmentVariableW(L"", buf, 16); e_emp = GetLastError();
        SetLastError(S130_SENT); s_eq = SetEnvironmentVariableW(L"A=B", L"1") ? 1 : 0; e_eq = GetLastError();

        SetEnvironmentVariableW(L"S130_GV", NULL);
        g_ret = 1; g_err = 0;
        ROW("n=%lu,%lu,%lu emp=%lu/%s eq=%d/%s",
            (unsigned long)n0, (unsigned long)n3, (unsigned long)n4,
            (unsigned long)n_emp, fe(e_emp, b1), s_eq, fe(e_eq, b2));
    }

    /* S130-WO-28: CreateFileW share=0 vs access=0, FILE_APPEND_DATA without WRITE_DATA, DELETE_ON_CLOSE */
    if (CASE("S130-WO-28.k32_createfile_share_conflict_and_append")) {
        WCHAR fp[MAX_PATH], fdel[MAX_PATH];
        HANDLE h1, h_conf, h_acc0, ha, hd;
        DWORD e_conf, nw = 0, nr = 0;
        char buf[16];
        int app_ok = 0, del_gone = 0;
        char b1[16];

        path_in(fp, L"s130_sh.dat");
        path_in(fdel, L"s130_doc.dat");
        write_file_bytes(fp, "AB", 2);

        h1 = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(S130_SENT);
        h_conf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        e_conf = GetLastError();
        h_acc0 = CreateFileW(fp, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h_conf != INVALID_HANDLE_VALUE) CloseHandle(h_conf);
        if (h_acc0 != INVALID_HANDLE_VALUE) CloseHandle(h_acc0);
        CloseHandle(h1);

        /* FILE_APPEND_DATA only: seek to 0, write "CD" -> must land at EOF -> "ABCD" */
        ha = CreateFileW(fp, FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (ha != INVALID_HANDLE_VALUE) {
            SetFilePointer(ha, 0, NULL, FILE_BEGIN);
            WriteFile(ha, "CD", 2, &nw, NULL);
            CloseHandle(ha);
        }
        ha = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        memset(buf, 0, sizeof buf);
        if (ha != INVALID_HANDLE_VALUE) {
            ReadFile(ha, buf, 8, &nr, NULL);
            CloseHandle(ha);
            app_ok = (nr == 4 && memcmp(buf, "ABCD", 4) == 0);
        }

        hd = CreateFileW(fdel, GENERIC_WRITE, FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        del_gone = (GetFileAttributesW(fdel) == INVALID_FILE_ATTRIBUTES);

        DeleteFileW(fp);
        g_ret = 1; g_err = 0;
        ROW("conf=%d/%s acc0=%d app=%d doc=%d",
            h_conf != INVALID_HANDLE_VALUE, fe(e_conf, b1),
            h_acc0 != INVALID_HANDLE_VALUE, app_ok, del_gone);
    }
}

/* ============================================================================
 * GROUP 4: Registry, Security, SIDs, SDs, EventLog, Services, Tokens (WO-29..40)
 * ============================================================================ */

static void grp_s130_reg_sec(int arg)
{
    WCHAR root_path[128];
    (void)arg;
    swprintf(root_path, 128, L"Software\\TitaniaS130_%lu", (unsigned long)GetCurrentProcessId());

    /* S130-WO-29: RegOpenKeyExW empty subkey L"" & NULL on HKCU, closed HKEY, RegCloseKey(NULL/HKCU) */
    if (CASE("S130-WO-29.advapi_reg_open_empty_subkey_and_null")) {
        HKEY hk1 = NULL, hk2 = NULL, hk3 = NULL;
        LSTATUS r_emp, r_nul, r_bad, r_cl_nul, r_cl_hkcu;

        r_emp = RegOpenKeyExW(HKEY_CURRENT_USER, L"", 0, KEY_READ, &hk1);
        r_nul = RegOpenKeyExW(HKEY_CURRENT_USER, NULL, 0, KEY_READ, &hk2);
        if (hk1) RegCloseKey(hk1);
        if (hk2) RegCloseKey(hk2);

        r_bad = RegOpenKeyExW((HKEY)(ULONG_PTR)0x123456u, L"", 0, KEY_READ, &hk3);
        r_cl_nul = RegCloseKey(NULL);
        r_cl_hkcu = RegCloseKey(HKEY_CURRENT_USER);

        g_ret = 1; g_err = 0;
        ROW("emp=%ld:%d nul=%ld:%d bad=%ld clnul=%ld clhkcu=%ld",
            (long)r_emp, hk1 != NULL, (long)r_nul, hk2 != NULL,
            (long)r_bad, (long)r_cl_nul, (long)r_cl_hkcu);
    }

    /* S130-WO-30: RegQueryInfoKeyW all-NULL optional out-params, exact counts, invalid HKEY */
    if (CASE("S130-WO-30.advapi_reg_queryinfokey_all_null_and_counts")) {
        HKEY hk = NULL, sub1 = NULL, sub2 = NULL;
        LSTATUS r_nul, r_cnt, r_bad;
        DWORD nsub = 99, maxsub = 99, nval = 99, maxvn = 99, maxvd = 99;
        DWORD dw = 42;

        RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegCreateKeyExW(hk, L"SubA", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub1, NULL);
        RegCreateKeyExW(hk, L"SubLonger", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub2, NULL);
        RegSetValueExW(hk, L"V1", 0, REG_DWORD, (const BYTE *)&dw, sizeof dw);
        RegSetValueExW(hk, L"ValName2", 0, REG_SZ, (const BYTE *)L"hello", 12);

        r_nul = RegQueryInfoKeyW(hk, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        r_cnt = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, &maxvn, &maxvd, NULL, NULL);
        r_bad = RegQueryInfoKeyW((HKEY)(ULONG_PTR)0x123456u, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);

        if (sub1) RegCloseKey(sub1);
        if (sub2) RegCloseKey(sub2);
        if (hk) RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);

        g_ret = 1; g_err = 0;
        ROW("nul=%ld cnt=%ld:%lu,%lu,%lu,%lu,%lu bad=%ld",
            (long)r_nul, (long)r_cnt, (unsigned long)nsub, (unsigned long)maxsub,
            (unsigned long)nval, (unsigned long)maxvn, (unsigned long)maxvd, (long)r_bad);
    }

    /* S130-WO-31: RegDeleteTreeW nonexistent & NULL subkey, RegCopyTreeW onto self/descendant, RegDeleteKeyW non-empty */
    if (CASE("S130-WO-31.advapi_reg_deletetree_nonexist_and_copytree_self")) {
        HKEY hk = NULL, sub = NULL;
        LSTATUS r_miss, r_delne, r_cpself, r_cpdesc, r_dt_nul;
        DWORD nsub = 99;

        RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegCreateKeyExW(hk, L"Child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL);

        r_miss   = RegDeleteTreeW(hk, L"NoSuchSubKeyS130");
        r_delne  = RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
        r_cpself = RegCopyTreeW(hk, NULL, hk);
        r_cpdesc = RegCopyTreeW(hk, NULL, sub);

        if (sub) RegCloseKey(sub);
        r_dt_nul = RegDeleteTreeW(hk, NULL);
        RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL);

        if (hk) RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);

        g_ret = 1; g_err = 0;
        ROW("miss=%ld delne=%ld cps=%ld cpd=%ld dtnul=%ld:%lu",
            (long)r_miss, (long)r_delne, (long)r_cpself, (long)r_cpdesc,
            (long)r_dt_nul, (unsigned long)nsub);
    }

    /* S130-WO-32: RegSetValueExW REG_SZ odd/non-NUL/0 bytes + RegQueryValueExW vs RegGetValueW + RegDeleteValueW miss */
    if (CASE("S130-WO-32.advapi_reg_set_query_sz_nul_and_expand")) {
        HKEY hk = NULL;
        const BYTE raw3[3] = { 'A', 0, 'B' };
        const WCHAR nonul[3] = { L'X', L'Y', L'Z' };
        BYTE out[32];
        DWORD ty = 0, cb_q3 = sizeof out, cb_qn = sizeof out, cb_q0 = sizeof out, cb_gv = sizeof out, cb_ex = sizeof out;
        LSTATUS r_s3, r_sn, r_s0, r_q3, r_qn, r_q0, r_gv, r_ex, r_dm;
        char ex_s[32];

        SetEnvironmentVariableW(L"S130_REG_EV", L"OK");
        RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);

        r_s3 = RegSetValueExW(hk, L"Odd", 0, REG_SZ, raw3, 3);
        r_sn = RegSetValueExW(hk, L"NoNul", 0, REG_SZ, (const BYTE *)nonul, 6);
        r_s0 = RegSetValueExW(hk, L"Zero", 0, REG_SZ, NULL, 0);
        RegSetValueExW(hk, L"Exp", 0, REG_EXPAND_SZ, (const BYTE *)L"%S130_REG_EV%", 28);

        r_q3 = RegQueryValueExW(hk, L"Odd", NULL, &ty, out, &cb_q3);
        r_qn = RegQueryValueExW(hk, L"NoNul", NULL, &ty, out, &cb_qn);
        r_q0 = RegQueryValueExW(hk, L"Zero", NULL, &ty, out, &cb_q0);
        memset(out, 0xCC, sizeof out);
        r_gv = RegGetValueW(hk, NULL, L"NoNul", RRF_RT_REG_SZ, NULL, out, &cb_gv);
        memset(out, 0, sizeof out);
        r_ex = RegGetValueW(hk, NULL, L"Exp", RRF_RT_REG_SZ, NULL, out, &cb_ex);
        w2a((const WCHAR *)out, ex_s, sizeof ex_s);
        r_dm = RegDeleteValueW(hk, L"NoSuchVal");

        if (hk) RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);
        SetEnvironmentVariableW(L"S130_REG_EV", NULL);

        g_ret = 1; g_err = 0;
        ROW("s=%ld,%ld,%ld q=%ld:%lu,%ld:%lu,%ld:%lu gv=%ld:%lu ex=%ld:%lu:%s dm=%ld",
            (long)r_s3, (long)r_sn, (long)r_s0,
            (long)r_q3, (unsigned long)cb_q3, (long)r_qn, (unsigned long)cb_qn, (long)r_q0, (unsigned long)cb_q0,
            (long)r_gv, (unsigned long)cb_gv, (long)r_ex, (unsigned long)cb_ex, ex_s, (long)r_dm);
    }

    /* S130-WO-33: RegEnumKeyExW & RegEnumValueW out-of-range, undersized name (234), lpData=NULL size query */
    if (CASE("S130-WO-33.advapi_reg_enumkey_enumvalue_bounds")) {
        HKEY hk = NULL, sub = NULL;
        WCHAR nm[32];
        DWORD cch, cb, ty;
        LSTATUS ek_ok, ek_sm, ek_eof, ev_sz, ev_sm, ev_eof;
        DWORD cch_sm, cb_sz;

        RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegCreateKeyExW(hk, L"LongSubKeyName", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL);
        if (sub) RegCloseKey(sub);
        RegSetValueExW(hk, L"LongValName", 0, REG_BINARY, (const BYTE *)"1234567", 7);

        cch = 32; ek_ok = RegEnumKeyExW(hk, 0, nm, &cch, NULL, NULL, NULL, NULL);
        cch_sm = 4; ek_sm = RegEnumKeyExW(hk, 0, nm, &cch_sm, NULL, NULL, NULL, NULL);
        cch = 32; ek_eof = RegEnumKeyExW(hk, 1, nm, &cch, NULL, NULL, NULL, NULL);

        cch = 32; cb_sz = 0; ty = 0;
        ev_sz = RegEnumValueW(hk, 0, nm, &cch, NULL, &ty, NULL, &cb_sz);
        cch = 4; cb = 0;
        ev_sm = RegEnumValueW(hk, 0, nm, &cch, NULL, &ty, NULL, &cb);
        cch = 32;
        ev_eof = RegEnumValueW(hk, 1, nm, &cch, NULL, NULL, NULL, NULL);

        if (hk) RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);

        g_ret = 1; g_err = 0;
        ROW("ek=%ld,sm:%ld:%lu,eof:%ld ev=sz:%ld:%lu:%lu,sm:%ld,eof:%ld",
            (long)ek_ok, (long)ek_sm, (unsigned long)cch_sm, (long)ek_eof,
            (long)ev_sz, (unsigned long)ty, (unsigned long)cb_sz, (long)ev_sm, (long)ev_eof);
    }

    /* S130-WO-34: LookupAccountNameW / LookupAccountSidW Everyone, SYSTEM, NT AUTHORITY\SYSTEM, cbSid=0, miss */
    if (CASE("S130-WO-34.advapi_lookup_account_name_sid_wellknown")) {
        BYTE sid[SECURITY_MAX_SID_SIZE], wsid[SECURITY_MAX_SID_SIZE];
        WCHAR dom[64], nm[64];
        DWORD cb, cb_sz, cch_d, cch_n, cch_nsz, e_sz, e_miss, e_lsz;
        SID_NAME_USE use1 = 0, use2 = 0, use3 = 0, use4 = 0;
        int r_sz, r_ev, r_sy, r_nts, r_miss, r_lsz, r_lok;
        char b1[16], b2[16], b3[16], nm_a[32];

        cb = 0; cch_d = 0;
        SetLastError(S130_SENT);
        r_sz = LookupAccountNameW(NULL, L"Everyone", NULL, &cb, NULL, &cch_d, &use1) ? 1 : 0;
        e_sz = GetLastError();
        cb_sz = cb;

        cb = sizeof sid; cch_d = 64;
        r_ev = LookupAccountNameW(NULL, L"Everyone", sid, &cb, dom, &cch_d, &use1) ? 1 : 0;

        cb = sizeof sid; cch_d = 64;
        r_sy = LookupAccountNameW(NULL, L"SYSTEM", sid, &cb, dom, &cch_d, &use2) ? 1 : 0;

        cb = sizeof sid; cch_d = 64;
        r_nts = LookupAccountNameW(NULL, L"NT AUTHORITY\\SYSTEM", sid, &cb, dom, &cch_d, &use3) ? 1 : 0;

        cb = sizeof sid; cch_d = 64;
        SetLastError(S130_SENT);
        r_miss = LookupAccountNameW(NULL, L"S130_NO_SUCH_USER_999", sid, &cb, dom, &cch_d, &use4) ? 1 : 0;
        e_miss = GetLastError();

        cb = sizeof wsid;
        CreateWellKnownSid(WinWorldSid, NULL, wsid, &cb);
        cch_n = 0; cch_d = 0;
        SetLastError(S130_SENT);
        r_lsz = LookupAccountSidW(NULL, wsid, NULL, &cch_n, NULL, &cch_d, &use4) ? 1 : 0;
        e_lsz = GetLastError();
        cch_nsz = cch_n;

        cch_n = 64; cch_d = 64; nm[0] = 0;
        r_lok = LookupAccountSidW(NULL, wsid, nm, &cch_n, dom, &cch_d, &use4) ? 1 : 0;
        w2a(nm, nm_a, sizeof nm_a);

        g_ret = 1; g_err = 0;
        ROW("sz=%d/%s:%d ev=%d:%d sy=%d:%d nts=%d:%d miss=%d/%s lsz=%d/%s:%d lok=%d:%d:%s",
            r_sz, fe(e_sz, b1), cb_sz > 0, r_ev, (int)use1, r_sy, (int)use2, r_nts, (int)use3,
            r_miss, fe(e_miss, b2), r_lsz, fe(e_lsz, b3), cch_nsz > 0, r_lok, (int)use4, nm_a);
    }

    /* S130-WO-35: EqualPrefixSid, GetSidSubAuthorityCount, CopySid undersized */
    if (CASE("S130-WO-35.advapi_equal_prefix_sid_and_subauth")) {
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID s1 = NULL, s2 = NULL, s3 = NULL;
        BYTE wsid[SECURITY_MAX_SID_SIZE], cpy[4];
        DWORD wcb = sizeof wsid, e_cp;
        int eq_same, eq_diffcnt, eq_world, cp_sm, cp_ok;
        BYTE cnt1 = 0, cnt3 = 0;
        char b1[16];

        AllocateAndInitializeSid(&nt_auth, 2, 32, 544, 0, 0, 0, 0, 0, 0, &s1);
        AllocateAndInitializeSid(&nt_auth, 2, 32, 545, 0, 0, 0, 0, 0, 0, &s2);
        AllocateAndInitializeSid(&nt_auth, 1, 32, 0, 0, 0, 0, 0, 0, 0, &s3);
        CreateWellKnownSid(WinWorldSid, NULL, wsid, &wcb);

        eq_same    = EqualPrefixSid(s1, s2) ? 1 : 0;
        eq_diffcnt = EqualPrefixSid(s1, s3) ? 1 : 0;
        eq_world   = EqualPrefixSid(s1, wsid) ? 1 : 0;
        cnt1 = *GetSidSubAuthorityCount(s1);
        cnt3 = *GetSidSubAuthorityCount(s3);

        SetLastError(S130_SENT);
        cp_sm = CopySid(4, cpy, s1) ? 1 : 0;
        e_cp = GetLastError();
        cp_ok = CopySid(sizeof wsid, wsid, s1) ? 1 : 0;

        FreeSid(s1); FreeSid(s2); FreeSid(s3);
        g_ret = 1; g_err = 0;
        ROW("eq=%d,%d,%d cnt=%u,%u cp=sm:%d/%s,ok:%d",
            eq_same, eq_diffcnt, eq_world, (unsigned)cnt1, (unsigned)cnt3,
            cp_sm, fe(e_cp, b1), cp_ok);
    }

    /* S130-WO-36: SD validation, bad revision, GetSecurityDescriptorLength, MakeSelfRelativeSD/MakeAbsoluteSD 0-buf */
    if (CASE("S130-WO-36.advapi_sd_valid_len_selfrel_zero_buf")) {
        SECURITY_DESCRIPTOR sd;
        BYTE rel[128], abs_sd[128], dacl[64], sacl[64], own[64], grp[64];
        DWORD e_rev, e_sr0, e_ab0;
        DWORD cb_rel = 0, cb_abs = 0, cb_d = 0, cb_s = 0, cb_o = 0, cb_g = 0, sd_len = 0;
        int r_badrev, r_init, v_ok, v_nul, r_sr0, r_sr1, r_ab0, r_ab1;
        char b1[16], b2[16], b3[16];

        SetLastError(S130_SENT);
        r_badrev = InitializeSecurityDescriptor(&sd, 2) ? 1 : 0;
        e_rev = GetLastError();

        r_init = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ? 1 : 0;
        v_ok   = IsValidSecurityDescriptor(&sd) ? 1 : 0;
        v_nul  = IsValidSecurityDescriptor(NULL) ? 1 : 0;
        sd_len = GetSecurityDescriptorLength(&sd);

        SetLastError(S130_SENT);
        r_sr0 = MakeSelfRelativeSD(&sd, NULL, &cb_rel) ? 1 : 0;
        e_sr0 = GetLastError();

        cb_rel = sizeof rel;
        r_sr1 = MakeSelfRelativeSD(&sd, rel, &cb_rel) ? 1 : 0;

        SetLastError(S130_SENT);
        r_ab0 = MakeAbsoluteSD(rel, NULL, &cb_abs, NULL, &cb_d, NULL, &cb_s, NULL, &cb_o, NULL, &cb_g) ? 1 : 0;
        e_ab0 = GetLastError();

        cb_abs = sizeof abs_sd; cb_d = sizeof dacl; cb_s = sizeof sacl; cb_o = sizeof own; cb_g = sizeof grp;
        r_ab1 = MakeAbsoluteSD(rel, abs_sd, &cb_abs, (PACL)dacl, &cb_d, (PACL)sacl, &cb_s, own, &cb_o, grp, &cb_g) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("rev=%d/%s init=%d v=%d,%d len=%lu sr0=%d/%s:%lu sr1=%d ab0=%d/%s:%d ab1=%d",
            r_badrev, fe(e_rev, b1), r_init, v_ok, v_nul, (unsigned long)sd_len,
            r_sr0, fe(e_sr0, b2), (unsigned long)cb_rel, r_sr1,
            r_ab0, fe(e_ab0, b3), cb_abs > 0, r_ab1);
    }

    /* S130-WO-37: OpenSCManagerW invalid DB, OpenServiceW nonexistent & invalid name, CloseServiceHandle(NULL) */
    if (CASE("S130-WO-37.advapi_scm_open_invalid_machine_and_db")) {
        SC_HANDLE scm_bad, scm, svc_miss, svc_bad;
        DWORD e_db, e_miss, e_sbad, e_cl;
        int r_cl;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S130_SENT);
        scm_bad = OpenSCManagerW(NULL, L"S130_BAD_DB", SC_MANAGER_CONNECT);
        e_db = GetLastError();
        if (scm_bad) CloseServiceHandle(scm_bad);

        scm = OpenSCManagerW(NULL, SERVICES_ACTIVE_DATABASEW, SC_MANAGER_CONNECT);
        e_miss = e_sbad = 0;
        svc_miss = svc_bad = NULL;
        if (scm) {
            SetLastError(S130_SENT);
            svc_miss = OpenServiceW(scm, L"S130_NoSuchService_999", SERVICE_QUERY_STATUS);
            e_miss = GetLastError();
            if (svc_miss) CloseServiceHandle(svc_miss);

            SetLastError(S130_SENT);
            svc_bad = OpenServiceW(scm, L"bad/svc\\name", SERVICE_QUERY_STATUS);
            e_sbad = GetLastError();
            if (svc_bad) CloseServiceHandle(svc_bad);

            CloseServiceHandle(scm);
        }

        SetLastError(S130_SENT);
        r_cl = CloseServiceHandle(NULL) ? 1 : 0;
        e_cl = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("db=%d/%s scm=%d miss=%d/%s sbad=%d/%s cl0=%d/%s",
            scm_bad != NULL, fe(e_db, b1), scm != NULL,
            svc_miss != NULL, fe(e_miss, b2), svc_bad != NULL, fe(e_sbad, b3),
            r_cl, fe(e_cl, b4));
    }

    /* S130-WO-38: RegisterEventSourceW / DeregisterEventSource(NULL) / OpenEventLogW / CloseEventLog(NULL) */
    if (CASE("S130-WO-38.advapi_eventlog_register_deregister_null")) {
        HANDLE hs, hl;
        int r_reg, r_dereg, r_dnul, r_open, r_cnul;
        DWORD e_dnul, e_cnul;
        char b1[16], b2[16];

        hs = RegisterEventSourceW(NULL, L"S130TestSource");
        r_reg = (hs != NULL);
        r_dereg = hs ? (DeregisterEventSource(hs) ? 1 : 0) : -1;

        SetLastError(S130_SENT);
        r_dnul = DeregisterEventSource(NULL) ? 1 : 0;
        e_dnul = GetLastError();

        hl = OpenEventLogW(NULL, L"Application");
        r_open = (hl != NULL);
        if (hl) CloseEventLog(hl);

        SetLastError(S130_SENT);
        r_cnul = CloseEventLog(NULL) ? 1 : 0;
        e_cnul = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("reg=%d dereg=%d dnul=%d/%s open=%d cnul=%d/%s",
            r_reg, r_dereg, r_dnul, fe(e_dnul, b1), r_open, r_cnul, fe(e_cnul, b2));
    }

    /* S130-WO-39: OpenProcessToken access=0 vs TOKEN_QUERY, LookupPrivilegeValueW/NameW undersized */
    if (CASE("S130-WO-39.advapi_open_process_token_and_priv_lookup")) {
        HANDLE t0 = NULL, tq = NULL;
        LUID luid;
        WCHAR pnm[64];
        DWORD cch, cch_sm, e_t0, e_miss, e_nsm;
        int r_t0, r_tq, r_dbg, r_miss, r_nsm, r_nok;
        char b1[16], b2[16], b3[16], p_a[32];

        SetLastError(S130_SENT);
        r_t0 = OpenProcessToken(GetCurrentProcess(), 0, &t0) ? 1 : 0;
        e_t0 = GetLastError();
        if (t0) CloseHandle(t0);

        r_tq = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tq) ? 1 : 0;
        if (tq) CloseHandle(tq);

        memset(&luid, 0, sizeof luid);
        r_dbg = LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid) ? 1 : 0;

        SetLastError(S130_SENT);
        r_miss = LookupPrivilegeValueW(NULL, L"SeS130FakePriv", &luid) ? 1 : 0;
        e_miss = GetLastError();

        LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid);
        cch_sm = 4;
        SetLastError(S130_SENT);
        r_nsm = LookupPrivilegeNameW(NULL, &luid, pnm, &cch_sm) ? 1 : 0;
        e_nsm = GetLastError();

        cch = 64; pnm[0] = 0;
        r_nok = LookupPrivilegeNameW(NULL, &luid, pnm, &cch) ? 1 : 0;
        w2a(pnm, p_a, sizeof p_a);

        g_ret = 1; g_err = 0;
        ROW("t0=%d/%s tq=%d dbg=%d miss=%d/%s nsm=%d/%s:%lu nok=%d:%s",
            r_t0, fe(e_t0, b1), r_tq, r_dbg, r_miss, fe(e_miss, b2),
            r_nsm, fe(e_nsm, b3), (unsigned long)cch_sm, r_nok, p_a);
    }

    /* S130-WO-40: RegFlushKey, RegCreateKeyExW disposition 1 vs 2, RegSetKeyValueW / RegDeleteKeyValueW */
    if (CASE("S130-WO-40.advapi_reg_flush_notify_and_disable_refl")) {
        HKEY hk1 = NULL, hk2 = NULL;
        DWORD disp1 = 0, disp2 = 0;
        LSTATUS r_fl_ok, r_fl_0, r_c1, r_c2, r_skv, r_dkv1, r_dkv2;

        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);
        r_fl_ok = RegFlushKey(HKEY_CURRENT_USER);
        r_fl_0  = RegFlushKey(NULL);

        r_c1 = RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk1, &disp1);
        r_c2 = RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk2, &disp2);

        r_skv  = RegSetKeyValueW(hk1, L"SubK", L"KV", REG_SZ, L"v", 4);
        r_dkv1 = RegDeleteKeyValueW(hk1, L"SubK", L"KV");
        r_dkv2 = RegDeleteKeyValueW(hk1, L"SubK", L"KV");

        if (hk2) RegCloseKey(hk2);
        if (hk1) RegCloseKey(hk1);
        RegDeleteTreeW(HKEY_CURRENT_USER, root_path);

        g_ret = 1; g_err = 0;
        ROW("fl=%ld,%ld c=%ld:%lu,%ld:%lu kv=%ld,%ld,%ld",
            (long)r_fl_ok, (long)r_fl_0, (long)r_c1, (unsigned long)disp1,
            (long)r_c2, (unsigned long)disp2, (long)r_skv, (long)r_dkv1, (long)r_dkv2);
    }
}

/* ============================================================================
 * GROUP 5: User32 / Windowing / Messaging / Focus / HitTest / Clipboard (WO-41..54)
 * ============================================================================ */

static void grp_s130_user32(int arg)
{
    WCHAR cls[64];
    (void)arg;
    swprintf(cls, 64, L"S130_U32_Cls_%lu", (unsigned long)GetCurrentProcessId());
    s130_reg_class(cls, 8, 8);

    /* S130-WO-41: GetClassNameW/A nMaxCount=0, 1, 4, -1, and invalid HWND */
    if (CASE("S130-WO-41.u32_getclassname_nmax0_1_and_invalid")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        WCHAR wb[16];
        char ab[16], s4[16];
        int r0, r1, r4, rm1, rinv, a0, a1, a4;
        DWORD e0, e1, einv;
        int nul1 = -1;
        char b1[16], b2[16], b3[16];

        wb[0] = L'Q'; wb[1] = L'Q';
        SetLastError(S130_SENT); r0 = GetClassNameW(hw, wb, 0); e0 = GetLastError();
        wb[0] = L'Q'; wb[1] = L'Q';
        SetLastError(S130_SENT); r1 = GetClassNameW(hw, wb, 1); e1 = GetLastError();
        nul1 = (int)wb[0];
        r4 = GetClassNameW(hw, wb, 4);
        w2a(wb, s4, sizeof s4);
        rm1 = GetClassNameW(hw, wb, -1);
        SetLastError(S130_SENT); rinv = GetClassNameW((HWND)(ULONG_PTR)0x123456u, wb, 16); einv = GetLastError();

        a0 = GetClassNameA(hw, ab, 0);
        a1 = GetClassNameA(hw, ab, 1);
        a4 = GetClassNameA(hw, ab, 4);

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("w=0:%d/%s,1:%d/%s:%d,4:%d:%s,m1:%d,inv:%d/%s a=%d,%d,%d",
            r0, fe(e0, b1), r1, fe(e1, b2), nul1, r4, s4, rm1,
            rinv, fe(einv, b3), a0, a1, a4);
    }

    /* S130-WO-42: GetClassLongPtrW / SetClassLongPtrW out-of-range index (1413), extra bytes, invalid HWND */
    if (CASE("S130-WO-42.u32_getclasslongptr_invalid_index_and_hwnd")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        ULONG_PTR g_hi, g_lo, g_ex, g_inv, s_bad, s_ok, g_ok;
        DWORD e_hi, e_lo, e_inv, e_sbad;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S130_SENT); g_hi = GetClassLongPtrW(hw, 999); e_hi = GetLastError();
        SetLastError(S130_SENT); g_lo = GetClassLongPtrW(hw, -100); e_lo = GetLastError();
        g_ex = GetClassLongPtrW(hw, GCL_CBCLSEXTRA);
        SetLastError(S130_SENT); g_inv = GetClassLongPtrW((HWND)(ULONG_PTR)0x123456u, GCL_STYLE); e_inv = GetLastError();
        SetLastError(S130_SENT); s_bad = SetClassLongPtrW(hw, 999, 1); e_sbad = GetLastError();

        SetLastError(0);
        s_ok = SetClassLongPtrW(hw, 0, 0x5A5Au);
        g_ok = GetClassLongPtrW(hw, 0);

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("hi=%u/%s lo=%u/%s ex=%lu inv=%u/%s sbad=%u/%s ok=%u:%lX",
            (unsigned)(g_hi != 0), fe(e_hi, b1),
            (unsigned)(g_lo != 0), fe(e_lo, b2),
            (unsigned long)g_ex, (unsigned)(g_inv != 0), fe(e_inv, b3),
            (unsigned)(s_bad != 0), fe(e_sbad, b4),
            (unsigned)(s_ok != 0), (unsigned long)g_ok);
    }

    /* S130-WO-43: Get/SetWindowLongPtrW SetLastError(0) idiom on 0 return, invalid HWND (1400) & index (1413) */
    if (CASE("S130-WO-43.u32_windowlongptr_lasterr_zero_idiom")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        LONG_PTR g_inv, s1, s2, g_oob;
        DWORD e_inv, e_s1, e_s2, e_oob;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S130_SENT); g_inv = GetWindowLongPtrW((HWND)(ULONG_PTR)0x123456u, GWL_STYLE); e_inv = GetLastError();

        /* Classic Win32 SetLastError(0) idiom: prev value is 0 -> must return 0 AND keep LastError == 0 */
        SetLastError(0);
        s1 = SetWindowLongPtrW(hw, GWLP_USERDATA, 0x1234);
        e_s1 = GetLastError();

        SetLastError(S130_SENT);
        s2 = SetWindowLongPtrW(hw, GWLP_USERDATA, 0);
        e_s2 = GetLastError();

        SetLastError(S130_SENT);
        g_oob = GetWindowLongPtrW(hw, 64);
        e_oob = GetLastError();

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("inv=%ld/%s s1=%ld/%lu s2=%lX/%s oob=%ld/%s",
            (long)g_inv, fe(e_inv, b1), (long)s1, (unsigned long)e_s1,
            (unsigned long)s2, fe(e_s2, b2), (long)g_oob, fe(e_oob, b3));
        (void)b4;
    }

    /* S130-WO-44: ShowWindow (prev visibility) & EnableWindow (prev DISABLED state!) + invalid HWND */
    if (CASE("S130-WO-44.u32_showwindow_and_enablewindow_prev_state")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        int sw1, sw2, sw3, sw4, sw_inv, en1, en2, en3, en4, en_inv;
        DWORD e_sw, e_en;
        char b1[16], b2[16];

        sw1 = ShowWindow(hw, SW_HIDE) ? 1 : 0;   /* hidden -> 0 */
        sw2 = ShowWindow(hw, SW_SHOWNA) ? 1 : 0; /* hidden -> 0 */
        sw3 = ShowWindow(hw, SW_SHOWNA) ? 1 : 0; /* visible -> 1 */
        sw4 = ShowWindow(hw, SW_HIDE) ? 1 : 0;   /* visible -> 1 */
        SetLastError(S130_SENT); sw_inv = ShowWindow((HWND)(ULONG_PTR)0x123456u, SW_SHOW) ? 1 : 0; e_sw = GetLastError();

        en1 = EnableWindow(hw, FALSE) ? 1 : 0; /* previously enabled -> 0 */
        en2 = EnableWindow(hw, FALSE) ? 1 : 0; /* previously disabled -> 1 */
        en3 = EnableWindow(hw, TRUE) ? 1 : 0;  /* previously disabled -> 1 */
        en4 = EnableWindow(hw, TRUE) ? 1 : 0;  /* previously enabled -> 0 */
        SetLastError(S130_SENT); en_inv = EnableWindow((HWND)(ULONG_PTR)0x123456u, TRUE) ? 1 : 0; e_en = GetLastError();

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("sw=%d,%d,%d,%d inv=%d/%s en=%d,%d,%d,%d inv=%d/%s",
            sw1, sw2, sw3, sw4, sw_inv, fe(e_sw, b1),
            en1, en2, en3, en4, en_inv, fe(e_en, b2));
    }

    /* S130-WO-45: SetFocus(NULL)/disabled/invalid & SetActiveWindow(NULL)/invalid */
    if (CASE("S130-WO-45.u32_setfocus_setactive_null_and_disabled")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP | WS_DISABLED, 0, 0, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND f_nul, f_get, f_dis, f_inv, a_nul, a_inv;
        DWORD e_finv, e_ainv;
        char b1[16], b2[16];

        f_nul = SetFocus(NULL);
        f_get = GetFocus();
        f_dis = SetFocus(hw);
        SetLastError(S130_SENT); f_inv = SetFocus((HWND)(ULONG_PTR)0x123456u); e_finv = GetLastError();

        a_nul = SetActiveWindow(NULL);
        SetLastError(S130_SENT); a_inv = SetActiveWindow((HWND)(ULONG_PTR)0x123456u); e_ainv = GetLastError();

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("fnul=%d fget=%d fdis=%d finv=%d/%s anul=%d ainv=%d/%s",
            f_nul != NULL, f_get != NULL, f_dis != NULL,
            f_inv != NULL, fe(e_finv, b1), a_nul != NULL,
            a_inv != NULL, fe(e_ainv, b2));
    }

    /* S130-WO-46: ChildWindowFromPoint / ChildWindowFromPointEx (SKIPINVISIBLE, SKIPDISABLED, outside, empty) */
    if (CASE("S130-WO-46.u32_childwindowfrompointex_and_windowfrompoint")) {
        HWND par = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND c_hid = CreateWindowExW(0, cls, L"", WS_CHILD, 10, 10, 50, 50, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND c_dis = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | WS_DISABLED, 10, 10, 50, 50, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND c_vis = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, par, NULL, GetModuleHandleW(NULL), NULL);
        POINT pt_in = { 20, 20 }, pt_empty = { 150, 150 }, pt_out = { 250, 250 };
        HWND r_all, r_ski, r_skid, r_emp, r_out;

        r_all  = ChildWindowFromPointEx(par, pt_in, CWP_ALL);
        r_ski  = ChildWindowFromPointEx(par, pt_in, CWP_SKIPINVISIBLE);
        r_skid = ChildWindowFromPointEx(par, pt_in, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED);
        r_emp  = ChildWindowFromPointEx(par, pt_empty, CWP_ALL);
        r_out  = ChildWindowFromPointEx(par, pt_out, CWP_ALL);

        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("all=%d ski=%d skid=%d emp=%d out=%d",
            r_all == c_hid, r_ski == c_dis, r_skid == c_vis, r_emp == par, r_out == NULL);
    }

    /* S130-WO-47: GetWindowRect / GetClientRect on 0x0 child, minimized, invalid HWND + AdjustWindowRect */
    if (CASE("S130-WO-47.u32_windowrect_clientrect_0x0_min_invalid")) {
        HWND par = CreateWindowExW(0, cls, L"", WS_OVERLAPPEDWINDOW, 10, 20, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND zch = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE, 5, 5, 0, 0, par, NULL, GetModuleHandleW(NULL), NULL);
        RECT wr, cr, mrc, adj;
        int r_wrz, r_crz, r_wri, r_cri, r_adj;
        DWORD e_wi, e_ci;
        char b1[16], b2[16];

        memset(&wr, 0x77, sizeof wr); memset(&cr, 0x77, sizeof cr);
        r_wrz = GetWindowRect(zch, &wr) ? 1 : 0;
        r_crz = GetClientRect(zch, &cr) ? 1 : 0;

        ShowWindow(par, SW_MINIMIZE);
        memset(&mrc, 0x77, sizeof mrc);
        GetClientRect(par, &mrc);

        SetLastError(S130_SENT); r_wri = GetWindowRect((HWND)(ULONG_PTR)0x123456u, &wr) ? 1 : 0; e_wi = GetLastError();
        SetLastError(S130_SENT); r_cri = GetClientRect((HWND)(ULONG_PTR)0x123456u, &cr) ? 1 : 0; e_ci = GetLastError();

        adj.left = 0; adj.top = 0; adj.right = 100; adj.bottom = 100;
        r_adj = AdjustWindowRect(&adj, WS_POPUP, FALSE) ? 1 : 0;

        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("z=%d:%ldx%ld,%d:%ldx%ld min=%ld,%ld,%ld,%ld inv=%d/%s,%d/%s adj=%d:%ld,%ld,%ld,%ld",
            r_wrz, (long)(wr.right - wr.left), (long)(wr.bottom - wr.top),
            r_crz, (long)(cr.right - cr.left), (long)(cr.bottom - cr.top),
            (long)mrc.left, (long)mrc.top, (long)mrc.right, (long)mrc.bottom,
            r_wri, fe(e_wi, b1), r_cri, fe(e_ci, b2),
            r_adj, (long)adj.left, (long)adj.top, (long)adj.right, (long)adj.bottom);
    }

    /* S130-WO-48: SendMessageW/PostMessageW WM_NULL, invalid HWND (1400), PostThreadMessageW bad TID (1444) & self */
    if (CASE("S130-WO-48.u32_send_post_wmnull_and_postthread_badtid")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
        MSG msg;
        LRESULT s_ok, s_inv;
        int p_ok, p_inv, pt_bad, pt_self, got_self = 0;
        DWORD e_si, e_pi, e_pt;
        char b1[16], b2[16], b3[16];

        /* Ensure thread message queue exists */
        PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);

        s_ok = SendMessageW(hw, WM_NULL, 0, 0);
        p_ok = PostMessageW(hw, WM_NULL, 0, 0) ? 1 : 0;
        while (PeekMessageW(&msg, hw, WM_NULL, WM_NULL, PM_REMOVE)) {}

        SetLastError(S130_SENT); s_inv = SendMessageW((HWND)(ULONG_PTR)0x123456u, WM_NULL, 0, 0); e_si = GetLastError();
        SetLastError(S130_SENT); p_inv = PostMessageW((HWND)(ULONG_PTR)0x123456u, WM_NULL, 0, 0) ? 1 : 0; e_pi = GetLastError();
        SetLastError(S130_SENT); pt_bad = PostThreadMessageW(0x7FFFFFFFu, WM_USER + 1, 0, 0) ? 1 : 0; e_pt = GetLastError();

        pt_self = PostThreadMessageW(GetCurrentThreadId(), WM_USER + 55, 11, 22) ? 1 : 0;
        if (PeekMessageW(&msg, (HWND)-1, WM_USER + 55, WM_USER + 55, PM_REMOVE))
            got_self = (msg.hwnd == NULL && msg.wParam == 11 && msg.lParam == 22);

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("s=%ld p=%d inv=s:%ld/%s,p:%d/%s ptb=%d/%s pts=%d:%d",
            (long)s_ok, p_ok, (long)s_inv, fe(e_si, b1), p_inv, fe(e_pi, b2),
            pt_bad, fe(e_pt, b3), pt_self, got_self);
    }

    /* S130-WO-49: RegisterWindowMessageW empty string, NULL, case-insensitivity, A/W parity */
    if (CASE("S130-WO-49.u32_registerwindowmessage_empty_case_and_atom")) {
        UINT m_emp, m_nul, m1, m2, ma;
        DWORD e_emp, e_nul;
        char b1[16], b2[16];

        SetLastError(S130_SENT); m_emp = RegisterWindowMessageW(L""); e_emp = GetLastError();
        SetLastError(S130_SENT); m_nul = RegisterWindowMessageW(NULL); e_nul = GetLastError();

        m1 = RegisterWindowMessageW(L"S130_WinMsg_AbC");
        m2 = RegisterWindowMessageW(L"s130_winmsg_abc");
        ma = RegisterWindowMessageA("S130_WINMSG_ABC");

        g_ret = 1; g_err = 0;
        ROW("emp=%u/%s nul=%u/%s rng=%d eq=%d,%d",
            m_emp, fe(e_emp, b1), m_nul, fe(e_nul, b2),
            (m1 >= 0xC000 && m1 <= 0xFFFF), m1 == m2, m1 == ma);
    }

    /* S130-WO-50: CharLowerBuffW/CharUpperBuffW cch=0 & IsCharAlpha/AlphaNumeric/Lower/Upper */
    if (CASE("S130-WO-50.u32_char_lower_upper_buff_cch0_and_ischar")) {
        WCHAR s1[8] = L"AbC12", s2[8] = L"AbC12";
        DWORD n0l, n0u, nl, nu;
        char a1[16], a2[16];
        int ia, ian, il, iu;

        n0l = CharLowerBuffW(s1, 0);
        n0u = CharUpperBuffW(s2, 0);
        nl  = CharLowerBuffW(s1, 5);
        nu  = CharUpperBuffW(s2, 5);
        w2a(s1, a1, sizeof a1);
        w2a(s2, a2, sizeof a2);

        ia  = (IsCharAlphaW(L'A') ? 1 : 0) | ((IsCharAlphaW(L'5') ? 1 : 0) << 1)
            | ((IsCharAlphaW(L'_') ? 1 : 0) << 2) | ((IsCharAlphaW(0x00E9) ? 1 : 0) << 3);
        ian = (IsCharAlphaNumericW(L'A') ? 1 : 0) | ((IsCharAlphaNumericW(L'5') ? 1 : 0) << 1)
            | ((IsCharAlphaNumericW(L'_') ? 1 : 0) << 2) | ((IsCharAlphaNumericW(L' ') ? 1 : 0) << 3);
        il  = (IsCharLowerW(L'z') ? 1 : 0) | ((IsCharLowerW(L'Z') ? 1 : 0) << 1) | ((IsCharLowerW(L'5') ? 1 : 0) << 2);
        iu  = (IsCharUpperW(L'Z') ? 1 : 0) | ((IsCharUpperW(L'z') ? 1 : 0) << 1) | ((IsCharUpperW(L'5') ? 1 : 0) << 2);

        g_ret = 1; g_err = 0;
        ROW("z=%lu,%lu lo=%lu:%s up=%lu:%s is=%X,%X,%X,%X",
            (unsigned long)n0l, (unsigned long)n0u, (unsigned long)nl, a1, (unsigned long)nu, a2,
            ia, ian, il, iu);
    }

    /* S130-WO-51: DrawTextW DT_CALCRECT empty string / cch=0 / -1 / NULL / multiline + DrawTextExW bad cbSize */
    if (CASE("S130-WO-51.u32_drawtext_calcrect_empty_zero_neg1")) {
        HDC hdc = CreateCompatibleDC(NULL);
        RECT r_em1 = { 0, 0, 0, 0 }, r_em0 = { 0, 0, 0, 0 }, r_hi = { 0, 0, 0, 0 }, r_ml = { 0, 0, 0, 0 }, r_n0 = { 0, 0, 0, 0 };
        int h_em1, h_em0, h_hi, h_ml, h_n0, h_exbad;
        DRAWTEXTPARAMS dtp;

        h_em1 = DrawTextW(hdc, L"", -1, &r_em1, DT_CALCRECT);
        h_em0 = DrawTextW(hdc, L"", 0, &r_em0, DT_CALCRECT);
        h_hi  = DrawTextW(hdc, L"Hello", -1, &r_hi, DT_CALCRECT | DT_SINGLELINE);
        h_ml  = DrawTextW(hdc, L"A\nB", -1, &r_ml, DT_CALCRECT);
        h_n0  = DrawTextW(hdc, NULL, 0, &r_n0, DT_CALCRECT);

        memset(&dtp, 0, sizeof dtp);
        dtp.cbSize = 4; /* invalid */
        h_exbad = DrawTextExW(hdc, (LPWSTR)L"Hi", -1, &r_hi, DT_CALCRECT, &dtp);

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("em1=%d:%ld em0=%d:%ld hi=%d:%d ml=%d:%d n0=%d exbad=%d",
            h_em1, (long)r_em1.right, h_em0, (long)r_em0.right,
            h_hi > 0, r_hi.right > 0 && r_hi.bottom == h_hi,
            h_ml > h_hi, r_ml.bottom == h_ml, h_n0, h_exbad);
    }

    /* S130-WO-52: PeekMessageW range filter, inverted filter, GetQueueStatus, invalid HWND */
    if (CASE("S130-WO-52.u32_getmessage_peekmessage_filter_and_qs")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
        MSG m;
        int f_nr, f_rm, f_inv_rng, f_badh, drained = 0;
        UINT m_got = 0;
        DWORD qs, e_badh;
        char b1[16];

        PostMessageW(hw, WM_USER + 10, 1, 0);
        PostMessageW(hw, WM_USER + 20, 2, 0);
        PostMessageW(hw, WM_USER + 30, 3, 0);
        qs = GetQueueStatus(QS_POSTMESSAGE);

        f_nr = PeekMessageW(&m, hw, WM_USER + 20, WM_USER + 20, PM_NOREMOVE) ? 1 : 0;
        f_rm = PeekMessageW(&m, hw, WM_USER + 20, WM_USER + 20, PM_REMOVE) ? 1 : 0;
        if (f_rm) m_got = m.message;

        f_inv_rng = PeekMessageW(&m, hw, WM_USER + 30, WM_USER + 10, PM_NOREMOVE) ? 1 : 0;
        SetLastError(S130_SENT);
        f_badh = PeekMessageW(&m, (HWND)(ULONG_PTR)0x123456u, 0, 0, PM_NOREMOVE) ? 1 : 0;
        e_badh = GetLastError();

        while (PeekMessageW(&m, hw, WM_USER + 10, WM_USER + 30, PM_REMOVE)) drained++;
        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("qs=%d nr=%d rm=%d:%u invrng=%d badh=%d/%s dr=%d",
            (qs & QS_POSTMESSAGE) != 0, f_nr, f_rm, m_got - WM_USER,
            f_inv_rng, f_badh, fe(e_badh, b1), drained);
    }

    /* S130-WO-53: Clipboard Open/Empty/Owner/Count/Set/AutoSynth/InvalidOwner */
    if (CASE("S130-WO-53.u32_clipboard_format_count_empty_and_bad_owner")) {
        HWND hw = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
        int op_bad, op_ok = 0, emp = 0, own_eq = 0, cnt0 = -1, av_u = 0, av_a = 0;
        DWORD e_bad;
        char b1[16];

        SetLastError(S130_SENT);
        op_bad = OpenClipboard((HWND)(ULONG_PTR)0x123456u) ? 1 : 0;
        e_bad = GetLastError();

        if (OpenClipboard(hw)) {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 10);
            WCHAR *p = hg ? (WCHAR *)GlobalLock(hg) : NULL;
            op_ok = 1;
            emp = EmptyClipboard() ? 1 : 0;
            own_eq = (GetClipboardOwner() == hw);
            cnt0 = CountClipboardFormats();
            if (p) { wcscpy(p, L"S130"); GlobalUnlock(hg); }
            if (hg && !SetClipboardData(CF_UNICODETEXT, hg)) GlobalFree(hg);
            av_u = IsClipboardFormatAvailable(CF_UNICODETEXT) ? 1 : 0;
            av_a = IsClipboardFormatAvailable(CF_TEXT) ? 1 : 0;
            EmptyClipboard();
            CloseClipboard();
        }

        DestroyWindow(hw);
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%s op=%d emp=%d own=%d c0=%d av=%d,%d",
            op_bad, fe(e_bad, b1), op_ok, emp, own_eq, cnt0, av_u, av_a);
    }

    /* S130-WO-54: GetWindow (GW_CHILD/HWNDFIRST/HWNDLAST/HWNDNEXT/HWNDPREV/OWNER/invalid cmd) & GetTopWindow */
    if (CASE("S130-WO-54.u32_getwindow_gw_navigation_and_zorder")) {
        HWND par = CreateWindowExW(0, cls, L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND c1 = CreateWindowExW(0, cls, L"", WS_CHILD, 0, 0, 10, 10, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND c2 = CreateWindowExW(0, cls, L"", WS_CHILD, 0, 0, 10, 10, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND c3 = CreateWindowExW(0, cls, L"", WS_CHILD, 0, 0, 10, 10, par, NULL, GetModuleHandleW(NULL), NULL);
        HWND g_ch, g_nxt, g_prv, g_fst, g_lst, g_top_p, g_top_c, g_inv, g_badcmd;
        DWORD e_inv, e_cmd;
        char b1[16], b2[16];

        g_ch  = GetWindow(par, GW_CHILD);
        g_nxt = GetWindow(c1, GW_HWNDNEXT);
        g_prv = GetWindow(c3, GW_HWNDPREV);
        g_fst = GetWindow(c2, GW_HWNDFIRST);
        g_lst = GetWindow(c2, GW_HWNDLAST);
        g_top_p = GetTopWindow(par);
        g_top_c = GetTopWindow(c1);

        SetLastError(S130_SENT); g_inv = GetWindow((HWND)(ULONG_PTR)0x123456u, GW_CHILD); e_inv = GetLastError();
        SetLastError(S130_SENT); g_badcmd = GetWindow(par, 99); e_cmd = GetLastError();

        DestroyWindow(par);
        g_ret = 1; g_err = 0;
        ROW("ch=%d nxt=%d prv=%d fst=%d lst=%d top=%d,%d inv=%d/%s cmd=%d/%s",
            g_ch == c1, g_nxt == c2, g_prv == c2, g_fst == c1, g_lst == c3,
            g_top_p == c1, g_top_c == NULL,
            g_inv != NULL, fe(e_inv, b1), g_badcmd != NULL, fe(e_cmd, b2));
    }

    UnregisterClassW(cls, GetModuleHandleW(NULL));
}

/* ============================================================================
 * GROUP 6: GDI / GDI+ / WIC / DirectWrite / Imaging (WO-55..68)
 * ============================================================================ */

static const GUID S130_CLSID_WICFactory = { 0xCACAF262, 0x9370, 0x4615, { 0xA1, 0x3B, 0x9F, 0x55, 0x39, 0xDA, 0x4C, 0x0A } };
static const GUID S130_IID_IWICFactory  = { 0xEC5EC8A9, 0xC395, 0x4314, { 0x9C, 0x77, 0x54, 0xD7, 0xA9, 0x35, 0xFF, 0x70 } };
static const GUID S130_IID_IWICPixInfo  = { 0xE8EDA601, 0x3D48, 0x431A, { 0xAB, 0x44, 0x69, 0x05, 0x9B, 0xE8, 0x8B, 0xBE } };
static const GUID S130_WIC_32BGRA       = { 0x6FDDC324, 0x4E03, 0x4BFE, { 0xB1, 0x85, 0x3D, 0x77, 0x76, 0x8D, 0xC9, 0x0F } };
static const GUID S130_IID_IDWriteFac   = { 0xB859EE5A, 0xD838, 0x4B5B, { 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48 } };

typedef struct { INT x, y, w, h; } S130_WICRECT;
typedef struct {
    float left, top, width, widthIncWs, height, layoutW, layoutH;
    UINT32 maxBidi, lineCount;
} S130_DW_METRICS;

static void grp_s130_gdi(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* S130-WO-55: CreateCompatibleDC(NULL) default 1x1 mono bitmap & stock objects */
    if (CASE("S130-WO-55.gdi_compatdc_default_objects_and_stock")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HGDIOBJ obmp, ofnt, open, obru, opal;
        BITMAP bm;
        int tb, tf, tp, tbr, tpa;

        obmp = GetCurrentObject(hdc, OBJ_BITMAP);
        ofnt = GetCurrentObject(hdc, OBJ_FONT);
        open = GetCurrentObject(hdc, OBJ_PEN);
        obru = GetCurrentObject(hdc, OBJ_BRUSH);
        opal = GetCurrentObject(hdc, OBJ_PAL);

        memset(&bm, 0, sizeof bm);
        if (obmp) GetObjectW(obmp, sizeof bm, &bm);
        tb  = (int)GetObjectType(obmp);
        tf  = (int)GetObjectType(ofnt);
        tp  = (int)GetObjectType(open);
        tbr = (int)GetObjectType(obru);
        tpa = (int)GetObjectType(opal);

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("bm=%ldx%ld/%u/%u stk=%d,%d,%d,%d typ=%d,%d,%d,%d,%d",
            (long)bm.bmWidth, (long)bm.bmHeight, (unsigned)bm.bmPlanes, (unsigned)bm.bmBitsPixel,
            ofnt == GetStockObject(SYSTEM_FONT), open == GetStockObject(BLACK_PEN),
            obru == GetStockObject(WHITE_BRUSH), opal == GetStockObject(DEFAULT_PALETTE),
            tb, tf, tp, tbr, tpa);
    }

    /* S130-WO-56: DeleteObject on stock objects (TRUE & stays valid!), GetStockObject(999/-1), double DeleteObject */
    if (CASE("S130-WO-56.gdi_deleteobject_stock_and_getstockobject_bad")) {
        HGDIOBJ swb = GetStockObject(WHITE_BRUSH);
        HGDIOBJ sbp = GetStockObject(BLACK_PEN);
        HGDIOBJ ssf = GetStockObject(SYSTEM_FONT);
        HGDIOBJ bad1, bad2;
        HBRUSH br = CreateSolidBrush(RGB(10, 20, 30));
        int d_wb, d_bp, d_sf, d_nul, d_br1, d_br2;
        DWORD t_wb, t_bp, t_sf, t_br_after;

        d_wb = DeleteObject(swb) ? 1 : 0;
        d_bp = DeleteObject(sbp) ? 1 : 0;
        d_sf = DeleteObject(ssf) ? 1 : 0;
        t_wb = GetObjectType(swb);
        t_bp = GetObjectType(sbp);
        t_sf = GetObjectType(ssf);

        bad1 = GetStockObject(999);
        bad2 = GetStockObject(-1);
        d_nul = DeleteObject(NULL) ? 1 : 0;

        d_br1 = DeleteObject(br) ? 1 : 0;
        d_br2 = DeleteObject(br) ? 1 : 0;
        t_br_after = GetObjectType(br);

        g_ret = 1; g_err = 0;
        ROW("stk=%d:%lu,%d:%lu,%d:%lu bad=%d,%d d0=%d dbl=%d,%d:%lu",
            d_wb, (unsigned long)t_wb, d_bp, (unsigned long)t_bp, d_sf, (unsigned long)t_sf,
            bad1 != NULL, bad2 != NULL, d_nul, d_br1, d_br2, (unsigned long)t_br_after);
    }

    /* S130-WO-57: SetBkMode/SetBkColor/SetTextColor/SetROP2/SetMapMode/SetPolyFillMode/SetStretchBltMode invalid & prev */
    if (CASE("S130-WO-57.gdi_set_attrs_invalid_and_return_prev")) {
        HDC hdc = CreateCompatibleDC(NULL);
        int bm1, bm_bad, r2_ok, r2_0, r2_17, mm_ok, mm_0, mm_99, pf_ok, pf_0, pf_3, sb_ok, sb_0, sb_99;
        COLORREF bc_ok, bc_bad, tc_ok, tc_bad;

        bm1    = SetBkMode(hdc, TRANSPARENT);
        bm_bad = SetBkMode(hdc, 99);
        bc_ok  = SetBkColor(hdc, RGB(1, 2, 3));
        bc_bad = SetBkColor(NULL, RGB(1, 2, 3));
        tc_ok  = SetTextColor(hdc, RGB(4, 5, 6));
        tc_bad = SetTextColor(NULL, RGB(4, 5, 6));

        r2_ok = SetROP2(hdc, R2_XORPEN);
        r2_0  = SetROP2(hdc, 0);
        r2_17 = SetROP2(hdc, 17);

        mm_ok = SetMapMode(hdc, MM_ANISOTROPIC);
        mm_0  = SetMapMode(hdc, 0);
        mm_99 = SetMapMode(hdc, 99);

        pf_ok = SetPolyFillMode(hdc, WINDING);
        pf_0  = SetPolyFillMode(hdc, 0);
        pf_3  = SetPolyFillMode(hdc, 3);

        sb_ok = SetStretchBltMode(hdc, HALFTONE);
        sb_0  = SetStretchBltMode(hdc, 0);
        sb_99 = SetStretchBltMode(hdc, 99);

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("bm=%d,%d col=%06lX,%d,%06lX,%d r2=%d,%d,%d mm=%d,%d,%d pf=%d,%d,%d sb=%d,%d,%d",
            bm1, bm_bad,
            (unsigned long)bc_ok, bc_bad == CLR_INVALID,
            (unsigned long)tc_ok, tc_bad == CLR_INVALID,
            r2_ok, r2_0, r2_17, mm_ok, mm_0, mm_99, pf_ok, pf_0, pf_3, sb_ok, sb_0, sb_99);
    }

    /* S130-WO-58: GetTextExtentPoint32W empty string (cx=0, cy==tmHeight!), negative c, GetTextMetricsW, GetTextFaceW */
    if (CASE("S130-WO-58.gdi_gettextextentpoint32_empty_and_metrics")) {
        HDC hdc = CreateCompatibleDC(NULL);
        SIZE s0 = { 99, 99 }, sa = { 0, 0 }, sneg = { 99, 99 };
        TEXTMETRICW tm;
        int r0, ra, rneg, rtm, nf0, nfb;
        WCHAR face[64];

        memset(&tm, 0, sizeof tm);
        rtm  = GetTextMetricsW(hdc, &tm) ? 1 : 0;
        r0   = GetTextExtentPoint32W(hdc, L"", 0, &s0) ? 1 : 0;
        ra   = GetTextExtentPoint32W(hdc, L"A", 1, &sa) ? 1 : 0;
        rneg = GetTextExtentPoint32W(hdc, L"A", -1, &sneg) ? 1 : 0;
        nf0  = GetTextFaceW(hdc, 0, NULL);
        nfb  = GetTextFaceW(hdc, 64, face);

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("tm=%d:%d:%d s0=%d:%ld:%d sa=%d:%d:%d neg=%d face=%d",
            rtm, tm.tmHeight == tm.tmAscent + tm.tmDescent && tm.tmHeight > 0,
            tm.tmAveCharWidth > 0 && tm.tmMaxCharWidth >= tm.tmAveCharWidth,
            r0, (long)s0.cx, s0.cy == tm.tmHeight,
            ra, sa.cx > 0, sa.cy == tm.tmHeight, rneg,
            nf0 > 1 && nfb == nf0);
    }

    /* S130-WO-59: LPtoDP / DPtoLP c=0, c=-1, MM_ANISOTROPIC transform roundtrip, invalid DC */
    if (CASE("S130-WO-59.gdi_lptodp_dptolp_c0_and_anisotropic")) {
        HDC hdc = CreateCompatibleDC(NULL);
        POINT pt = { 25, 10 };
        int l0, d0, lneg, dneg, linv, fwd, inv;
        LONG dx, dy, lx, ly;

        l0   = LPtoDP(hdc, &pt, 0) ? 1 : 0;
        d0   = DPtoLP(hdc, &pt, 0) ? 1 : 0;
        lneg = LPtoDP(hdc, &pt, -1) ? 1 : 0;
        dneg = DPtoLP(hdc, &pt, -1) ? 1 : 0;
        linv = LPtoDP(NULL, &pt, 1) ? 1 : 0;

        SetMapMode(hdc, MM_ANISOTROPIC);
        SetWindowExtEx(hdc, 100, 100, NULL);
        SetViewportExtEx(hdc, 200, 400, NULL);
        SetViewportOrgEx(hdc, 10, 20, NULL);

        fwd = LPtoDP(hdc, &pt, 1) ? 1 : 0;
        dx = pt.x; dy = pt.y;
        inv = DPtoLP(hdc, &pt, 1) ? 1 : 0;
        lx = pt.x; ly = pt.y;

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("z=%d,%d neg=%d,%d inv=%d aniso=%d:%ld,%ld->%d:%ld,%ld",
            l0, d0, lneg, dneg, linv, fwd, (long)dx, (long)dy, inv, (long)lx, (long)ly);
    }

    /* S130-WO-60: CreateRectRgn inverted coords normalization, empty rgn, PtInRegion/RectInRegion/EqualRgn/OffsetRgn/SetRectRgn */
    if (CASE("S130-WO-60.gdi_region_empty_inverted_offset_setrect")) {
        HRGN rinv = CreateRectRgn(10, 10, 5, 5);
        HRGN re1  = CreateRectRgn(5, 5, 5, 10);
        HRGN re2  = CreateRectRgn(0, 0, 0, 0);
        RECT bx_inv, bx_e1, probe_rc = { 6, 6, 9, 9 };
        int c_inv, c_e1, pt_in, rc_in, pt_e, eq_ee, off_e, off_r, sr_inv, sr_emp;

        c_inv = GetRgnBox(rinv, &bx_inv);
        c_e1  = GetRgnBox(re1, &bx_e1);
        pt_in = PtInRegion(rinv, 7, 7) ? 1 : 0;
        rc_in = RectInRegion(rinv, &probe_rc) ? 1 : 0;
        pt_e  = PtInRegion(re1, 5, 5) ? 1 : 0;
        eq_ee = EqualRgn(re1, re2) ? 1 : 0;
        off_e = OffsetRgn(re1, 10, 20);
        off_r = OffsetRgn(rinv, 10, 20);

        sr_inv = SetRectRgn(re2, 30, 30, 20, 20) ? 1 : 0;
        sr_emp = SetRectRgn(re1, 4, 4, 4, 4) ? 1 : 0;

        DeleteObject(rinv); DeleteObject(re1); DeleteObject(re2);
        g_ret = 1; g_err = 0;
        ROW("inv=%d:%ld,%ld,%ld,%ld e1=%d pt=%d rc=%d pte=%d eq=%d off=%d,%d sr=%d,%d",
            c_inv, (long)bx_inv.left, (long)bx_inv.top, (long)bx_inv.right, (long)bx_inv.bottom,
            c_e1, pt_in, rc_in, pt_e, eq_ee, off_e, off_r, sr_inv, sr_emp);
    }

    /* S130-WO-61: CombineRgn AND/OR/XOR/DIFF/COPY complexities & bad mode + GetRgnBox on NULLREGION */
    if (CASE("S130-WO-61.gdi_region_combine_diff_xor_and_getbox")) {
        HRGN ra = CreateRectRgn(0, 0, 10, 10);
        HRGN rb = CreateRectRgn(5, 5, 15, 15);
        HRGN rc = CreateRectRgn(20, 20, 30, 30);
        HRGN dst = CreateRectRgn(0, 0, 0, 0);
        int c_and_ov, c_and_dis, c_or_ov, c_xor_same, c_diff_same, c_bad, c_box0;
        RECT bx0 = { 9, 9, 9, 9 };

        c_and_ov    = CombineRgn(dst, ra, rb, RGN_AND);
        c_and_dis   = CombineRgn(dst, ra, rc, RGN_AND);
        c_box0      = GetRgnBox(dst, &bx0);
        c_or_ov     = CombineRgn(dst, ra, rb, RGN_OR);
        c_xor_same  = CombineRgn(dst, ra, ra, RGN_XOR);
        c_diff_same = CombineRgn(dst, ra, ra, RGN_DIFF);
        c_bad       = CombineRgn(dst, ra, rb, 99);

        DeleteObject(ra); DeleteObject(rb); DeleteObject(rc); DeleteObject(dst);
        g_ret = 1; g_err = 0;
        ROW("and=%d,%d bx0=%d:%ld,%ld,%ld,%ld or=%d xor=%d diff=%d bad=%d",
            c_and_ov, c_and_dis, c_box0,
            (long)bx0.left, (long)bx0.top, (long)bx0.right, (long)bx0.bottom,
            c_or_ov, c_xor_same, c_diff_same, c_bad);
    }

    /* S130-WO-62: CreatePen invalid style, GetObjectW size query (NULL buf) & LOGPEN/LOGBRUSH, CreateHatchBrush bad */
    if (CASE("S130-WO-62.gdi_pen_brush_extpen_and_getobject")) {
        HPEN p1 = CreatePen(PS_SOLID, 0, RGB(1, 2, 3));
        HPEN pn = CreatePen(PS_NULL, 5, 0);
        HPEN pbad = CreatePen(99, 1, 0);
        HBRUSH b1 = CreateSolidBrush(RGB(4, 5, 6));
        HBRUSH bh_bad = CreateHatchBrush(99, RGB(1, 1, 1));
        LOGPEN lp1, lpb;
        LOGBRUSH lb1;
        int sz_p0, sz_p1, sz_b0, sz_b1;

        memset(&lp1, 0, sizeof lp1); memset(&lpb, 0, sizeof lpb); memset(&lb1, 0, sizeof lb1);
        sz_p0 = GetObjectW(p1, 0, NULL);
        sz_p1 = GetObjectW(p1, sizeof lp1, &lp1);
        if (pbad) GetObjectW(pbad, sizeof lpb, &lpb);
        sz_b0 = GetObjectW(b1, 0, NULL);
        sz_b1 = GetObjectW(b1, sizeof lb1, &lb1);

        if (p1) DeleteObject(p1);
        if (pn) DeleteObject(pn);
        if (pbad) DeleteObject(pbad);
        if (b1) DeleteObject(b1);
        if (bh_bad) DeleteObject(bh_bad);

        g_ret = 1; g_err = 0;
        ROW("p=%d,%d,bad=%d:%u szp=%d,%d lp=%u:%ld szb=%d,%d lb=%u hbad=%d",
            p1 != NULL, pn != NULL, pbad != NULL, (unsigned)lpb.lopnStyle,
            sz_p0 == (int)sizeof(LOGPEN), sz_p1 == (int)sizeof(LOGPEN),
            (unsigned)lp1.lopnStyle, (long)lp1.lopnWidth.x,
            sz_b0 == (int)sizeof(LOGBRUSH), sz_b1 == (int)sizeof(LOGBRUSH),
            (unsigned)lb1.lbStyle, bh_bad != NULL);
    }

    /* S130-WO-63: CreateFontIndirectW all-zero LOGFONTW, GetObjectW, GetTextCharset, GetCharWidth32W inverted */
    if (CASE("S130-WO-63.gdi_font_create_indirect_and_getobject")) {
        HDC hdc = CreateCompatibleDC(NULL);
        LOGFONTW lf, out;
        HFONT hf, old;
        int got_sz, cw_ok, cw_inv, cs;
        INT w_arr[4] = { 0, 0, 0, 0 };

        memset(&lf, 0, sizeof lf);
        hf = CreateFontIndirectW(&lf);
        memset(&out, 0xCC, sizeof out);
        got_sz = hf ? GetObjectW(hf, sizeof out, &out) : 0;

        old = hf ? (HFONT)SelectObject(hdc, hf) : NULL;
        cs = GetTextCharset(hdc);
        cw_ok  = GetCharWidth32W(hdc, 'A', 'C', w_arr) ? 1 : 0;
        cw_inv = GetCharWidth32W(hdc, 'Z', 'A', w_arr) ? 1 : 0;
        if (old) SelectObject(hdc, old);
        if (hf) DeleteObject(hf);
        DeleteDC(hdc);

        g_ret = 1; g_err = 0;
        ROW("hf=%d sz=%d cs=%d cw=%d:%d,%d",
            hf != NULL, got_sz == (int)sizeof(LOGFONTW), cs >= 0,
            cw_ok, w_arr[0] > 0, cw_inv);
    }

    /* S130-WO-64: SaveDC / RestoreDC bounds (0, 99, -1, positive pop, empty pop) & attribute restoration */
    if (CASE("S130-WO-64.gdi_dc_savedc_restoredc_bounds_and_state")) {
        HDC hdc = CreateCompatibleDC(NULL);
        int s1, s2, s3, r_0, r_99, r_m1, r_1, r_emp;
        int bm_aft, mm_aft;
        COLORREF tc_aft;

        SetBkMode(hdc, OPAQUE);
        SetTextColor(hdc, RGB(1, 2, 3));
        s1 = SaveDC(hdc);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(4, 5, 6));
        s2 = SaveDC(hdc);

        SetMapMode(hdc, MM_ANISOTROPIC);
        s3 = SaveDC(hdc);

        r_0  = RestoreDC(hdc, 0) ? 1 : 0;
        r_99 = RestoreDC(hdc, 99) ? 1 : 0;
        r_m1 = RestoreDC(hdc, -1) ? 1 : 0; /* pops s3 */
        r_1  = RestoreDC(hdc, 1) ? 1 : 0;  /* pops back to s1, discarding s2 */
        bm_aft = GetBkMode(hdc);
        tc_aft = GetTextColor(hdc);
        mm_aft = GetMapMode(hdc);
        r_emp = RestoreDC(hdc, -1) ? 1 : 0; /* stack now empty */

        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("s=%d,%d,%d r=%d,%d,%d,%d,%d st=%d,%06lX,%d",
            s1, s2, s3, r_0, r_99, r_m1, r_1, r_emp, bm_aft, (unsigned long)tc_aft, mm_aft);
    }

    /* S130-WO-65: GetDIBits NULL bits header-query (biBitCount=0), GetPixel/SetPixel OOB == CLR_INVALID */
    if (CASE("S130-WO-65.gdi_dib_setdibits_getdibits_null_bits")) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, 8, 6);
        HBITMAP old = (HBITMAP)SelectObject(hdc, bmp);
        BITMAPINFO bmi;
        int gd_ok;
        COLORREF px_in, px_oob, sp_oob;

        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        gd_ok = GetDIBits(hdc, bmp, 0, 6, NULL, &bmi, DIB_RGB_COLORS);

        SetPixel(hdc, 2, 2, RGB(255, 255, 255));
        px_in  = GetPixel(hdc, 2, 2);
        px_oob = GetPixel(hdc, 100, 100);
        sp_oob = SetPixel(hdc, -1, -1, RGB(1, 2, 3));

        SelectObject(hdc, old);
        DeleteObject(bmp);
        DeleteDC(hdc);
        g_ret = 1; g_err = 0;
        ROW("gd=%d:%ldx%ld/%u px=%d oob=%d,%d",
            gd_ok != 0, (long)bmi.bmiHeader.biWidth, (long)bmi.bmiHeader.biHeight,
            (unsigned)bmi.bmiHeader.biBitCount, px_in != CLR_INVALID,
            px_oob == CLR_INVALID, sp_oob == CLR_INVALID);
    }

    /* S130-WO-66: GDI+ Graphics smoothing/interpolation invalid, SolidFill color, Bitmap Get/SetPixel OOB */
    if (CASE("S130-WO-66.gdip_graphics_measure_and_brush_edges")) {
        HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
        typedef struct { UINT32 ver; void *cb; BOOL noBg; BOOL noCod; } GPIn;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const GPIn *, void *);
        typedef void (WINAPI *fn_stop)(ULONG_PTR);
        typedef int (WINAPI *fn_cbmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *fn_disp_img)(void *);
        typedef int (WINAPI *fn_getg)(void *, void **);
        typedef int (WINAPI *fn_delg)(void *);
        typedef int (WINAPI *fn_setsm)(void *, INT);
        typedef int (WINAPI *fn_getsm)(void *, INT *);
        typedef int (WINAPI *fn_setim)(void *, INT);
        typedef int (WINAPI *fn_csf)(DWORD, void **);
        typedef int (WINAPI *fn_gsf)(void *, DWORD *);
        typedef int (WINAPI *fn_delb)(void *);
        typedef int (WINAPI *fn_spix)(void *, INT, INT, DWORD);
        typedef int (WINAPI *fn_gpix)(void *, INT, INT, DWORD *);
        ULONG_PTR tok = 0;
        GPIn gi = { 1, NULL, FALSE, FALSE };
        int st_s = -1, st_sm = -1, st_im = -1, st_sp_ok = -1, st_gp_ok = -1, st_sp_oob = -1, st_gp_oob = -1;
        INT sm_out = -9;
        DWORD br_col = 0, px_out = 0;

        if (hgp) {
            fn_start p_st = (fn_start)GET(hgp, "GdiplusStartup");
            fn_stop  p_sd = (fn_stop)GET(hgp, "GdiplusShutdown");
            if (p_st && p_sd && (st_s = p_st(&tok, &gi, NULL)) == 0) {
                fn_cbmp    p_cb = (fn_cbmp)GET(hgp, "GdipCreateBitmapFromScan0");
                fn_disp_img p_di = (fn_disp_img)GET(hgp, "GdipDisposeImage");
                fn_getg    p_gg = (fn_getg)GET(hgp, "GdipGetImageGraphicsContext");
                fn_delg    p_dg = (fn_delg)GET(hgp, "GdipDeleteGraphics");
                fn_setsm   p_ssm = (fn_setsm)GET(hgp, "GdipSetSmoothingMode");
                fn_getsm   p_gsm = (fn_getsm)GET(hgp, "GdipGetSmoothingMode");
                fn_setim   p_sim = (fn_setim)GET(hgp, "GdipSetInterpolationMode");
                fn_csf     p_csf = (fn_csf)GET(hgp, "GdipCreateSolidFill");
                fn_gsf     p_gsf = (fn_gsf)GET(hgp, "GdipGetSolidFillColor");
                fn_delb    p_db  = (fn_delb)GET(hgp, "GdipDeleteBrush");
                fn_spix    p_sp  = (fn_spix)GET(hgp, "GdipBitmapSetPixel");
                fn_gpix    p_gp  = (fn_gpix)GET(hgp, "GdipBitmapGetPixel");
                void *bmp = NULL, *gfx = NULL, *br = NULL;

                if (p_cb && p_cb(4, 4, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp) {
                    if (p_gg && p_gg(bmp, &gfx) == 0 && gfx) {
                        if (p_ssm) st_sm = p_ssm(gfx, 4 /* AntiAlias */);
                        if (p_gsm) p_gsm(gfx, &sm_out);
                        if (p_sim) st_im = p_sim(gfx, 99);
                        if (p_dg) p_dg(gfx);
                    }
                    if (p_sp) {
                        st_sp_ok  = p_sp(bmp, 1, 2, 0xFF112233u);
                        st_sp_oob = p_sp(bmp, 10, 10, 0xFF112233u);
                    }
                    if (p_gp) {
                        st_gp_ok  = p_gp(bmp, 1, 2, &px_out);
                        st_gp_oob = p_gp(bmp, -1, 0, &px_out);
                    }
                    if (p_di) p_di(bmp);
                }
                if (p_csf && p_csf(0xFF445566u, &br) == 0 && br) {
                    if (p_gsf) p_gsf(br, &br_col);
                    if (p_db) p_db(br);
                }
                p_sd(tok);
            }
            FreeLibrary(hgp);
        }

        g_ret = 1; g_err = 0;
        ROW("s=%d sm=%d:%d im=%d br=%08lX px=%d,%d:%08lX oob=%d,%d",
            st_s, st_sm, sm_out, st_im, (unsigned long)br_col,
            st_sp_ok, st_gp_ok, (unsigned long)px_out, st_sp_oob, st_gp_oob);
    }

    /* S130-WO-67: WIC CreateBitmap Lock NULL/OOB rect + CreateComponentInfo PixelFormatInfo bpp/channels */
    if (CASE("S130-WO-67.wic_bitmap_lock_stride_and_format_info")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_cb)(void *, UINT, UINT, const GUID *, UINT, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_cci)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_lk)(void *, const S130_WICRECT *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsz)(void *, UINT *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gstr)(void *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_qi)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_uout)(void *, UINT *);
        void *fac = NULL, *bmp = NULL, *lk = NULL, *ci = NULL, *pfi = NULL;
        HRESULT h_f, h_lk_oob = E_FAIL, h_lk_ok = E_FAIL, h_cci = E_FAIL;
        UINT lw = 0, lh = 0, stride = 0, bpp = 0, ch = 0;

        h_f = CoCreateInstance(&S130_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &S130_IID_IWICFactory, &fac);
        if (SUCCEEDED(h_f) && fac) {
            void **vf = vtbl_of(fac);
            if (SUCCEEDED(((fn_cb)vf[17])(fac, 8, 6, &S130_WIC_32BGRA, 2, &bmp)) && bmp) {
                fn_lk p_lk = (fn_lk)vtbl_of(bmp)[8];
                S130_WICRECT oob = { 5, 5, 10, 10 };
                h_lk_oob = p_lk(bmp, &oob, 1 /* Read */, &lk);
                if (lk) { com_rel(lk); lk = NULL; }

                h_lk_ok = p_lk(bmp, NULL, 1, &lk);
                if (SUCCEEDED(h_lk_ok) && lk) {
                    ((fn_gsz)vtbl_of(lk)[3])(lk, &lw, &lh);
                    ((fn_gstr)vtbl_of(lk)[4])(lk, &stride);
                    com_rel(lk);
                }
                com_rel(bmp);
            }
            h_cci = ((fn_cci)vf[6])(fac, &S130_WIC_32BGRA, &ci);
            if (SUCCEEDED(h_cci) && ci) {
                if (SUCCEEDED(((fn_qi)vtbl_of(ci)[0])(ci, &S130_IID_IWICPixInfo, &pfi)) && pfi) {
                    ((fn_uout)vtbl_of(pfi)[13])(pfi, &bpp);
                    ((fn_uout)vtbl_of(pfi)[14])(pfi, &ch);
                    com_rel(pfi);
                }
                com_rel(ci);
            }
            com_rel(fac);
        }

        g_ret = 1; g_err = 0;
        ROW("f=%08lX oob=%08lX ok=%08lX:%ux%u:%d cci=%08lX:%u/%u",
            (unsigned long)h_f, (unsigned long)h_lk_oob, (unsigned long)h_lk_ok,
            lw, lh, stride >= 32, (unsigned long)h_cci, bpp, ch);
    }

    /* S130-WO-68: DirectWrite SystemFontCollection FindFamilyName miss, CreateTextFormat bad weight/size, empty layout */
    if (CASE("S130-WO-68.dwrite_factory_font_family_and_metrics")) {
        HMODULE hdw = LoadLibraryW(L"dwrite.dll");
        typedef HRESULT (WINAPI *fn_dw)(UINT32, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gsfc)(void *, void **, BOOL);
        typedef UINT32  (STDMETHODCALLTYPE *fn_gcnt)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ffn)(void *, LPCWSTR, UINT32 *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctf)(void *, LPCWSTR, void *, UINT32, UINT32, UINT32, float, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ctl)(void *, LPCWSTR, UINT32, void *, float, float, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_gm)(void *, S130_DW_METRICS *);
        fn_dw cf = hdw ? (fn_dw)GET(hdw, "DWriteCreateFactory") : NULL;
        void *fac = NULL, *fc = NULL, *tf = NULL, *tl = NULL;
        HRESULT h_f = E_FAIL, h_fc = E_FAIL, h_ff = E_FAIL, h_w0 = E_FAIL, h_w1k = E_FAIL, h_sz0 = E_FAIL, h_m = E_FAIL;
        UINT32 cnt = 0, idx = 123;
        BOOL exists = TRUE;
        S130_DW_METRICS m;
        memset(&m, 0, sizeof m);

        if (cf && SUCCEEDED(h_f = cf(0, &S130_IID_IDWriteFac, &fac)) && fac) {
            void **vf = vtbl_of(fac);
            h_fc = ((fn_gsfc)vf[3])(fac, &fc, FALSE);
            if (SUCCEEDED(h_fc) && fc) {
                cnt = ((fn_gcnt)vtbl_of(fc)[3])(fc);
                h_ff = ((fn_ffn)vtbl_of(fc)[5])(fc, L"NonExistentFontS130XYZ", &idx, &exists);
                com_rel(fc);
            }
            h_w0  = ((fn_ctf)vf[15])(fac, L"Arial", NULL, 0, 0, 5, 12.0f, L"en-us", &tf); if (tf) { com_rel(tf); tf = NULL; }
            h_w1k = ((fn_ctf)vf[15])(fac, L"Arial", NULL, 1000, 0, 5, 12.0f, L"en-us", &tf); if (tf) { com_rel(tf); tf = NULL; }
            h_sz0 = ((fn_ctf)vf[15])(fac, L"Arial", NULL, 400, 0, 5, 0.0f, L"en-us", &tf); if (tf) { com_rel(tf); tf = NULL; }
            if (SUCCEEDED(((fn_ctf)vf[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &tf)) && tf) {
                if (SUCCEEDED(((fn_ctl)vf[18])(fac, L"", 0, tf, 100.0f, 100.0f, &tl)) && tl) {
                    h_m = ((fn_gm)vtbl_of(tl)[60])(tl, &m);
                    com_rel(tl);
                }
                com_rel(tf);
            }
            com_rel(fac);
        }
        if (hdw) FreeLibrary(hdw);

        g_ret = 1; g_err = 0;
        ROW("f=%08lX fc=%08lX:%d ff=%08lX:%d:%08lX bad=%08lX,%08lX,%08lX m=%08lX:%d:%d",
            (unsigned long)h_f, (unsigned long)h_fc, cnt > 0,
            (unsigned long)h_ff, exists ? 1 : 0, (unsigned long)idx,
            (unsigned long)h_w0, (unsigned long)h_w1k, (unsigned long)h_sz0,
            (unsigned long)h_m, m.width == 0.0f, m.height > 0.0f);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 7: COM / OLE / Shell / Shlwapi / Winsock / WinHTTP / Crypto / CRT / RTL (WO-69..82)
 * ============================================================================ */

static void __cdecl s130_noop_inv_param(const WCHAR *e, const WCHAR *f, const WCHAR *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void grp_s130_com_net_crt(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* S130-WO-69: CoTaskMemAlloc(0), CoTaskMemRealloc(NULL,16), CoTaskMemRealloc(p,0), CoTaskMemRealloc(NULL,0), IMalloc::GetSize */
    if (CASE("S130-WO-69.ole32_cotaskmem_alloc0_realloc_null_and_0")) {
        void *p0, *pn16, *pf0, *pn0;
        IMalloc *im = NULL;
        SIZE_T gs = 0;

        p0   = CoTaskMemAlloc(0);
        pn16 = CoTaskMemRealloc(NULL, 16);
        if (SUCCEEDED(CoGetMalloc(1, &im)) && im) {
            if (pn16) gs = IMalloc_GetSize(im, pn16);
            IMalloc_Release(im);
        }
        pf0 = CoTaskMemRealloc(pn16, 0);
        pn0 = CoTaskMemRealloc(NULL, 0);

        CoTaskMemFree(p0);
        if (pf0) CoTaskMemFree(pf0);
        if (pn0) CoTaskMemFree(pn0);
        CoTaskMemFree(NULL);

        g_ret = 1; g_err = 0;
        ROW("p0=%d pn16=%d gs=%d pf0=%d pn0=%d",
            p0 != NULL, pn16 != NULL, gs >= 16, pf0 == NULL, pn0 != NULL);
    }

    /* S130-WO-70: SysAllocStringLen(NULL,10)/(NULL,0), SysAllocString(NULL/""), SysStringByteLen(NULL), odd byte len */
    if (CASE("S130-WO-70.oleaut_bstr_alloclen_null_and_bytelen")) {
        BSTR b10 = SysAllocStringLen(NULL, 10);
        BSTR b0  = SysAllocStringLen(NULL, 0);
        BSTR bn  = SysAllocString(NULL);
        BSTR be  = SysAllocString(L"");
        BSTR bo  = SysAllocStringByteLen(NULL, 5);
        UINT l10 = SysStringLen(b10), bl10 = SysStringByteLen(b10);
        UINT l0  = SysStringLen(b0),  le = SysStringLen(be);
        UINT ln  = SysStringLen(NULL), bln = SysStringByteLen(NULL);
        UINT lo  = SysStringLen(bo),  blo = SysStringByteLen(bo);
        int nul10 = (b10 && b10[10] == 0);

        SysFreeString(b10); SysFreeString(b0); SysFreeString(be); SysFreeString(bo); SysFreeString(NULL);
        g_ret = 1; g_err = 0;
        ROW("b10=%d:%u/%u:%d b0=%d:%u bn=%d be=%d:%u n=%u/%u bo=%d:%u/%u",
            b10 != NULL, l10, bl10, nul10, b0 != NULL, l0, bn == NULL,
            be != NULL, le, ln, bln, bo != NULL, lo, blo);
    }

    /* S130-WO-71: VarBstrFromI4 & VarI4FromStr (&H10, 0x10, ws, +123, empty, overflow) & VarBoolFromStr */
    if (CASE("S130-WO-71.oleaut_varbstr_vari4_hex_ws_and_locale")) {
        BSTR bs = NULL;
        HRESULT hb, h_hex, h_0x, h_ws, h_pl, h_emp, h_ov, h_bt, h_bf;
        LONG v_hex = 0, v_0x = 0, v_ws = 0, v_pl = 0, v_ov = 0;
        VARIANT_BOOL bt = 0, bf = -1;
        char bsa[32];

        hb = VarBstrFromI4(-42, 0x0409, 0, &bs);
        w2a(bs, bsa, sizeof bsa);
        if (bs) SysFreeString(bs);

        h_hex = VarI4FromStr(L"&H10", 0x0409, 0, &v_hex);
        h_0x  = VarI4FromStr(L"0x10", 0x0409, 0, &v_0x);
        h_ws  = VarI4FromStr(L"  -42  ", 0x0409, 0, &v_ws);
        h_pl  = VarI4FromStr(L"+123", 0x0409, 0, &v_pl);
        h_emp = VarI4FromStr(L"", 0x0409, 0, &v_ov);
        h_ov  = VarI4FromStr(L"2147483648", 0x0409, 0, &v_ov);
        h_bt  = VarBoolFromStr(L"true", 0x0409, 0, &bt);
        h_bf  = VarBoolFromStr(L"false", 0x0409, 0, &bf);

        g_ret = 1; g_err = 0;
        ROW("b=%08lX:%s hex=%08lX:%ld 0x=%08lX ws=%08lX:%ld pl=%08lX:%ld emp=%08lX ov=%08lX bool=%08lX:%d,%08lX:%d",
            (unsigned long)hb, bsa, (unsigned long)h_hex, (long)v_hex,
            (unsigned long)h_0x, (unsigned long)h_ws, (long)v_ws,
            (unsigned long)h_pl, (long)v_pl, (unsigned long)h_emp, (unsigned long)h_ov,
            (unsigned long)h_bt, (int)bt, (unsigned long)h_bf, (int)bf);
    }

    /* S130-WO-72: PathIsDirectoryW/PathFileExistsW NULL & empty + PathAddBackslashW / PathRemoveBackslashW */
    if (CASE("S130-WO-72.shlwapi_path_isdir_exists_backslash_edges")) {
        int d_nul, d_emp, f_nul, f_emp;
        WCHAR p_emp[16] = L"", p_a[16] = L"C:\\a", p_as[16] = L"C:\\a\\", p_rt[16] = L"C:\\", p_ra[16] = L"C:\\a\\", p_re[16] = L"";
        LPWSTR r_ae, r_aa, r_aas, r_rrt, r_rra, r_rre;
        char sa[16], sas[16], srt[16], sra[16];

        d_nul = PathIsDirectoryW(NULL) ? 1 : 0;
        d_emp = PathIsDirectoryW(L"") ? 1 : 0;
        f_nul = PathFileExistsW(NULL) ? 1 : 0;
        f_emp = PathFileExistsW(L"") ? 1 : 0;

        r_ae  = PathAddBackslashW(p_emp);
        r_aa  = PathAddBackslashW(p_a);
        r_aas = PathAddBackslashW(p_as);
        r_rrt = PathRemoveBackslashW(p_rt);
        r_rra = PathRemoveBackslashW(p_ra);
        r_rre = PathRemoveBackslashW(p_re);

        w2a(p_a, sa, sizeof sa);
        w2a(p_as, sas, sizeof sas);
        w2a(p_rt, srt, sizeof srt);
        w2a(p_ra, sra, sizeof sra);

        g_ret = 1; g_err = 0;
        ROW("d=%d,%d f=%d,%d add=e:%d,a:%d:%s,as:%d:%s rem=rt:%d:%s,ra:%d:%s,e:%d",
            d_nul, d_emp, f_nul, f_emp,
            r_ae == p_emp && p_emp[0] == 0,
            r_aa == p_a + 4, sa, r_aas == p_as + 4, sas,
            r_rrt == p_rt + 2, srt, r_rra == p_ra + 3, sra, r_rre == p_re);
    }

    /* S130-WO-73: UrlEscapeW undersized & flags + UrlUnescapeW URL_UNESCAPE_INPLACE & invalid %ZZ */
    if (CASE("S130-WO-73.shlwapi_url_escape_unescape_inplace_edges")) {
        WCHAR out[64], inp[64];
        DWORD cch_sm = 4, cch_ok = 64, cch_u = 64;
        HRESULT h_esm, h_eok, h_uip, h_usm;
        char s_e[32], s_u[32];

        h_esm = UrlEscapeW(L"http://a/b c%d", out, &cch_sm, URL_ESCAPE_PERCENT);
        h_eok = UrlEscapeW(L"http://a/b c%d", out, &cch_ok, URL_ESCAPE_PERCENT);
        w2a(out, s_e, sizeof s_e);

        wcscpy(inp, L"a%20b%2Fc%ZZ");
        h_uip = UrlUnescapeW(inp, NULL, NULL, URL_UNESCAPE_INPLACE);
        w2a(inp, s_u, sizeof s_u);

        cch_u = 2;
        h_usm = UrlUnescapeW(L"hello%20world", out, &cch_u, 0);

        g_ret = 1; g_err = 0;
        ROW("esm=%08lX:%lu eok=%08lX:%lu:%s uip=%08lX:%s usm=%08lX:%lu",
            (unsigned long)h_esm, (unsigned long)cch_sm,
            (unsigned long)h_eok, (unsigned long)cch_ok, s_e,
            (unsigned long)h_uip, s_u, (unsigned long)h_usm, (unsigned long)cch_u);
    }

    /* S130-WO-74: WSAStartup version negotiation (0x0101, 0x0202, 0x0909, 0x0001, 0x0002, 0x0200) & htons/htonl */
    if (CASE("S130-WO-74.ws2_startup_version_negotiation_and_byteorder")) {
        WSADATA wd;
        int r11, r22, r99, r01, r02, r20;
        WORD v11 = 0, v22 = 0, v99 = 0, hv = 0, v20 = 0;
        int bo_ok;

        r11 = WSAStartup(0x0101, &wd); if (!r11) { v11 = wd.wVersion; WSACleanup(); }
        r22 = WSAStartup(0x0202, &wd); if (!r22) { v22 = wd.wVersion; hv = wd.wHighVersion; WSACleanup(); }
        r99 = WSAStartup(0x0909, &wd); if (!r99) { v99 = wd.wVersion; WSACleanup(); }
        r01 = WSAStartup(0x0001, &wd); if (!r01) WSACleanup();
        r02 = WSAStartup(0x0002, &wd); if (!r02) WSACleanup();
        r20 = WSAStartup(0x0200, &wd); if (!r20) { v20 = wd.wVersion; WSACleanup(); }

        bo_ok = (htons(0x1234) == 0x3412 && ntohs(0x3412) == 0x1234
                 && htonl(0x12345678u) == 0x78563412u && ntohl(0x78563412u) == 0x12345678u);

        g_ret = 1; g_err = 0;
        ROW("11=%d:%04X 22=%d:%04X/%04X 99=%d:%04X 01=%d 02=%d 20=%d:%04X bo=%d",
            r11, (unsigned)v11, r22, (unsigned)v22, (unsigned)hv,
            r99, (unsigned)v99, r01, r02, r20, (unsigned)v20, bo_ok);
    }

    /* S130-WO-75: gethostname & GetHostNameW undersized (0, 1, -1 -> WSAEFAULT) and valid */
    if (CASE("S130-WO-75.ws2_gethostname_undersized_and_null")) {
        typedef int (WSAAPI *fn_ghnw)(PWSTR, int);
        HMODULE hws = GetModuleHandleW(L"ws2_32.dll");
        fn_ghnw p_ghnw = hws ? (fn_ghnw)GET(hws, "GetHostNameW") : NULL;
        WSADATA wd;
        char nb[256];
        WCHAR wb[256];
        int r0, r1, rm1, rok, w0 = -9, w1 = -9, wok = -9;
        int e0, e1, em1, ew0 = 0, ew1 = 0;

        WSAStartup(0x0202, &wd);
        r0  = gethostname(nb, 0);  e0  = WSAGetLastError();
        r1  = gethostname(nb, 1);  e1  = WSAGetLastError();
        rm1 = gethostname(nb, -1); em1 = WSAGetLastError();
        nb[0] = 0;
        rok = gethostname(nb, (int)sizeof nb);

        if (p_ghnw) {
            w0  = p_ghnw(wb, 0); ew0 = WSAGetLastError();
            w1  = p_ghnw(wb, 1); ew1 = WSAGetLastError();
            wb[0] = 0;
            wok = p_ghnw(wb, 256);
        }
        WSACleanup();

        g_ret = 1; g_err = 0;
        ROW("a=0:%d/%d,1:%d/%d,m1:%d/%d,ok:%d:%d w=0:%d/%d,1:%d/%d,ok:%d:%d",
            r0, e0, r1, e1, rm1, em1, rok, nb[0] != 0,
            w0, ew0, w1, ew1, wok, wb[0] != 0);
    }

    /* S130-WO-76: CryptAcquireContextW VERIFYCONTEXT + CryptGenRandom(0) + invalid provType + empty SHA-256 */
    if (CASE("S130-WO-76.crypt32_acquire_verifyctx_and_genrandom0")) {
        HCRYPTPROV hp = 0, hbad = 0;
        HCRYPTHASH hh = 0;
        BYTE rnd[16], dig[32];
        DWORD dlen = sizeof dig, e_bad;
        int r_acq, r_bad, r_r0 = -1, r_r16 = -1, sha_ok = 0;

        SetLastError(S130_SENT);
        r_bad = CryptAcquireContextW(&hbad, NULL, NULL, 999, CRYPT_VERIFYCONTEXT) ? 1 : 0;
        e_bad = GetLastError();
        if (hbad) CryptReleaseContext(hbad, 0);

        r_acq = CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ? 1 : 0;
        if (r_acq && hp) {
            r_r0  = CryptGenRandom(hp, 0, NULL) ? 1 : 0;
            r_r16 = CryptGenRandom(hp, sizeof rnd, rnd) ? 1 : 0;
            if (CryptCreateHash(hp, CALG_SHA_256, 0, 0, &hh) && hh) {
                if (CryptGetHashParam(hh, HP_HASHVAL, dig, &dlen, 0))
                    sha_ok = (dlen == 32 && dig[0] == 0xE3 && dig[1] == 0xB0 && dig[2] == 0xC4 && dig[3] == 0x42);
                CryptDestroyHash(hh);
            }
            CryptReleaseContext(hp, 0);
        }

        g_ret = 1; g_err = 0;
        ROW("bad=%d/%08lX acq=%d r0=%d r16=%d sha=%d",
            r_bad, (unsigned long)e_bad, r_acq, r_r0, r_r16, sha_ok);
    }

    /* S130-WO-77: BCryptGenRandom BCRYPT_USE_SYSTEM_PREFERRED_RNG (NULL alg), len=0, missing flag, invalid flags */
    if (CASE("S130-WO-77.bcrypt_genrandom_system_preferred_and_0len")) {
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        typedef NTS (WINAPI *fn_bgr)(void *, BYTE *, ULONG, ULONG);
        fn_bgr p_bgr = hbc ? (fn_bgr)GET(hbc, "BCryptGenRandom") : NULL;
        BYTE buf[16];
        NTS s_ok = -1, s_z = -1, s_nofl = -1, s_badfl = -1;

        if (p_bgr) {
            s_ok    = p_bgr(NULL, buf, 16, 0x00000002u /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
            s_z     = p_bgr(NULL, NULL, 0, 0x00000002u);
            s_nofl  = p_bgr(NULL, buf, 16, 0);
            s_badfl = p_bgr(NULL, buf, 16, 0xFFu);
        }
        if (hbc) FreeLibrary(hbc);

        g_ret = 1; g_err = 0;
        ROW("ok=%08lX z=%08lX nofl=%08lX badfl=%08lX",
            (unsigned long)s_ok, (unsigned long)s_z, (unsigned long)s_nofl, (unsigned long)s_badfl);
    }

    /* S130-WO-78: WinHttpOpen bad accessType, WinHttpConnect NULL/empty host, WinHttpCloseHandle(NULL), CheckPlatform */
    if (CASE("S130-WO-78.winhttp_open_connect_invalid_args")) {
        HMODULE hwh = LoadLibraryW(L"winhttp.dll");
        typedef void *(WINAPI *fn_open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void *(WINAPI *fn_conn)(void *, LPCWSTR, WORD, DWORD);
        typedef BOOL  (WINAPI *fn_close)(void *);
        typedef BOOL  (WINAPI *fn_chk)(void);
        void *h_bad = NULL, *h_ok = NULL, *c_nul = NULL, *c_emp = NULL, *c_nh = NULL;
        DWORD e_bad = 0, e_cnul = 0, e_cemp = 0, e_cnh = 0, e_cl0 = 0;
        int chk = -1, cl0 = -1;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        if (hwh) {
            fn_open  p_op = (fn_open)GET(hwh, "WinHttpOpen");
            fn_conn  p_cn = (fn_conn)GET(hwh, "WinHttpConnect");
            fn_close p_cl = (fn_close)GET(hwh, "WinHttpCloseHandle");
            fn_chk   p_ck = (fn_chk)GET(hwh, "WinHttpCheckPlatform");
            if (p_ck) chk = p_ck() ? 1 : 0;
            if (p_op && p_cn && p_cl) {
                SetLastError(S130_SENT); h_bad = p_op(L"S130", 99, NULL, NULL, 0); e_bad = GetLastError();
                if (h_bad) p_cl(h_bad);

                h_ok = p_op(L"S130", 1 /* NO_PROXY */, NULL, NULL, 0);
                SetLastError(S130_SENT); c_nul = p_cn(NULL, L"localhost", 80, 0); e_cnul = GetLastError();
                if (h_ok) {
                    SetLastError(S130_SENT); c_emp = p_cn(h_ok, L"", 80, 0); e_cemp = GetLastError();
                    SetLastError(S130_SENT); c_nh  = p_cn(h_ok, NULL, 80, 0); e_cnh = GetLastError();
                    if (c_emp) p_cl(c_emp);
                    if (c_nh) p_cl(c_nh);
                    p_cl(h_ok);
                }
                SetLastError(S130_SENT); cl0 = p_cl(NULL) ? 1 : 0; e_cl0 = GetLastError();
            }
            FreeLibrary(hwh);
        }

        g_ret = 1; g_err = 0;
        ROW("chk=%d bad=%d/%s ok=%d cnul=%d/%s cemp=%d/%s cnh=%d/%s cl0=%d/%s",
            chk, h_bad != NULL, fe(e_bad, b1), h_ok != NULL,
            c_nul != NULL, fe(e_cnul, b2), c_emp != NULL, fe(e_cemp, b3),
            c_nh != NULL, fe(e_cnh, b4), cl0, fe(e_cl0, b5));
    }

    /* S130-WO-79: StgIsStorageFile on nonexistent, 0-byte, plain text, NULL, directory, and real compound docfile */
    if (CASE("S130-WO-79.ole32_stg_isstoragefile_nonexist_and_empty")) {
        WCHAR fmiss[MAX_PATH], f0[MAX_PATH], ftxt[MAX_PATH], fstg[MAX_PATH], dp[MAX_PATH];
        IStorage *stg = NULL;
        HRESULT h_miss, h_0, h_txt, h_nul, h_dir, h_stg;

        path_in(fmiss, L"s130_stg_miss.dat");
        path_in(f0,    L"s130_stg_zero.dat");
        path_in(ftxt,  L"s130_stg_txt.dat");
        path_in(fstg,  L"s130_stg_doc.stg");
        path_in(dp,    L"s130_stg_dir");

        write_file_bytes(f0, "", 0);
        write_file_bytes(ftxt, "not a compound file", 19);
        CreateDirectoryW(dp, NULL);

        h_miss = StgIsStorageFile(fmiss);
        h_0    = StgIsStorageFile(f0);
        h_txt  = StgIsStorageFile(ftxt);
        h_nul  = StgIsStorageFile(NULL);
        h_dir  = StgIsStorageFile(dp);

        if (SUCCEEDED(StgCreateDocfile(fstg, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
            IStorage_Release(stg);
        }
        h_stg = StgIsStorageFile(fstg);

        DeleteFileW(f0); DeleteFileW(ftxt); DeleteFileW(fstg); RemoveDirectoryW(dp);
        g_ret = 1; g_err = 0;
        ROW("miss=%08lX z=%08lX txt=%08lX nul=%08lX dir=%08lX stg=%08lX",
            (unsigned long)h_miss, (unsigned long)h_0, (unsigned long)h_txt,
            (unsigned long)h_nul, (unsigned long)h_dir, (unsigned long)h_stg);
    }

    /* S130-WO-80: CommandLineToArgvW empty, whitespace-only, quotes & backslash-before-quote rules */
    if (CASE("S130-WO-80.shell_commandlinetoargvw_empty_and_quotes")) {
        int n_emp = -1, n_ws = -1, n_q = -1;
        LPWSTR *a_emp, *a_ws, *a_q;
        char q1[16] = "-", q2[16] = "-", q3[16] = "-", q4[16] = "-";
        int emp_has_exe = 0;

        a_emp = CommandLineToArgvW(L"", &n_emp);
        if (a_emp) { emp_has_exe = (n_emp >= 1 && a_emp[0] && a_emp[0][0] != 0); LocalFree(a_emp); }

        a_ws = CommandLineToArgvW(L"   \t  ", &n_ws);
        if (a_ws) LocalFree(a_ws);

        /* a "b c" "d\"e" f\\"g  -> argv: [a], [b c], [d"e], [f\g] */
        a_q = CommandLineToArgvW(L"a \"b c\" \"d\\\"e\" f\\\\\"g\"", &n_q);
        if (a_q) {
            if (n_q > 0) w2a(a_q[0], q1, sizeof q1);
            if (n_q > 1) w2a(a_q[1], q2, sizeof q2);
            if (n_q > 2) w2a(a_q[2], q3, sizeof q3);
            if (n_q > 3) w2a(a_q[3], q4, sizeof q4);
            LocalFree(a_q);
        }

        g_ret = 1; g_err = 0;
        ROW("emp=%d:%d ws=%d q=%d:[%s][%s][%s][%s]",
            n_emp, emp_has_exe, n_ws, n_q, q1, q2, q3, q4);
    }

    /* S130-WO-81: msvcrt _wcsicmp / _strnicmp / _wcsnicmp ('_' vs 'a', n=0) + swprintf_s truncation & count=0 */
    if (CASE("S130-WO-81.crt_wcsicmp_strnicmp_swprintf_s_trunc")) {
        HMODULE hms = LoadLibraryW(L"msvcrt.dll");
        typedef int (__cdecl *fn_wci)(const WCHAR *, const WCHAR *);
        typedef int (__cdecl *fn_sni)(const char *, const char *, size_t);
        typedef int (__cdecl *fn_wni)(const WCHAR *, const WCHAR *, size_t);
        typedef int (__cdecl *fn_swps)(WCHAR *, size_t, const WCHAR *, ...);
        typedef int *(__cdecl *fn_err)(void);
        typedef void (__cdecl *inv_cb_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned int, uintptr_t);
        typedef inv_cb_t (__cdecl *fn_setinv)(inv_cb_t);
        int w_eq = -9, w_ua = -9, s_n0 = -9, s_ua = -9, wn_n0 = -9;
        int r_ok = -9, r_tr = -9, e_tr = -1, tr_clr = -1, r_z = -9, e_z = -1;

        if (hms) {
            fn_wci    p_wci  = (fn_wci)GET(hms, "_wcsicmp");
            fn_sni    p_sni  = (fn_sni)GET(hms, "_strnicmp");
            fn_wni    p_wni  = (fn_wni)GET(hms, "_wcsnicmp");
            fn_swps   p_swps = (fn_swps)GET(hms, "swprintf_s");
            fn_err    p_err  = (fn_err)GET(hms, "_errno");
            fn_setinv p_sinv = (fn_setinv)GET(hms, "_set_invalid_parameter_handler");
            inv_cb_t  old_cb = p_sinv ? p_sinv(s130_noop_inv_param) : NULL;
            if (p_wci) {
                w_eq = p_wci(L"Hello", L"hElLo");
                w_ua = p_wci(L"_", L"a");
                if (w_ua < 0) w_ua = -1; else if (w_ua > 0) w_ua = 1;
            }
            if (p_sni) {
                s_n0 = p_sni("abc", "xyz", 0);
                s_ua = p_sni("_", "a", 1);
                if (s_ua < 0) s_ua = -1; else if (s_ua > 0) s_ua = 1;
            }
            if (p_wni) wn_n0 = p_wni(L"abc", L"xyz", 0);
            if (p_swps && p_err) {
                WCHAR b[8];
                b[0] = L'Z'; b[1] = L'Z';
                *p_err() = 0;
                r_ok = p_swps(b, 8, L"hi%d", 5);

                b[0] = L'Z'; b[1] = L'Z';
                *p_err() = 0;
                r_tr = p_swps(b, 4, L"abcdef");
                e_tr = *p_err();
                tr_clr = (b[0] == 0);

                *p_err() = 0;
                r_z = p_swps(b, 0, L"a");
                e_z = *p_err();
            }
            if (p_sinv) p_sinv(old_cb);
            FreeLibrary(hms);
        }

        g_ret = 1; g_err = 0;
        ROW("w=%d,%d s=%d,%d wn=%d ok=%d tr=%d/%d:%d z=%d/%d",
            w_eq, w_ua, s_n0, s_ua, wn_n0, r_ok, r_tr, e_tr, tr_clr, r_z, e_z);
    }

    /* S130-WO-82: RtlCompareMemory, RtlComputeCrc32 ("123456789" -> 0xCBF43926), RtlHashUnicodeString */
    if (CASE("S130-WO-82.nt_rtl_compare_memory_and_crc32_and_hash")) {
        typedef SIZE_T (NTAPI *fn_cm)(const void *, const void *, SIZE_T);
        typedef ULONG  (NTAPI *fn_crc)(ULONG, const void *, INT);
        typedef NTS    (NTAPI *fn_hash)(const UStr *, BOOLEAN, ULONG, PULONG);
        fn_cm   p_cm   = (fn_cm)GET(g_nt, "RtlCompareMemory");
        fn_crc  p_crc  = (fn_crc)GET(g_nt, "RtlComputeCrc32");
        fn_hash p_hash = (fn_hash)GET(g_nt, "RtlHashUnicodeString");
        SIZE_T cm_eq = 99, cm_df = 99, cm_0 = 99;
        ULONG crc1 = 0, crc0 = 0, h1 = 0, h2 = 0, h3 = 0, hbad = 0;
        NTS sh1 = -1, sh2 = -1, sh3 = -1, shb = -1;
        WCHAR wa[] = L"AbC", wb[] = L"aBc";
        UStr ua = { 6, 8, wa }, ub = { 6, 8, wb };

        if (p_cm) {
            cm_eq = p_cm("hello", "hello", 5);
            cm_df = p_cm("heXlo", "heYlo", 5);
            cm_0  = p_cm("a", "b", 0);
        }
        if (p_crc) {
            crc1 = p_crc(0, "123456789", 9);
            crc0 = p_crc(0x12345678u, "abc", 0);
        }
        if (p_hash) {
            sh1 = p_hash(&ua, TRUE, 0 /* DEFAULT */, &h1);
            sh2 = p_hash(&ub, TRUE, 0 /* DEFAULT */, &h2);
            sh3 = p_hash(&ub, FALSE, 0 /* DEFAULT */, &h3);
            shb = p_hash(&ua, TRUE, 99, &hbad);
        }

        g_ret = 1; g_err = 0;
        ROW("cm=%u,%u,%u crc=%08lX,%08lX h=%08lX,%08lX:%d,%08lX:%d,b:%08lX",
            (unsigned)cm_eq, (unsigned)cm_df, (unsigned)cm_0,
            (unsigned long)crc1, (unsigned long)crc0,
            (unsigned long)sh1, (unsigned long)sh2, h1 == h2 && h1 != 0,
            (unsigned long)sh3, h1 != h3, (unsigned long)shb);
    }

    CoUninitialize();
}

static const Group g_groups[] = {
    { "env",         grp_env,           0, 0, 15000 },
    { "s130_reprobe",grp_s130_reprobes, 0, 0, 20000 },
    { "s130_memsync",grp_s130_mem_sync, 0, 0, 20000 },
    { "s130_fileenv",grp_s130_file_env, 0, 0, 20000 },
    { "s130_regsec", grp_s130_reg_sec,  0, 0, 20000 },
    { "s130_user32", grp_s130_user32,   0, 0, 20000 },
    { "s130_gdi",    grp_s130_gdi,      0, 0, 20000 },
    { "s130_comnet", grp_s130_com_net_crt, 0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s130");
}

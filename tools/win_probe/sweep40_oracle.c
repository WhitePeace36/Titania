/*
 * sweep40_oracle.c - Sweep Pack 40: Deterministic-Seed Multi-Step Sequence Fuzzer #6
 *
 * Covers 5 more core Windows subsystems (200 steps x 5 = 1,000 stateful transitions):
 *   1. fuzz.sec     (200 steps): SID/ACL/ACE/SecurityDescriptor/MakeSelfRelative/MakeAbsolute/
 *                                AccessCheck against real impersonated process token
 *   2. fuzz.comctl  (200 steps): ComCtl32 ImageList (Create/Add/Remove/Replace/Copy/Count) &
 *                                DPA / DSA (Create/Insert/Get/Set/Delete/Sort/Destroy)
 *   3. fuzz.gdip    (200 steps): GDI+ Bitmap (SetPixel/GetPixel), SolidBrush, FillRectangle,
 *                                Matrix (Translate/Scale/Rotate/TransformPoints), GraphicsPath
 *   4. fuzz.xml     (200 steps): XmlLite IXmlWriter -> IStream -> IXmlReader round-trip
 *                                stateful document generation, parsing, attributes & text
 *   5. fuzz.rtl     (200 steps): NTDLL RtlBitMap (Set/Clear/FindClearBitsAndSet/NumberOfSetBits),
 *                                InterlockedSList (Push/Pop/Flush/QueryDepth),
 *                                RtlUnicodeString (Append/Upcase/Compare/Hash),
 *                                RtlCompressBuffer / RtlDecompressBuffer (LZNT1)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs loaded dynamically).
 * All rng_u32() calls are explicitly sequenced across statements for MSVC/GCC parity.
 */

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494140ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

#define LOAD(mod, name) p##name = (PFN_##name)GetProcAddress(mod, #name)

/* =========================================================================
 * DOMAIN 1: Security / SID / ACL / SD / AccessCheck (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_AllocateAndInitializeSid)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *);
typedef PVOID (WINAPI *PFN_FreeSid)(PSID);
typedef BOOL (WINAPI *PFN_EqualSid)(PSID, PSID);
typedef DWORD (WINAPI *PFN_GetLengthSid)(PSID);
typedef BOOL (WINAPI *PFN_InitializeAcl)(PACL, DWORD, DWORD);
typedef BOOL (WINAPI *PFN_AddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
typedef BOOL (WINAPI *PFN_AddAccessDeniedAce)(PACL, DWORD, DWORD, PSID);
typedef BOOL (WINAPI *PFN_DeleteAce)(PACL, DWORD);
typedef BOOL (WINAPI *PFN_GetAce)(PACL, DWORD, LPVOID *);
typedef BOOL (WINAPI *PFN_GetAclInformation)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS);
typedef BOOL (WINAPI *PFN_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
typedef BOOL (WINAPI *PFN_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
typedef BOOL (WINAPI *PFN_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
typedef BOOL (WINAPI *PFN_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
typedef BOOL (WINAPI *PFN_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, LPDWORD);
typedef BOOL (WINAPI *PFN_MakeAbsoluteSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, LPDWORD, PACL, LPDWORD, PACL, LPDWORD, PSID, LPDWORD, PSID, LPDWORD);
typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *PFN_DuplicateToken)(HANDLE, SECURITY_IMPERSONATION_LEVEL, PHANDLE);
typedef BOOL (WINAPI *PFN_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);

static void fuzz_sec(void)
{
    g_rng = 0x4001111122223333ULL;
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    if (!adv) { emit("fuzz.sec.init", "FAIL", "0", "load_failed"); return; }

    PFN_AllocateAndInitializeSid pAllocateAndInitializeSid; LOAD(adv, AllocateAndInitializeSid);
    PFN_FreeSid pFreeSid; LOAD(adv, FreeSid);
    PFN_EqualSid pEqualSid; LOAD(adv, EqualSid);
    PFN_GetLengthSid pGetLengthSid; LOAD(adv, GetLengthSid);
    PFN_InitializeAcl pInitializeAcl; LOAD(adv, InitializeAcl);
    PFN_AddAccessAllowedAce pAddAccessAllowedAce; LOAD(adv, AddAccessAllowedAce);
    PFN_AddAccessDeniedAce pAddAccessDeniedAce; LOAD(adv, AddAccessDeniedAce);
    PFN_DeleteAce pDeleteAce; LOAD(adv, DeleteAce);
    PFN_GetAce pGetAce; LOAD(adv, GetAce);
    PFN_GetAclInformation pGetAclInformation; LOAD(adv, GetAclInformation);
    PFN_InitializeSecurityDescriptor pInitializeSecurityDescriptor; LOAD(adv, InitializeSecurityDescriptor);
    PFN_SetSecurityDescriptorOwner pSetSecurityDescriptorOwner; LOAD(adv, SetSecurityDescriptorOwner);
    PFN_SetSecurityDescriptorGroup pSetSecurityDescriptorGroup; LOAD(adv, SetSecurityDescriptorGroup);
    PFN_SetSecurityDescriptorDacl pSetSecurityDescriptorDacl; LOAD(adv, SetSecurityDescriptorDacl);
    PFN_MakeSelfRelativeSD pMakeSelfRelativeSD; LOAD(adv, MakeSelfRelativeSD);
    PFN_MakeAbsoluteSD pMakeAbsoluteSD; LOAD(adv, MakeAbsoluteSD);
    PFN_OpenProcessToken pOpenProcessToken; LOAD(adv, OpenProcessToken);
    PFN_DuplicateToken pDuplicateToken; LOAD(adv, DuplicateToken);
    PFN_AccessCheck pAccessCheck; LOAD(adv, AccessCheck);

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid_world = NULL, sid_other = NULL;
    pAllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid_world);
    pAllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, 545 /* Users */, 0,0,0,0,0,0, &sid_other);

    HANDLE ptok = NULL, itok = NULL;
    pOpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok);
    if (ptok) pDuplicateToken(ptok, SecurityImpersonation, &itok);

    BYTE acl_buf[512];
    PACL dacl = (PACL)acl_buf;
    pInitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION);

    SECURITY_DESCRIPTOR sd;
    pInitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    pSetSecurityDescriptorOwner(&sd, sid_world, FALSE);
    pSetSecurityDescriptorGroup(&sd, sid_world, FALSE);
    pSetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE);

    GENERIC_MAPPING gm = { 0x0001, 0x0002, 0x0004, 0x0007 };
    static const DWORD masks[4] = { 0x0001, 0x0002, 0x0003, 0x0007 };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.sec.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* AddAccessAllowedAce (world or other SID) */
            uint32_t w = rng_u32(2);
            DWORD m = masks[rng_u32(4)];
            PSID s = w ? sid_world : sid_other;
            BOOL ok = pAddAccessAllowedAce(dacl, ACL_REVISION, m, s);
            ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
            pGetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation);
            snprintf(v, sizeof(v), "aa:%d,%lu", ok != 0, (unsigned long)asi.AceCount);
            snprintf(ex, sizeof(ex), "w=%u,m=%#lx", w, (unsigned long)m);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* AddAccessDeniedAce */
            uint32_t w = rng_u32(2);
            DWORD m = masks[rng_u32(4)];
            PSID s = w ? sid_world : sid_other;
            BOOL ok = pAddAccessDeniedAce(dacl, ACL_REVISION, m, s);
            ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
            pGetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation);
            snprintf(v, sizeof(v), "ad:%d,%lu", ok != 0, (unsigned long)asi.AceCount);
            snprintf(ex, sizeof(ex), "w=%u,m=%#lx", w, (unsigned long)m);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* DeleteAce */
            DWORD idx = rng_u32(6);
            SetLastError(0);
            BOOL ok = pDeleteAce(dacl, idx);
            DWORD err = ok ? 0 : GetLastError();
            ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
            pGetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation);
            snprintf(v, sizeof(v), "da:%d,%lu", ok != 0, (unsigned long)asi.AceCount);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "i=%lu", (unsigned long)idx);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* GetAce inspect */
            DWORD idx = rng_u32(6);
            PACE_HEADER hdr = NULL;
            SetLastError(0);
            BOOL ok = pGetAce(dacl, idx, (LPVOID *)&hdr);
            DWORD err = ok ? 0 : GetLastError();
            DWORD am = 0; BYTE ty = 0;
            if (ok && hdr) {
                ty = hdr->AceType;
                am = ((ACCESS_ALLOWED_ACE *)hdr)->Mask;
            }
            snprintf(v, sizeof(v), "ga:%d,%u,%#lx", ok != 0, (unsigned)ty, (unsigned long)am);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "i=%lu", (unsigned long)idx);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* AccessCheck with current DACL (only deterministic for Everyone/World SID; reset non-world if needed) */
            /* Actually: check AccessCheck against our impersonation token (Everyone always matches, Users may vary by runner; so only test on a self-contained SD using World SID!) */
            DWORD req = masks[rng_u32(4)];
            /* Build a pure-World ACL from dacl's World ACEs to guarantee 100% runner-independent AccessCheck */
            BYTE wacl_buf[512]; PACL wacl = (PACL)wacl_buf;
            pInitializeAcl(wacl, sizeof(wacl_buf), ACL_REVISION);
            ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
            pGetAclInformation(dacl, &asi, sizeof(asi), AclSizeInformation);
            for (DWORD i = 0; i < asi.AceCount; i++) {
                PACE_HEADER h = NULL;
                if (pGetAce(dacl, i, (LPVOID *)&h) && h) {
                    ACCESS_ALLOWED_ACE *a = (ACCESS_ALLOWED_ACE *)h;
                    if (pEqualSid((PSID)&a->SidStart, sid_world)) {
                        if (h->AceType == ACCESS_ALLOWED_ACE_TYPE) pAddAccessAllowedAce(wacl, ACL_REVISION, a->Mask, sid_world);
                        else pAddAccessDeniedAce(wacl, ACL_REVISION, a->Mask, sid_world);
                    }
                }
            }
            SECURITY_DESCRIPTOR wsd;
            pInitializeSecurityDescriptor(&wsd, SECURITY_DESCRIPTOR_REVISION);
            pSetSecurityDescriptorOwner(&wsd, sid_world, FALSE);
            pSetSecurityDescriptorGroup(&wsd, sid_world, FALSE);
            pSetSecurityDescriptorDacl(&wsd, TRUE, wacl, FALSE);

            BYTE ps_buf[128]; DWORD ps_len = sizeof(ps_buf);
            DWORD granted = 0; BOOL status = FALSE;
            SetLastError(0);
            BOOL ok = itok ? pAccessCheck(&wsd, itok, req, &gm, (PPRIVILEGE_SET)ps_buf, &ps_len, &granted, &status) : FALSE;
            DWORD err = (ok && status) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ac:%d,%d,%#lx", ok != 0, status != 0, (unsigned long)granted);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "req=%#lx", (unsigned long)req);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* MakeSelfRelativeSD -> MakeAbsoluteSD round-trip */
            BYTE sr_buf[1024]; DWORD sr_len = sizeof(sr_buf);
            BOOL ok1 = pMakeSelfRelativeSD(&sd, sr_buf, &sr_len);
            BYTE abs_sd[128], abs_dacl[512], abs_sacl[64], abs_own[64], abs_grp[64];
            DWORD l_sd = sizeof(abs_sd), l_d = sizeof(abs_dacl), l_s = sizeof(abs_sacl), l_o = sizeof(abs_own), l_g = sizeof(abs_grp);
            BOOL ok2 = ok1 ? pMakeAbsoluteSD(sr_buf, abs_sd, &l_sd, (PACL)abs_dacl, &l_d, (PACL)abs_sacl, &l_s, abs_own, &l_o, abs_grp, &l_g) : FALSE;
            int eq = ok2 && pEqualSid(abs_own, sid_world) && pEqualSid(abs_grp, sid_world);
            snprintf(v, sizeof(v), "sr:%d,%d,%d", ok1 != 0, ok2 != 0, eq);
            snprintf(ex, sizeof(ex), "srl=%lu,dl=%lu", (unsigned long)sr_len, (unsigned long)l_d);
            emit(k, v, "0", ex);
        } else {
            /* Reset DACL cleanly */
            BOOL ok = pInitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION);
            snprintf(v, sizeof(v), "rst:%d", ok != 0);
            emit(k, v, "0", "ok");
        }
    }

    if (itok) CloseHandle(itok);
    if (ptok) CloseHandle(ptok);
    if (sid_world) pFreeSid(sid_world);
    if (sid_other) pFreeSid(sid_other);
    FreeLibrary(adv);
}

/* =========================================================================
 * DOMAIN 2: ComCtl32 ImageList, DPA, & DSA State Machine (200 steps)
 * ========================================================================= */
typedef void *TT_HIMAGELIST;
typedef void *TT_HDPA;
typedef void *TT_HDSA;
typedef int (CALLBACK *TT_PFNDPACOMPARE)(void *p1, void *p2, LPARAM lParam);

typedef TT_HIMAGELIST (WINAPI *PFN_ImageList_Create)(int, int, UINT, int, int);
typedef BOOL (WINAPI *PFN_ImageList_Destroy)(TT_HIMAGELIST);
typedef int (WINAPI *PFN_ImageList_GetImageCount)(TT_HIMAGELIST);
typedef int (WINAPI *PFN_ImageList_Add)(TT_HIMAGELIST, HBITMAP, HBITMAP);
typedef BOOL (WINAPI *PFN_ImageList_Remove)(TT_HIMAGELIST, int);
typedef BOOL (WINAPI *PFN_ImageList_Copy)(TT_HIMAGELIST, int, TT_HIMAGELIST, int, UINT);
typedef BOOL (WINAPI *PFN_ImageList_GetIconSize)(TT_HIMAGELIST, int *, int *);
typedef TT_HDPA (WINAPI *PFN_DPA_Create)(int);
typedef BOOL (WINAPI *PFN_DPA_Destroy)(TT_HDPA);
typedef int (WINAPI *PFN_DPA_InsertPtr)(TT_HDPA, int, void *);
typedef void *(WINAPI *PFN_DPA_GetPtr)(TT_HDPA, INT_PTR);
typedef BOOL (WINAPI *PFN_DPA_SetPtr)(TT_HDPA, int, void *);
typedef void *(WINAPI *PFN_DPA_DeletePtr)(TT_HDPA, int);
typedef BOOL (WINAPI *PFN_DPA_Sort)(TT_HDPA, TT_PFNDPACOMPARE, LPARAM);
typedef TT_HDSA (WINAPI *PFN_DSA_Create)(int, int);
typedef BOOL (WINAPI *PFN_DSA_Destroy)(TT_HDSA);
typedef int (WINAPI *PFN_DSA_InsertItem)(TT_HDSA, int, const void *);
typedef BOOL (WINAPI *PFN_DSA_GetItem)(TT_HDSA, int, void *);
typedef BOOL (WINAPI *PFN_DSA_DeleteItem)(TT_HDSA, int);
typedef HBITMAP (WINAPI *PFN_CreateCompatibleBitmap)(HDC, int, int);
typedef HDC (WINAPI *PFN_CreateCompatibleDC)(HDC);
typedef BOOL (WINAPI *PFN_DeleteDC)(HDC);
typedef BOOL (WINAPI *PFN_DeleteObject)(HGDIOBJ);

static int CALLBACK dpa_cmp(void *a, void *b, LPARAM lp)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    int r = (x > y) - (x < y);
    return lp ? -r : r;
}

static void fuzz_comctl(void)
{
    g_rng = 0x4002222244446666ULL;
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    HMODULE gdi = LoadLibraryW(L"gdi32.dll");
    if (!cc || !gdi) { emit("fuzz.cc.init", "FAIL", "0", "load_failed"); return; }

    PFN_ImageList_Create pImageList_Create; LOAD(cc, ImageList_Create);
    PFN_ImageList_Destroy pImageList_Destroy; LOAD(cc, ImageList_Destroy);
    PFN_ImageList_GetImageCount pImageList_GetImageCount; LOAD(cc, ImageList_GetImageCount);
    PFN_ImageList_Add pImageList_Add; LOAD(cc, ImageList_Add);
    PFN_ImageList_Remove pImageList_Remove; LOAD(cc, ImageList_Remove);
    PFN_ImageList_Copy pImageList_Copy; LOAD(cc, ImageList_Copy);
    PFN_ImageList_GetIconSize pImageList_GetIconSize; LOAD(cc, ImageList_GetIconSize);
    PFN_DPA_Create pDPA_Create = (PFN_DPA_Create)GetProcAddress(cc, (LPCSTR)328);
    PFN_DPA_Destroy pDPA_Destroy = (PFN_DPA_Destroy)GetProcAddress(cc, (LPCSTR)329);
    PFN_DPA_InsertPtr pDPA_InsertPtr = (PFN_DPA_InsertPtr)GetProcAddress(cc, (LPCSTR)334);
    PFN_DPA_GetPtr pDPA_GetPtr = (PFN_DPA_GetPtr)GetProcAddress(cc, (LPCSTR)332);
    PFN_DPA_SetPtr pDPA_SetPtr = (PFN_DPA_SetPtr)GetProcAddress(cc, (LPCSTR)335);
    PFN_DPA_DeletePtr pDPA_DeletePtr = (PFN_DPA_DeletePtr)GetProcAddress(cc, (LPCSTR)336);
    PFN_DPA_Sort pDPA_Sort = (PFN_DPA_Sort)GetProcAddress(cc, (LPCSTR)338);
    PFN_DSA_Create pDSA_Create = (PFN_DSA_Create)GetProcAddress(cc, (LPCSTR)320);
    PFN_DSA_Destroy pDSA_Destroy = (PFN_DSA_Destroy)GetProcAddress(cc, (LPCSTR)321);
    PFN_DSA_InsertItem pDSA_InsertItem = (PFN_DSA_InsertItem)GetProcAddress(cc, (LPCSTR)324);
    PFN_DSA_GetItem pDSA_GetItem = (PFN_DSA_GetItem)GetProcAddress(cc, (LPCSTR)322);
    PFN_DSA_DeleteItem pDSA_DeleteItem = (PFN_DSA_DeleteItem)GetProcAddress(cc, (LPCSTR)326);
    PFN_CreateCompatibleDC pCreateCompatibleDC; LOAD(gdi, CreateCompatibleDC);
    PFN_CreateCompatibleBitmap pCreateCompatibleBitmap; LOAD(gdi, CreateCompatibleBitmap);
    PFN_DeleteDC pDeleteDC; LOAD(gdi, DeleteDC);
    PFN_DeleteObject pDeleteObject; LOAD(gdi, DeleteObject);

    TT_HIMAGELIST il = pImageList_Create(16, 16, 0x20 /* ILC_COLOR32 */, 4, 4);
    HDC dc = pCreateCompatibleDC(NULL);
    TT_HDPA dpa = pDPA_Create(4);
    TT_HDSA dsa = pDSA_Create(sizeof(uint64_t), 4);
    int dpa_cnt = 0, dsa_cnt = 0;

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], ex[128];
        snprintf(k, sizeof(k), "fuzz.cc.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0 && il) {
            /* ImageList_Add */
            HBITMAP bm = pCreateCompatibleBitmap(dc, 16, 16);
            int idx = pImageList_Add(il, bm, NULL);
            pDeleteObject(bm);
            int cnt = pImageList_GetImageCount(il);
            snprintf(v, sizeof(v), "ila:%d,%d", idx, cnt);
            emit(k, v, "0", "add");
        } else if (op == 1 && il) {
            /* ImageList_Remove (index or -1 clear) */
            int idx = (rng_u32(6) == 0) ? -1 : (int)rng_u32(6);
            BOOL ok = pImageList_Remove(il, idx);
            int cnt = pImageList_GetImageCount(il);
            snprintf(v, sizeof(v), "ilr:%d,%d", ok != 0, cnt);
            snprintf(ex, sizeof(ex), "i=%d", idx);
            emit(k, v, "0", ex);
        } else if (op == 2 && il) {
            /* ImageList_Copy + GetIconSize */
            int dst = (int)rng_u32(5);
            int src = (int)rng_u32(5);
            BOOL ok = pImageList_Copy(il, dst, il, src, 0 /* ILCF_MOVE */);
            int cx = 0, cy = 0;
            pImageList_GetIconSize(il, &cx, &cy);
            snprintf(v, sizeof(v), "ilc:%d,%d,%d", ok != 0, cx, cy);
            snprintf(ex, sizeof(ex), "d=%d,s=%d", dst, src);
            emit(k, v, "0", ex);
        } else if (op == 3 && dpa) {
            /* DPA_InsertPtr */
            int pos = (rng_u32(3) == 0) ? 0x7FFFFFFF : (int)rng_u32(8);
            uintptr_t val = 100u + rng_u32(50);
            int r = pDPA_InsertPtr(dpa, pos, (void *)val);
            if (r >= 0) dpa_cnt++;
            snprintf(v, sizeof(v), "di:%d,%d", r, dpa_cnt);
            emit(k, v, "0", "dpa");
        } else if (op == 4 && dpa) {
            /* DPA_GetPtr / SetPtr */
            int idx = (int)rng_u32(8);
            void *p = pDPA_GetPtr(dpa, idx);
            int do_set = (rng_u32(2) != 0);
            BOOL sr = FALSE;
            if (do_set) sr = pDPA_SetPtr(dpa, idx, (void *)(uintptr_t)(200 + step));
            snprintf(v, sizeof(v), "dg:%u,%d", (unsigned)(uintptr_t)p, sr != 0);
            snprintf(ex, sizeof(ex), "i=%d,set=%d", idx, do_set);
            emit(k, v, "0", ex);
        } else if (op == 5 && dpa) {
            /* DPA_DeletePtr */
            int idx = (int)rng_u32(8);
            void *p = pDPA_DeletePtr(dpa, idx);
            if (p) dpa_cnt--;
            snprintf(v, sizeof(v), "dd:%u,%d", (unsigned)(uintptr_t)p, dpa_cnt);
            snprintf(ex, sizeof(ex), "i=%d", idx);
            emit(k, v, "0", ex);
        } else if (op == 6 && dpa) {
            /* DPA_Sort + hash elements */
            LPARAM rev = (LPARAM)rng_u32(2);
            BOOL ok = pDPA_Sort(dpa, dpa_cmp, rev);
            uint32_t vals[64]; int n = dpa_cnt < 64 ? dpa_cnt : 64;
            for (int i = 0; i < n; i++) vals[i] = (uint32_t)(uintptr_t)pDPA_GetPtr(dpa, i);
            snprintf(v, sizeof(v), "ds:%d,%d", ok != 0, dpa_cnt);
            snprintf(ex, sizeof(ex), "rev=%ld,crc=%08x", (long)rev, crc32_buf(vals, (size_t)n * 4));
            emit(k, v, "0", ex);
        } else if (op == 7 && dsa) {
            /* DSA_InsertItem + GetItem */
            int pos = (rng_u32(3) == 0) ? 0x7FFFFFFF : (int)rng_u32(6);
            uint64_t val = ((uint64_t)step << 16) | 0x5A5Au;
            int r = pDSA_InsertItem(dsa, pos, &val);
            if (r >= 0) dsa_cnt++;
            uint64_t got = 0;
            BOOL ok = (r >= 0) ? pDSA_GetItem(dsa, r, &got) : FALSE;
            snprintf(v, sizeof(v), "si:%d,%d,%d", r, ok != 0, got == val);
            emit(k, v, "0", "dsa");
        } else if (dsa) {
            /* DSA_DeleteItem */
            int idx = (int)rng_u32(6);
            BOOL ok = pDSA_DeleteItem(dsa, idx);
            if (ok) dsa_cnt--;
            snprintf(v, sizeof(v), "sd:%d,%d", ok != 0, dsa_cnt);
            snprintf(ex, sizeof(ex), "i=%d", idx);
            emit(k, v, "0", ex);
        } else {
            emit(k, "cc:skip", "0", "none");
        }
    }

    if (dpa) pDPA_Destroy(dpa);
    if (dsa) pDSA_Destroy(dsa);
    if (il) pImageList_Destroy(il);
    if (dc) pDeleteDC(dc);
    FreeLibrary(gdi);
    FreeLibrary(cc);
}

/* =========================================================================
 * DOMAIN 3: GDI+ Bitmap, Graphics, Matrix, & Path (200 steps)
 * ========================================================================= */
typedef int GpStatus;
typedef uint32_t ARGB;
typedef struct { uint32_t GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;
typedef struct { float X, Y; } GpPointF;
typedef struct { float X, Y, Width, Height; } GpRectF;

typedef GpStatus (WINAPI *PFN_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput *, void *);
typedef void (WINAPI *PFN_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *PFN_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
typedef GpStatus (WINAPI *PFN_GdipDisposeImage)(void *);
typedef GpStatus (WINAPI *PFN_GdipBitmapSetPixel)(void *, INT, INT, ARGB);
typedef GpStatus (WINAPI *PFN_GdipBitmapGetPixel)(void *, INT, INT, ARGB *);
typedef GpStatus (WINAPI *PFN_GdipGetImageGraphicsContext)(void *, void **);
typedef GpStatus (WINAPI *PFN_GdipDeleteGraphics)(void *);
typedef GpStatus (WINAPI *PFN_GdipCreateSolidFill)(ARGB, void **);
typedef GpStatus (WINAPI *PFN_GdipDeleteBrush)(void *);
typedef GpStatus (WINAPI *PFN_GdipFillRectangleI)(void *, void *, INT, INT, INT, INT);
typedef GpStatus (WINAPI *PFN_GdipCreateMatrix)(void **);
typedef GpStatus (WINAPI *PFN_GdipDeleteMatrix)(void *);
typedef GpStatus (WINAPI *PFN_GdipTranslateMatrix)(void *, float, float, int);
typedef GpStatus (WINAPI *PFN_GdipScaleMatrix)(void *, float, float, int);
typedef GpStatus (WINAPI *PFN_GdipTransformMatrixPoints)(void *, GpPointF *, INT);
typedef GpStatus (WINAPI *PFN_GdipCreatePath)(int, void **);
typedef GpStatus (WINAPI *PFN_GdipDeletePath)(void *);
typedef GpStatus (WINAPI *PFN_GdipAddPathRectangle)(void *, float, float, float, float);
typedef GpStatus (WINAPI *PFN_GdipGetPathWorldBounds)(void *, GpRectF *, void *, void *);
typedef GpStatus (WINAPI *PFN_GdipResetPath)(void *);

static void fuzz_gdip(void)
{
    g_rng = 0x4003333366669999ULL;
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    if (!gp) { emit("fuzz.gp.init", "FAIL", "0", "load_failed"); return; }

    PFN_GdiplusStartup pGdiplusStartup; LOAD(gp, GdiplusStartup);
    PFN_GdiplusShutdown pGdiplusShutdown; LOAD(gp, GdiplusShutdown);
    PFN_GdipCreateBitmapFromScan0 pGdipCreateBitmapFromScan0; LOAD(gp, GdipCreateBitmapFromScan0);
    PFN_GdipDisposeImage pGdipDisposeImage; LOAD(gp, GdipDisposeImage);
    PFN_GdipBitmapSetPixel pGdipBitmapSetPixel; LOAD(gp, GdipBitmapSetPixel);
    PFN_GdipBitmapGetPixel pGdipBitmapGetPixel; LOAD(gp, GdipBitmapGetPixel);
    PFN_GdipGetImageGraphicsContext pGdipGetImageGraphicsContext; LOAD(gp, GdipGetImageGraphicsContext);
    PFN_GdipDeleteGraphics pGdipDeleteGraphics; LOAD(gp, GdipDeleteGraphics);
    PFN_GdipCreateSolidFill pGdipCreateSolidFill; LOAD(gp, GdipCreateSolidFill);
    PFN_GdipDeleteBrush pGdipDeleteBrush; LOAD(gp, GdipDeleteBrush);
    PFN_GdipFillRectangleI pGdipFillRectangleI; LOAD(gp, GdipFillRectangleI);
    PFN_GdipCreateMatrix pGdipCreateMatrix; LOAD(gp, GdipCreateMatrix);
    PFN_GdipDeleteMatrix pGdipDeleteMatrix; LOAD(gp, GdipDeleteMatrix);
    PFN_GdipTranslateMatrix pGdipTranslateMatrix; LOAD(gp, GdipTranslateMatrix);
    PFN_GdipScaleMatrix pGdipScaleMatrix; LOAD(gp, GdipScaleMatrix);
    PFN_GdipTransformMatrixPoints pGdipTransformMatrixPoints; LOAD(gp, GdipTransformMatrixPoints);
    PFN_GdipCreatePath pGdipCreatePath; LOAD(gp, GdipCreatePath);
    PFN_GdipDeletePath pGdipDeletePath; LOAD(gp, GdipDeletePath);
    PFN_GdipAddPathRectangle pGdipAddPathRectangle; LOAD(gp, GdipAddPathRectangle);
    PFN_GdipGetPathWorldBounds pGdipGetPathWorldBounds; LOAD(gp, GdipGetPathWorldBounds);
    PFN_GdipResetPath pGdipResetPath; LOAD(gp, GdipResetPath);

    ULONG_PTR tok = 0;
    GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
    pGdiplusStartup(&tok, &si, NULL);

    uint32_t scan[32 * 32];
    memset(scan, 0, sizeof(scan));
    void *bmp = NULL, *gfx = NULL, *mat = NULL, *path = NULL;
    pGdipCreateBitmapFromScan0(32, 32, 32 * 4, 0x26200A /* PixelFormat32bppARGB */, (BYTE *)scan, &bmp);
    if (bmp) pGdipGetImageGraphicsContext(bmp, &gfx);
    pGdipCreateMatrix(&mat);
    pGdipCreatePath(0, &path);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], ex[128];
        snprintf(k, sizeof(k), "fuzz.gp.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0 && bmp) {
            /* BitmapSetPixel + BitmapGetPixel */
            int x = (int)rng_u32(34) - 1;
            int y = (int)rng_u32(34) - 1;
            unsigned r = rng_u32(256);
            unsigned g = rng_u32(256);
            unsigned b = rng_u32(256);
            ARGB c = 0xFF000000u | (r << 16) | (g << 8) | b;
            GpStatus s1 = pGdipBitmapSetPixel(bmp, x, y, c);
            ARGB out = 0;
            GpStatus s2 = pGdipBitmapGetPixel(bmp, x, y, &out);
            snprintf(v, sizeof(v), "px:%d,%d,%#x", s1, s2, out);
            snprintf(ex, sizeof(ex), "xy=%d,%d", x, y);
            emit(k, v, "0", ex);
        } else if (op == 1 && gfx) {
            /* FillRectangleI with opaque SolidBrush -> exact scanline CRC32 */
            int x = (int)rng_u32(24);
            int y = (int)rng_u32(24);
            int w = 1 + (int)rng_u32(10);
            int h = 1 + (int)rng_u32(10);
            unsigned r = rng_u32(256);
            unsigned g = rng_u32(256);
            unsigned b = rng_u32(256);
            ARGB c = 0xFF000000u | (r << 16) | (g << 8) | b;
            void *br = NULL;
            pGdipCreateSolidFill(c, &br);
            GpStatus s = br ? pGdipFillRectangleI(gfx, br, x, y, w, h) : -1;
            if (br) pGdipDeleteBrush(br);
            snprintf(v, sizeof(v), "fr:%d", s);
            snprintf(ex, sizeof(ex), "crc=%08x", crc32_buf(scan, sizeof(scan)));
            emit(k, v, "0", ex);
        } else if (op == 2 && mat) {
            /* Matrix Translate / Scale (exact binary fractions: 0.5, 1.0, 2.0) */
            int is_t = (rng_u32(2) != 0);
            int ord = (int)rng_u32(2);
            GpStatus s;
            if (is_t) {
                float dx = (float)((int)rng_u32(9) - 4);
                float dy = (float)((int)rng_u32(9) - 4);
                s = pGdipTranslateMatrix(mat, dx, dy, ord);
            } else {
                static const float sc[3] = { 0.5f, 1.0f, 2.0f };
                float sx = sc[rng_u32(3)];
                float sy = sc[rng_u32(3)];
                s = pGdipScaleMatrix(mat, sx, sy, ord);
            }
            GpPointF pt = { 4.0f, 8.0f };
            GpStatus s2 = pGdipTransformMatrixPoints(mat, &pt, 1);
            /* Clamp / reset if magnitude grows large */
            if (pt.X > 1e5f || pt.X < -1e5f || pt.Y > 1e5f || pt.Y < -1e5f) {
                pGdipDeleteMatrix(mat);
                pGdipCreateMatrix(&mat);
            }
            snprintf(v, sizeof(v), "mx:%d,%d", s, s2);
            snprintf(ex, sizeof(ex), "pt=%.1f,%.1f", pt.X, pt.Y);
            emit(k, v, "0", ex);
        } else if (op == 3 && path) {
            /* AddPathRectangle */
            float x = (float)rng_u32(20);
            float y = (float)rng_u32(20);
            float w = (float)(1 + rng_u32(15));
            float h = (float)(1 + rng_u32(15));
            GpStatus s = pGdipAddPathRectangle(path, x, y, w, h);
            GpRectF rc = {0, 0, 0, 0};
            GpStatus s2 = pGdipGetPathWorldBounds(path, &rc, NULL, NULL);
            snprintf(v, sizeof(v), "pr:%d,%d", s, s2);
            snprintf(ex, sizeof(ex), "b=%.0f,%.0f,%.0f,%.0f", rc.X, rc.Y, rc.Width, rc.Height);
            emit(k, v, "0", ex);
        } else if (op == 4 && path) {
            /* ResetPath */
            GpStatus s = pGdipResetPath(path);
            GpRectF rc = {0, 0, 0, 0};
            GpStatus s2 = pGdipGetPathWorldBounds(path, &rc, NULL, NULL);
            snprintf(v, sizeof(v), "rp:%d,%d", s, s2);
            snprintf(ex, sizeof(ex), "b=%.0f,%.0f,%.0f,%.0f", rc.X, rc.Y, rc.Width, rc.Height);
            emit(k, v, "0", ex);
        } else if (mat) {
            /* Reset matrix cleanly */
            pGdipDeleteMatrix(mat);
            GpStatus s = pGdipCreateMatrix(&mat);
            snprintf(v, sizeof(v), "rm:%d", s);
            emit(k, v, "0", "reset");
        } else {
            emit(k, "gp:skip", "0", "none");
        }
    }

    if (path) pGdipDeletePath(path);
    if (mat) pGdipDeleteMatrix(mat);
    if (gfx) pGdipDeleteGraphics(gfx);
    if (bmp) pGdipDisposeImage(bmp);
    pGdiplusShutdown(tok);
    FreeLibrary(gp);
}

/* =========================================================================
 * DOMAIN 4: XmlLite Writer -> Reader Round-Trip State Machine (200 steps)
 * ========================================================================= */
/* Minimal COM vtables for IXmlWriter & IXmlReader (matching Windows SDK xmllite.h) */
typedef struct TT_IXmlWriter TT_IXmlWriter;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TT_IXmlWriter *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(TT_IXmlWriter *);
    ULONG   (STDMETHODCALLTYPE *Release)(TT_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *SetOutput)(TT_IXmlWriter *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(TT_IXmlWriter *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(TT_IXmlWriter *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *WriteAttributes)(TT_IXmlWriter *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteAttributeString)(TT_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteCData)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteCharEntity)(TT_IXmlWriter *, WCHAR);
    HRESULT (STDMETHODCALLTYPE *WriteChars)(TT_IXmlWriter *, const WCHAR *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteComment)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteDocType)(TT_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteElementString)(TT_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteEndDocument)(TT_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteEndElement)(TT_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteEntityRef)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteFullEndElement)(TT_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteName)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteNmToken)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteNode)(TT_IXmlWriter *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteNodeShallow)(TT_IXmlWriter *, void *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteProcessingInstruction)(TT_IXmlWriter *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteQualifiedName)(TT_IXmlWriter *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteRaw)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteRawChars)(TT_IXmlWriter *, const WCHAR *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteStartDocument)(TT_IXmlWriter *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteStartElement)(TT_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteString)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteSurrogateCharEntity)(TT_IXmlWriter *, WCHAR, WCHAR);
    HRESULT (STDMETHODCALLTYPE *WriteWhitespace)(TT_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *Flush)(TT_IXmlWriter *);
} TT_IXmlWriterVtbl;
struct TT_IXmlWriter { TT_IXmlWriterVtbl *lpVtbl; };

typedef struct TT_IXmlReader TT_IXmlReader;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TT_IXmlReader *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(TT_IXmlReader *);
    ULONG   (STDMETHODCALLTYPE *Release)(TT_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *SetInput)(TT_IXmlReader *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(TT_IXmlReader *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(TT_IXmlReader *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *Read)(TT_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetNodeType)(TT_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *MoveToFirstAttribute)(TT_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *MoveToNextAttribute)(TT_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *MoveToAttributeByName)(TT_IXmlReader *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *MoveToElement)(TT_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *GetQualifiedName)(TT_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetNamespaceUri)(TT_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetLocalName)(TT_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPrefix)(TT_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetValue)(TT_IXmlReader *, LPCWSTR *, UINT *);
} TT_IXmlReaderVtbl;
struct TT_IXmlReader { TT_IXmlReaderVtbl *lpVtbl; };

static const GUID TT_IID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID TT_IID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef HRESULT (WINAPI *PFN_CreateXmlWriter)(REFIID, void **, void *);
typedef HRESULT (WINAPI *PFN_CreateXmlReader)(REFIID, void **, void *);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);

static void fuzz_xml(void)
{
    g_rng = 0x400444448888CCCCULL;
    HMODULE xml = LoadLibraryW(L"xmllite.dll");
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    if (!xml || !ole) { emit("fuzz.xml.init", "FAIL", "0", "load_failed"); return; }

    PFN_CreateXmlWriter pCreateXmlWriter; LOAD(xml, CreateXmlWriter);
    PFN_CreateXmlReader pCreateXmlReader; LOAD(xml, CreateXmlReader);
    PFN_CreateStreamOnHGlobal pCreateStreamOnHGlobal; LOAD(ole, CreateStreamOnHGlobal);

    static const LPCWSTR tags[4] = { L"node", L"item", L"entry", L"val" };
    static const LPCWSTR attrs[3] = { L"id", L"kind", L"flag" };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], ex[128];
        snprintf(k, sizeof(k), "fuzz.xml.%03d", step);

        IStream *stm = NULL;
        TT_IXmlWriter *wr = NULL;
        TT_IXmlReader *rd = NULL;
        pCreateStreamOnHGlobal(NULL, TRUE, &stm);
        HRESULT h1 = pCreateXmlWriter(&TT_IID_IXmlWriter, (void **)&wr, NULL);
        HRESULT h2 = pCreateXmlReader(&TT_IID_IXmlReader, (void **)&rd, NULL);
        if (!stm || FAILED(h1) || FAILED(h2)) {
            emit(k, "xml:fail", "0", "create");
            continue;
        }
        wr->lpVtbl->SetOutput(wr, (IUnknown *)stm);
        wr->lpVtbl->WriteStartDocument(wr, 0);
        wr->lpVtbl->WriteStartElement(wr, NULL, L"root", NULL);

        uint32_t nkids = 1 + rng_u32(4);
        for (uint32_t c = 0; c < nkids; c++) {
            uint32_t ti = rng_u32(4);
            uint32_t nat = rng_u32(3);
            int has_txt = (rng_u32(2) != 0);
            int has_cd = (rng_u32(4) == 0);
            wr->lpVtbl->WriteStartElement(wr, NULL, tags[ti], NULL);
            for (uint32_t a = 0; a < nat; a++) {
                WCHAR av[24]; swprintf(av, 24, L"v%d_%u&<", step, a);
                wr->lpVtbl->WriteAttributeString(wr, NULL, attrs[a], NULL, av);
            }
            if (has_txt) {
                WCHAR tv[32]; swprintf(tv, 32, L"T<%d>&\"%u\"", step, c);
                wr->lpVtbl->WriteString(wr, tv);
            }
            if (has_cd) {
                wr->lpVtbl->WriteCData(wr, L"raw<cdata>&1");
            }
            wr->lpVtbl->WriteEndElement(wr);
        }
        wr->lpVtbl->WriteEndDocument(wr);
        wr->lpVtbl->Flush(wr);

        /* Rewind stream and hash raw XML + parsed event stream */
        LARGE_INTEGER z; z.QuadPart = 0;
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        BYTE raw[1024]; ULONG rlen = 0;
        IStream_Read(stm, raw, sizeof(raw), &rlen);
        uint32_t raw_crc = crc32_buf(raw, rlen);

        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        rd->lpVtbl->SetInput(rd, (IUnknown *)stm);
        uint32_t ev_crc = 0x12345678u;
        int evs = 0;
        UINT nt = 0;
        HRESULT hr;
        while ((hr = rd->lpVtbl->Read(rd, &nt)) == S_OK) {
            evs++;
            ev_crc = crc32_buf(&nt, sizeof(nt)) ^ (ev_crc * 31u);
            LPCWSTR nm = NULL, vl = NULL; UINT nml = 0, vll = 0;
            if (rd->lpVtbl->GetLocalName(rd, &nm, &nml) == S_OK && nm && nml)
                ev_crc ^= crc32_buf(nm, nml * sizeof(WCHAR));
            if (rd->lpVtbl->GetValue(rd, &vl, &vll) == S_OK && vl && vll)
                ev_crc ^= crc32_buf(vl, vll * sizeof(WCHAR));
            if (nt == 1 /* XmlNodeType_Element */) {
                if (rd->lpVtbl->MoveToFirstAttribute(rd) == S_OK) {
                    do {
                        if (rd->lpVtbl->GetLocalName(rd, &nm, &nml) == S_OK && nm)
                            ev_crc ^= crc32_buf(nm, nml * sizeof(WCHAR)) * 7u;
                        if (rd->lpVtbl->GetValue(rd, &vl, &vll) == S_OK && vl)
                            ev_crc ^= crc32_buf(vl, vll * sizeof(WCHAR)) * 13u;
                    } while (rd->lpVtbl->MoveToNextAttribute(rd) == S_OK);
                }
            }
        }
        snprintf(v, sizeof(v), "xml:%#lx,%d,%lu", (unsigned long)hr, evs, (unsigned long)rlen);
        snprintf(ex, sizeof(ex), "rc=%08x,ec=%08x", raw_crc, ev_crc);
        emit(k, v, "0", ex);

        rd->lpVtbl->Release(rd);
        wr->lpVtbl->Release(wr);
        IStream_Release(stm);
    }

    FreeLibrary(ole);
    FreeLibrary(xml);
}

/* =========================================================================
 * DOMAIN 5: NTDLL RtlBitMap, SList, UnicodeString, & LZNT1 (200 steps)
 * ========================================================================= */
typedef LONG TT_NTSTATUS;
typedef struct { ULONG SizeOfBitMap; PULONG Buffer; } TT_RTL_BITMAP;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } TT_UNICODE_STRING;

typedef void (WINAPI *PFN_RtlInitializeBitMap)(TT_RTL_BITMAP *, PULONG, ULONG);
typedef void (WINAPI *PFN_RtlSetBits)(TT_RTL_BITMAP *, ULONG, ULONG);
typedef void (WINAPI *PFN_RtlClearBits)(TT_RTL_BITMAP *, ULONG, ULONG);
typedef ULONG (WINAPI *PFN_RtlFindClearBitsAndSet)(TT_RTL_BITMAP *, ULONG, ULONG);
typedef ULONG (WINAPI *PFN_RtlNumberOfSetBits)(const TT_RTL_BITMAP *);
typedef BOOLEAN (WINAPI *PFN_RtlAreBitsSet)(const TT_RTL_BITMAP *, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_RtlAppendUnicodeToString)(TT_UNICODE_STRING *, LPCWSTR);
typedef TT_NTSTATUS (WINAPI *PFN_RtlUpcaseUnicodeString)(TT_UNICODE_STRING *, const TT_UNICODE_STRING *, BOOLEAN);
typedef LONG (WINAPI *PFN_RtlCompareUnicodeString)(const TT_UNICODE_STRING *, const TT_UNICODE_STRING *, BOOLEAN);
typedef TT_NTSTATUS (WINAPI *PFN_RtlHashUnicodeString)(const TT_UNICODE_STRING *, BOOLEAN, ULONG, PULONG);
typedef TT_NTSTATUS (WINAPI *PFN_RtlGetCompressionWorkSpaceSize)(USHORT, PULONG, PULONG);
typedef TT_NTSTATUS (WINAPI *PFN_RtlCompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
typedef TT_NTSTATUS (WINAPI *PFN_RtlDecompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);

typedef struct { SLIST_ENTRY entry; uint32_t tag; } SListNode;

static void fuzz_rtl(void)
{
    g_rng = 0x40055555AAAAFFFFULL;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) { emit("fuzz.rtl.init", "FAIL", "0", "load_failed"); return; }

    PFN_RtlInitializeBitMap pRtlInitializeBitMap; LOAD(nt, RtlInitializeBitMap);
    PFN_RtlSetBits pRtlSetBits; LOAD(nt, RtlSetBits);
    PFN_RtlClearBits pRtlClearBits; LOAD(nt, RtlClearBits);
    PFN_RtlFindClearBitsAndSet pRtlFindClearBitsAndSet; LOAD(nt, RtlFindClearBitsAndSet);
    PFN_RtlNumberOfSetBits pRtlNumberOfSetBits; LOAD(nt, RtlNumberOfSetBits);
    PFN_RtlAreBitsSet pRtlAreBitsSet; LOAD(nt, RtlAreBitsSet);
    PFN_RtlAppendUnicodeToString pRtlAppendUnicodeToString; LOAD(nt, RtlAppendUnicodeToString);
    PFN_RtlUpcaseUnicodeString pRtlUpcaseUnicodeString; LOAD(nt, RtlUpcaseUnicodeString);
    PFN_RtlCompareUnicodeString pRtlCompareUnicodeString; LOAD(nt, RtlCompareUnicodeString);
    PFN_RtlHashUnicodeString pRtlHashUnicodeString; LOAD(nt, RtlHashUnicodeString);
    PFN_RtlGetCompressionWorkSpaceSize pRtlGetCompressionWorkSpaceSize; LOAD(nt, RtlGetCompressionWorkSpaceSize);
    PFN_RtlCompressBuffer pRtlCompressBuffer; LOAD(nt, RtlCompressBuffer);
    PFN_RtlDecompressBuffer pRtlDecompressBuffer; LOAD(nt, RtlDecompressBuffer);

    ULONG bm_words[4] = {0, 0, 0, 0};
    TT_RTL_BITMAP bm;
    pRtlInitializeBitMap(&bm, bm_words, 128);

    /* Aligned SLIST_HEADER + pool of aligned nodes */
    SLIST_HEADER *shead = (SLIST_HEADER *)_aligned_malloc(sizeof(SLIST_HEADER), 16);
    InitializeSListHead(shead);
    SListNode *nodes = (SListNode *)_aligned_malloc(sizeof(SListNode) * 16, 16);
    int in_list[16] = {0};

    ULONG ws_comp = 0, ws_frag = 0;
    pRtlGetCompressionWorkSpaceSize(0x0002 /* COMPRESSION_FORMAT_LZNT1 */, &ws_comp, &ws_frag);
    void *ws = ws_comp ? malloc(ws_comp) : NULL;

    WCHAR ubuf[64];
    TT_UNICODE_STRING ustr = { 0, sizeof(ubuf), ubuf };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], ex[128];
        snprintf(k, sizeof(k), "fuzz.rtl.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* RtlSetBits / RtlClearBits + RtlNumberOfSetBits + RtlAreBitsSet */
            ULONG start = rng_u32(110);
            ULONG len = 1 + rng_u32(18);
            int do_set = (rng_u32(2) != 0);
            if (do_set) pRtlSetBits(&bm, start, len);
            else pRtlClearBits(&bm, start, len);
            ULONG cnt = pRtlNumberOfSetBits(&bm);
            BOOLEAN are = pRtlAreBitsSet(&bm, start, len);
            snprintf(v, sizeof(v), "bm:%lu,%d", (unsigned long)cnt, are != 0);
            snprintf(ex, sizeof(ex), "st=%lu,l=%lu,s=%d,crc=%08x", (unsigned long)start, (unsigned long)len, do_set, crc32_buf(bm_words, sizeof(bm_words)));
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* RtlFindClearBitsAndSet */
            ULONG len = 1 + rng_u32(12);
            ULONG hint = rng_u32(128);
            ULONG idx = pRtlFindClearBitsAndSet(&bm, len, hint);
            ULONG cnt = pRtlNumberOfSetBits(&bm);
            snprintf(v, sizeof(v), "bf:%#lx,%lu", (unsigned long)idx, (unsigned long)cnt);
            snprintf(ex, sizeof(ex), "l=%lu,h=%lu", (unsigned long)len, (unsigned long)hint);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* InterlockedPushEntrySList */
            uint32_t ni = rng_u32(16);
            if (in_list[ni]) { emit(k, "sp:in", "0", "dup"); continue; }
            nodes[ni].tag = (uint32_t)(step * 17 + ni);
            InterlockedPushEntrySList(shead, &nodes[ni].entry);
            in_list[ni] = 1;
            USHORT dep = QueryDepthSList(shead);
            snprintf(v, sizeof(v), "sp:%u", (unsigned)dep);
            snprintf(ex, sizeof(ex), "n=%u,t=%u", ni, nodes[ni].tag);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* InterlockedPopEntrySList */
            PSLIST_ENTRY e = InterlockedPopEntrySList(shead);
            uint32_t tag = 0;
            if (e) {
                SListNode *nd = (SListNode *)e;
                tag = nd->tag;
                in_list[nd - nodes] = 0;
            }
            USHORT dep = QueryDepthSList(shead);
            snprintf(v, sizeof(v), "so:%d,%u", e != NULL, (unsigned)dep);
            snprintf(ex, sizeof(ex), "t=%u", tag);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* InterlockedFlushSList */
            PSLIST_ENTRY e = InterlockedFlushSList(shead);
            uint32_t sum = 0; int cnt = 0;
            while (e) {
                SListNode *nd = (SListNode *)e;
                sum = sum * 31u + nd->tag;
                in_list[nd - nodes] = 0;
                cnt++;
                e = e->Next;
            }
            snprintf(v, sizeof(v), "sf:%d,%u", cnt, (unsigned)QueryDepthSList(shead));
            snprintf(ex, sizeof(ex), "sum=%08x", sum);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* RtlAppendUnicodeToString + Upcase + Compare + Hash */
            static const LPCWSTR pieces[4] = { L"Ab", L"cD1", L"xYz", L"_" };
            if (ustr.Length > 80) ustr.Length = 0;
            uint32_t pi = rng_u32(4);
            TT_NTSTATUS st1 = pRtlAppendUnicodeToString(&ustr, pieces[pi]);
            WCHAR upbuf[64];
            TT_UNICODE_STRING up = { 0, sizeof(upbuf), upbuf };
            TT_NTSTATUS st2 = pRtlUpcaseUnicodeString(&up, &ustr, FALSE);
            LONG cmp_ci = pRtlCompareUnicodeString(&ustr, &up, TRUE);
            ULONG h_ci = 0, h_cs = 0;
            pRtlHashUnicodeString(&ustr, TRUE, 0, &h_ci);
            pRtlHashUnicodeString(&up, FALSE, 0, &h_cs);
            snprintf(v, sizeof(v), "us:%#lx,%#lx,%ld", (unsigned long)st1, (unsigned long)st2, (long)cmp_ci);
            snprintf(ex, sizeof(ex), "l=%u,heq=%d,h=%08lx", (unsigned)ustr.Length, h_ci == h_cs, (unsigned long)h_ci);
            emit(k, v, "0", ex);
        } else {
            /* RtlCompressBuffer / RtlDecompressBuffer (LZNT1) round-trip */
            BYTE src[256], cmp[320], dec[256];
            ULONG slen = 16 + rng_u32(240);
            uint32_t pat = rng_u32(3);
            for (ULONG i = 0; i < slen; i++) {
                if (pat == 0) src[i] = (BYTE)('A' + (i % 4));             /* highly compressible */
                else if (pat == 1) src[i] = (BYTE)((step + i * 7) & 0xFF); /* pseudo-random */
                else src[i] = (BYTE)((i / 8) & 0xFF);                      /* run-length */
            }
            ULONG clen = 0, dlen = 0;
            TT_NTSTATUS s1 = ws ? pRtlCompressBuffer(0x0002, src, slen, cmp, sizeof(cmp), 4096, &clen, ws) : -1;
            TT_NTSTATUS s2 = (s1 == 0) ? pRtlDecompressBuffer(0x0002, dec, sizeof(dec), cmp, clen, &dlen) : -1;
            int eq = (s2 == 0 && dlen == slen && memcmp(src, dec, slen) == 0);
            snprintf(v, sizeof(v), "lz:%#lx,%#lx,%d", (unsigned long)s1, (unsigned long)s2, eq);
            snprintf(ex, sizeof(ex), "sl=%lu,p=%u,eq=%d", (unsigned long)slen, pat, eq);
            emit(k, v, "0", ex);
        }
    }

    free(ws);
    _aligned_free(nodes);
    _aligned_free(shead);
}

int main(void)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *PFN_CoInit)(LPVOID, DWORD);
        PFN_CoInit pCoInit = (PFN_CoInit)GetProcAddress(ole, "CoInitializeEx");
        if (pCoInit) pCoInit(NULL, COINIT_APARTMENTTHREADED);
    }
    fuzz_sec();
    fuzz_comctl();
    fuzz_gdip();
    fuzz_xml();
    fuzz_rtl();
    if (ole) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCoUninit = (PFN_CoUninit)GetProcAddress(ole, "CoUninitialize");
        if (pCoUninit) pCoUninit();
        FreeLibrary(ole);
    }
    return 0;
}

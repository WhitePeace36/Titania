/*
 * libFuzzer harness for src/security_sd.cpp, src/security_aclapi.cpp, src/security_access.cpp,
 * and src/security.cpp:
 *   - SDDL <-> binary SD round-trips (ConvertStringSecurityDescriptorToSecurityDescriptorW/A,
 *     ConvertSecurityDescriptorToStringSecurityDescriptorW/A, ConvertStringSidToSidW/A)
 *   - Binary SD parsing, validation & conversion (view_sd, IsValidSecurityDescriptor,
 *     GetSecurityDescriptorLength, MakeAbsoluteSD, MakeSelfRelativeSD, finish_sd, build_sd)
 *   - ACL / ACE manipulation & validation (IsValidAcl, AddAce, GetAce, DeleteAce,
 *     GetAclInformation, AddAccessAllowedAceEx, AddMandatoryAce, AddConditionalAce,
 *     mapped_acl, inherit_aces, compose_dacl)
 *   - Conditional ACE compiler & decompiler (cond::compile <-> cond::decompile)
 *   - AccessCheck / AccessCheckByType against both standard and restricted impersonation tokens
 *
 * Byte 0 (low 3 bits) selects the test mode; byte 1 supplies flags/indices; remaining bytes are payload.
 */
#include "fuzz_common.h"
#include "security_internal.h"
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>

/* Minimal runtime stubs needed by security*.cpp (isolated from full Titania runtime). */
struct tt_spawn_shared *tt_spawn_info = nullptr;
bool tt_session0 = false;
const char *tt_user_name(void) { return "fuzzuser"; }
char *tt_env_get(const char *) { return nullptr; }
void tt_object_created(tt_object *, const void *) {}
DWORD tt_sa_check(const void *) { return 0; }
bool tt_sa_inherit(const void *) { return false; }
void tt_handle_set_flags(HANDLE, uint8_t, uint8_t) {}

namespace tt_fp {
uint32_t sid_part(int i) { return 0x10203040u + (uint32_t)i * 0x11111111u; }
std::string computer_name() { return "FUZZHOST"; }
}

namespace {

tt_thread g_thread{};

struct HandleSlot {
    tt_object *obj;
    DWORD access;
};
std::unordered_map<uintptr_t, HandleSlot> g_handles;
uintptr_t g_next_handle = 0x100;

} /* namespace */

tt_object *tt_object_new(int type)
{
    tt_object *o = (tt_object *)calloc(1, sizeof *o);
    o->type = type;
    o->refs = 1;
    return o;
}
void tt_object_release(tt_object *o)
{
    if (!o) return;
    if (--o->refs <= 0) {
        if (o->type == TT_OBJ_CUSTOM && o->u.custom.destroy) o->u.custom.destroy(o->u.custom.data);
        free(o);
    }
}
HANDLE tt_handle_alloc_access(tt_object *o, DWORD access)
{
    uintptr_t id = g_next_handle;
    g_next_handle += 4;
    if (g_next_handle > 0x70000000u) g_next_handle = 0x100;
    g_handles[id] = { o, access };
    return (HANDLE)id;
}
HANDLE tt_handle_alloc(tt_object *o) { return tt_handle_alloc_access(o, 0); }
tt_object *tt_handle_get(HANDLE h, int type)
{
    auto it = g_handles.find((uintptr_t)tt_handle_untag(h));
    if (it == g_handles.end()) return nullptr;
    if (type && it->second.obj->type != type) return nullptr;
    it->second.obj->refs++;
    return it->second.obj;
}
DWORD tt_handle_access(HANDLE h)
{
    auto it = g_handles.find((uintptr_t)tt_handle_untag(h));
    return it == g_handles.end() ? 0 : it->second.access;
}
bool tt_handle_close(HANDLE h)
{
    auto it = g_handles.find((uintptr_t)tt_handle_untag(h));
    if (it == g_handles.end()) return false;
    tt_object *o = it->second.obj;
    g_handles.erase(it);
    tt_object_release(o);
    return true;
}

namespace {

typedef BOOL (WINAPI *sddl_to_sd_w_t)(const WCHAR *, DWORD, void **, ULONG *);
typedef BOOL (WINAPI *sddl_to_sd_a_t)(const char *, DWORD, void **, ULONG *);
typedef BOOL (WINAPI *sd_to_sddl_w_t)(const SD_ *, DWORD, DWORD, WCHAR **, ULONG *);
typedef BOOL (WINAPI *sd_to_sddl_a_t)(const SD_ *, DWORD, DWORD, char **, ULONG *);
typedef BOOL (WINAPI *str_to_sid_w_t)(const WCHAR *, void **);
typedef BOOL (WINAPI *str_to_sid_a_t)(const char *, void **);
typedef BOOL (WINAPI *is_valid_sd_t)(const SD_ *);
typedef DWORD (WINAPI *get_sd_len_t)(const SD_ *);
typedef BOOL (WINAPI *make_abs_t)(SD_ *, SD_ *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *);
typedef BOOL (WINAPI *make_rel_t)(SD_ *, void *, DWORD *);
typedef BOOL (WINAPI *is_valid_acl_t)(const ACL_ *);
typedef BOOL (WINAPI *get_ace_t)(ACL_ *, DWORD, void **);
typedef BOOL (WINAPI *del_ace_t)(ACL_ *, DWORD);
typedef BOOL (WINAPI *add_ace_t)(ACL_ *, DWORD, DWORD, void *, DWORD);
typedef BOOL (WINAPI *get_acl_info_t)(ACL_ *, void *, DWORD, int);
typedef BOOL (WINAPI *add_cond_ace_t)(ACL_ *, DWORD, DWORD, UCHAR, DWORD, void *, WCHAR *, DWORD *);
typedef BOOL (WINAPI *add_allow_ex_t)(ACL_ *, DWORD, DWORD, DWORD, void *);
typedef BOOL (WINAPI *add_mand_t)(ACL_ *, DWORD, DWORD, DWORD, void *);
typedef BOOL (WINAPI *set_sd_dacl_t)(SD_ *, BOOL, void *, BOOL);
typedef BOOL (WINAPI *set_sd_sacl_t)(SD_ *, BOOL, void *, BOOL);
typedef BOOL (WINAPI *set_sd_owner_t)(SD_ *, void *, BOOL);
typedef BOOL (WINAPI *set_sd_group_t)(SD_ *, void *, BOOL);
typedef BOOL (WINAPI *access_check_t)(SD_ *, HANDLE, DWORD, const GENERIC_MAPPING_ *, void *, DWORD *, DWORD *, BOOL *);
typedef BOOL (WINAPI *access_check_type_t)(SD_ *, void *, HANDLE, DWORD, void *, DWORD, const GENERIC_MAPPING_ *, void *, DWORD *, DWORD *, BOOL *);
typedef BOOL (WINAPI *dup_tok_ex_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
typedef BOOL (WINAPI *create_restr_t)(HANDLE, DWORD, DWORD, void *, DWORD, void *, DWORD, void *, HANDLE *);
typedef BOOL (WINAPI *lookup_sid_w_t)(const WCHAR *, const void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *);
typedef BOOL (WINAPI *lookup_name_w_t)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, int *);
typedef void (WINAPI *map_generic_t)(DWORD *, const GENERIC_MAPPING_ *);

sddl_to_sd_w_t fn_sddl_to_sd_w;
sddl_to_sd_a_t fn_sddl_to_sd_a;
sd_to_sddl_w_t fn_sd_to_sddl_w;
sd_to_sddl_a_t fn_sd_to_sddl_a;
str_to_sid_w_t fn_str_to_sid_w;
str_to_sid_a_t fn_str_to_sid_a;
is_valid_sd_t fn_is_valid_sd;
get_sd_len_t fn_get_sd_len;
make_abs_t fn_make_abs;
make_rel_t fn_make_rel;
is_valid_acl_t fn_is_valid_acl;
get_ace_t fn_get_ace;
del_ace_t fn_del_ace;
add_ace_t fn_add_ace;
get_acl_info_t fn_get_acl_info;
add_cond_ace_t fn_add_cond_ace;
add_allow_ex_t fn_add_allow_ex;
add_mand_t fn_add_mand;
set_sd_dacl_t fn_set_sd_dacl;
set_sd_sacl_t fn_set_sd_sacl;
set_sd_owner_t fn_set_sd_owner;
set_sd_group_t fn_set_sd_group;
access_check_t fn_access_check;
access_check_type_t fn_access_check_type;
lookup_sid_w_t fn_lookup_sid_w;
lookup_name_w_t fn_lookup_name_w;
map_generic_t fn_map_generic;

HANDLE g_imp_tok = nullptr;
HANDLE g_restr_tok = nullptr;
struct TokCleanup {
    ~TokCleanup()
    {
        if (g_restr_tok) { tt_handle_close(g_restr_tok); g_restr_tok = nullptr; }
        if (g_imp_tok) { tt_handle_close(g_imp_tok); g_imp_tok = nullptr; }
    }
} g_tok_cleanup;

template <class F> F adv(const char *name)
{
    F f = (F)tt_builtin_lookup("advapi32", name);
    if (!f) abort();
    return f;
}

void exercise_valid_sd(const SD_ *sd, size_t sd_len, uint8_t fl)
{
    if (!fn_is_valid_sd(sd)) return;
    DWORD reported = fn_get_sd_len(sd);
    if ((sd->Control & 0x8000) && sd_len != (size_t)-1 && reported > sd_len) abort();

    /* SD -> SDDL (W and A) -> re-parse round-trip */
    DWORD what = (fl & 0x1F) ? (DWORD)(fl & 0x1F) : 0x1Fu;
    WCHAR *wsddl = nullptr;
    ULONG wlen = 0;
    if (fn_sd_to_sddl_w(sd, 1, what, &wsddl, &wlen) && wsddl) {
        void *sd2 = nullptr;
        ULONG sd2_len = 0;
        if (fn_sddl_to_sd_w(wsddl, 1, &sd2, &sd2_len) && sd2) tt_heap_free(sd2);
        tt_heap_free(wsddl);
    }
    char *asddl = nullptr;
    ULONG alen = 0;
    if (fn_sd_to_sddl_a(sd, 1, what, &asddl, &alen) && asddl) tt_heap_free(asddl);

    /* Self-relative <-> Absolute round-trip */
    if (sd->Control & 0x8000) {
        DWORD abs_sz = 0, dacl_sz = 0, sacl_sz = 0, own_sz = 0, grp_sz = 0;
        fn_make_abs(const_cast<SD_ *>(sd), nullptr, &abs_sz, nullptr, &dacl_sz, nullptr, &sacl_sz, nullptr, &own_sz, nullptr, &grp_sz);
        if (abs_sz >= sizeof(SD_) && abs_sz <= 65536 && dacl_sz <= 65536 && sacl_sz <= 65536 && own_sz <= 256 && grp_sz <= 256) {
            std::vector<BYTE> abs_b(abs_sz), dacl_b(dacl_sz ? dacl_sz : 1), sacl_b(sacl_sz ? sacl_sz : 1),
                own_b(own_sz ? own_sz : 1), grp_b(grp_sz ? grp_sz : 1);
            if (fn_make_abs(const_cast<SD_ *>(sd), (SD_ *)abs_b.data(), &abs_sz,
                            dacl_sz ? dacl_b.data() : nullptr, &dacl_sz,
                            sacl_sz ? sacl_b.data() : nullptr, &sacl_sz,
                            own_sz ? own_b.data() : nullptr, &own_sz,
                            grp_sz ? grp_b.data() : nullptr, &grp_sz)) {
                DWORD rel_sz = 0;
                fn_make_rel((SD_ *)abs_b.data(), nullptr, &rel_sz);
                if (rel_sz >= 20 && rel_sz <= (256u << 10)) {
                    std::vector<BYTE> rel_b(rel_sz);
                    fn_make_rel((SD_ *)abs_b.data(), rel_b.data(), &rel_sz);
                }
            }
        }
    } else {
        DWORD rel_sz = 0;
        fn_make_rel(const_cast<SD_ *>(sd), nullptr, &rel_sz);
        if (rel_sz >= 20 && rel_sz <= (256u << 10)) {
            std::vector<BYTE> rel_b(rel_sz);
            fn_make_rel(const_cast<SD_ *>(sd), rel_b.data(), &rel_sz);
        }
    }

    /* AccessCheck against standard and restricted impersonation tokens */
    DWORD desired = (fl & 0x80) ? 0x02000000u /* MAXIMUM_ALLOWED */ : (DWORD)(fl & 0x7Fu) | 0x20000u;
    fn_map_generic(&desired, &file_mapping);
    BYTE privs[64] = {};
    DWORD privlen = sizeof privs, granted = 0;
    BOOL status = FALSE;
    fn_access_check(const_cast<SD_ *>(sd), g_imp_tok, desired, &file_mapping, privs, &privlen, &granted, &status);
    privlen = sizeof privs;
    fn_access_check(const_cast<SD_ *>(sd), g_restr_tok, desired, &file_mapping, privs, &privlen, &granted, &status);

    /* AccessCheckByType with a 1-element OBJECT_TYPE_LIST */
    GUID obj_guid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    struct { WORD Level, Sbz; GUID *ObjectType; } otl = { 0, 0, &obj_guid };
    privlen = sizeof privs;
    fn_access_check_type(const_cast<SD_ *>(sd), nullptr, g_imp_tok, desired, &otl, 1, &file_mapping, privs, &privlen, &granted, &status);
}

void exercise_acl_buf(const uint8_t *p, size_t n, uint8_t fl)
{
    if (n < sizeof(ACL_)) return;
    if (n > 65532) n = 65532;
    std::vector<BYTE> buf(p, p + n);
    ACL_ *acl = (ACL_ *)buf.data();
    /* Keep AclSize within our exact heap buffer so we fuzz internal ACE/SID parsing, not caller-side OOB. */
    if (acl->AclSize > buf.size()) acl->AclSize = (WORD)buf.size();

    BOOL valid = fn_is_valid_acl(acl);
    DWORD info[3] = {};
    fn_get_acl_info(acl, info, 4, 1);
    fn_get_acl_info(acl, info, 12, 2);

    void *ace = nullptr;
    fn_get_ace(acl, fl & 7u, &ace);

    /* DeleteAce on a copy */
    std::vector<BYTE> copy = buf;
    fn_del_ace((ACL_ *)copy.data(), fl & 7u);

    /* If valid ACL, also exercise inheritance / generic mapping / AddAce */
    if (valid) {
        tt_sec::acl_overflow = false;
        auto m = tt_sec::mapped_acl(acl, &file_mapping, (fl & 1) != 0, (fl & 2) != 0);
        std::vector<BYTE> inh;
        WORD inh_n = 0;
        sid_buf own = tt_sec::user_sid(), grp = tt_sec::none_group_sid();
        tt_sec::inherit_aces(acl, (fl & 4) != 0, own.b, grp.b, &file_mapping, inh, inh_n);
        (void)tt_sec::make_acl(inh, inh_n);

        /* AddAce: append raw ACE list from the second half of input into a fresh ACL */
        std::vector<BYTE> dst(256, 0);
        tt_sec::tt_InitializeAcl((ACL_ *)dst.data(), (DWORD)dst.size(), (fl & 8) ? 4 : 2);
        size_t half = n / 2;
        fn_add_ace((ACL_ *)dst.data(), (fl & 8) ? 4 : 2, fl & 3u, const_cast<uint8_t *>(p + half), (DWORD)(n - half));
    }
}

} /* namespace */

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    *(tt_thread **)(tt_teb() + 0x1FF8) = &g_thread;

    fn_sddl_to_sd_w = adv<sddl_to_sd_w_t>("ConvertStringSecurityDescriptorToSecurityDescriptorW");
    fn_sddl_to_sd_a = adv<sddl_to_sd_a_t>("ConvertStringSecurityDescriptorToSecurityDescriptorA");
    fn_sd_to_sddl_w = adv<sd_to_sddl_w_t>("ConvertSecurityDescriptorToStringSecurityDescriptorW");
    fn_sd_to_sddl_a = adv<sd_to_sddl_a_t>("ConvertSecurityDescriptorToStringSecurityDescriptorA");
    fn_str_to_sid_w = adv<str_to_sid_w_t>("ConvertStringSidToSidW");
    fn_str_to_sid_a = adv<str_to_sid_a_t>("ConvertStringSidToSidA");
    fn_is_valid_sd = adv<is_valid_sd_t>("IsValidSecurityDescriptor");
    fn_get_sd_len = adv<get_sd_len_t>("GetSecurityDescriptorLength");
    fn_make_abs = adv<make_abs_t>("MakeAbsoluteSD");
    fn_make_rel = adv<make_rel_t>("MakeSelfRelativeSD");
    fn_is_valid_acl = adv<is_valid_acl_t>("IsValidAcl");
    fn_get_ace = adv<get_ace_t>("GetAce");
    fn_del_ace = adv<del_ace_t>("DeleteAce");
    fn_add_ace = adv<add_ace_t>("AddAce");
    fn_get_acl_info = adv<get_acl_info_t>("GetAclInformation");
    fn_add_cond_ace = adv<add_cond_ace_t>("AddConditionalAce");
    fn_add_allow_ex = adv<add_allow_ex_t>("AddAccessAllowedAceEx");
    fn_add_mand = adv<add_mand_t>("AddMandatoryAce");
    fn_set_sd_dacl = adv<set_sd_dacl_t>("SetSecurityDescriptorDacl");
    fn_set_sd_sacl = adv<set_sd_sacl_t>("SetSecurityDescriptorSacl");
    fn_set_sd_owner = adv<set_sd_owner_t>("SetSecurityDescriptorOwner");
    fn_set_sd_group = adv<set_sd_group_t>("SetSecurityDescriptorGroup");
    fn_access_check = adv<access_check_t>("AccessCheck");
    fn_access_check_type = adv<access_check_type_t>("AccessCheckByType");
    fn_lookup_sid_w = adv<lookup_sid_w_t>("LookupAccountSidW");
    fn_lookup_name_w = adv<lookup_name_w_t>("LookupAccountNameW");
    fn_map_generic = adv<map_generic_t>("MapGenericMask");

    auto dup_ex = adv<dup_tok_ex_t>("DuplicateTokenEx");
    if (!dup_ex((HANDLE)(LONG_PTR)-4, 0xF01FF, nullptr, 2 /* SecurityImpersonation */, 2 /* TokenImpersonation */, &g_imp_tok))
        abort();
    auto create_restr = adv<create_restr_t>("CreateRestrictedToken");
    sid_buf wd = tt_sec::make_sid(1, { 0 });
    struct { void *sid; DWORD attrs; } rs = { wd.b, 0 };
    if (!create_restr(g_imp_tok, 0, 0, nullptr, 0, nullptr, 1, &rs, &g_restr_tok))
        abort();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    uint8_t sel = data[0] & 7u;
    uint8_t fl = data[1];
    const uint8_t *p = data + 2;
    size_t n = size - 2;

    switch (sel) {
    case 0: {
        /* SDDL string -> SD -> SDDL round-trip + AccessCheck */
        std::string s((const char *)p, n);
        void *sd_a = nullptr;
        ULONG len_a = 0;
        if (fn_sddl_to_sd_a(s.c_str(), 1, &sd_a, &len_a) && sd_a) {
            exercise_valid_sd((const SD_ *)sd_a, len_a, fl);
            tt_heap_free(sd_a);
        }
        std::vector<WCHAR> w(n + 1);
        for (size_t i = 0; i < n; i++) w[i] = p[i];
        w[n] = 0;
        void *sd_w = nullptr;
        ULONG len_w = 0;
        if (fn_sddl_to_sd_w(w.data(), 1, &sd_w, &len_w) && sd_w) {
            exercise_valid_sd((const SD_ *)sd_w, len_w, fl);
            tt_heap_free(sd_w);
        }
        break;
    }
    case 1: {
        /* Raw binary self-relative SD: view_sd bounds-checks all offsets/SIDs/ACLs inside n */
        std::vector<BYTE> buf(p, p + n);
        if (buf.empty()) break;
        sd_view v{};
        bool bad_acl = false;
        if (tt_sec::view_sd((const SD_ *)buf.data(), buf.size(), v, &bad_acl)) {
            exercise_valid_sd((const SD_ *)buf.data(), buf.size(), fl);
            auto rebuilt = tt_sec::build_sd(v, (fl & 0xF) ? (DWORD)(fl & 0xF) : 0xFu);
            if (!rebuilt.empty()) exercise_valid_sd((const SD_ *)rebuilt.data(), rebuilt.size(), fl);
            sid_buf lbl = tt_sec::make_sid(16, { 8192 });
            auto fin = tt_sec::finish_sd(v, (fl & 0x1F) ? (DWORD)(fl & 0x1F) : 0x1Fu, (fl & 0x40) ? &lbl : nullptr);
            if (!fin.empty()) exercise_valid_sd((const SD_ *)fin.data(), fin.size(), fl);
        }
        break;
    }
    case 2: {
        /* Raw binary ACLs: IsValidAcl, GetAclInformation, GetAce, DeleteAce, AddAce, inherit_aces */
        exercise_acl_buf(p, n, fl);
        break;
    }
    case 3: {
        /* Conditional ACE compiler & decompiler + AddConditionalAce */
        std::string expr((const char *)p, n);
        const char *cp = expr.c_str(), *ce = cp + expr.size();
        std::vector<BYTE> bin;
        if (cond::compile(cp, ce, bin) && !bin.empty()) {
            std::string back;
            if (cond::decompile(bin.data(), bin.size(), back)) {
                const char *bp = back.c_str(), *be = bp + back.size();
                std::vector<BYTE> bin2;
                cond::compile(bp, be, bin2);
            }
        }
        std::string dec;
        if (cond::decompile(p, n, dec)) {
            const char *dp = dec.c_str(), *de = dp + dec.size();
            std::vector<BYTE> bin2;
            cond::compile(dp, de, bin2);
        }
        std::vector<WCHAR> wexpr(n + 1);
        for (size_t i = 0; i < n; i++) wexpr[i] = p[i];
        wexpr[n] = 0;
        std::vector<BYTE> acl_buf(512, 0);
        tt_sec::tt_InitializeAcl((ACL_ *)acl_buf.data(), (DWORD)acl_buf.size(), 4);
        sid_buf wd = tt_sec::make_sid(1, { 0 });
        DWORD rlen = 0;
        static const UCHAR types[4] = { 9, 0xA, 0xD, 0xE };
        if (fn_add_cond_ace((ACL_ *)acl_buf.data(), 4, fl & 0x1F, types[fl & 3], 0x10000000, wd.b, wexpr.data(), &rlen)) {
            SD_ abs{};
            tt_sec::tt_InitializeSecurityDescriptor(&abs, 1);
            fn_set_sd_owner(&abs, wd.b, FALSE);
            fn_set_sd_group(&abs, wd.b, FALSE);
            fn_set_sd_dacl(&abs, TRUE, acl_buf.data(), FALSE);
            exercise_valid_sd(&abs, (size_t)-1, fl);
        }
        break;
    }
    case 4: {
        /* String SID & Account lookup */
        std::string s((const char *)p, n);
        void *sid = nullptr;
        if (fn_str_to_sid_a(s.c_str(), &sid) && sid) {
            WCHAR name[128], dom[128];
            DWORD nl = 128, dl = 128;
            int use = 0;
            fn_lookup_sid_w(nullptr, sid, name, &nl, dom, &dl, &use);
            tt_heap_free(sid);
        }
        std::vector<WCHAR> w(n + 1);
        for (size_t i = 0; i < n; i++) w[i] = p[i];
        w[n] = 0;
        void *sid2 = nullptr;
        if (fn_str_to_sid_w(w.data(), &sid2) && sid2) tt_heap_free(sid2);
        BYTE out_sid[68];
        WCHAR dom[128];
        DWORD sl = sizeof out_sid, dl = 128;
        int use = 0;
        fn_lookup_name_w(nullptr, w.data(), out_sid, &sl, dom, &dl, &use);
        break;
    }
    case 5: {
        /* Build a self-relative SD with fuzzed header + valid bounded offsets pointing into payload */
        if (n < 20) break;
        std::vector<BYTE> buf(p, p + n);
        buf[0] = 1;
        WORD ctrl = 0;
        memcpy(&ctrl, &buf[2], 2);
        ctrl |= 0x8000;
        memcpy(&buf[2], &ctrl, 2);
        for (int i = 0; i < 4; i++) {
            DWORD off = 0;
            memcpy(&off, &buf[4 + 4 * i], 4);
            if (off) {
                off = 20u + (off % (DWORD)(n - 20 ? n - 20 : 1));
                if (off + 8 > n) off = 0;
                memcpy(&buf[4 + 4 * i], &off, 4);
            }
        }
        sd_view v{};
        if (tt_sec::view_sd((const SD_ *)buf.data(), buf.size(), v))
            exercise_valid_sd((const SD_ *)buf.data(), buf.size(), fl);
        break;
    }
    case 6: {
        /* Build an absolute SD from fuzzed DACL & SACL buffers + well-known/fuzzed SIDs */
        if (n < 16) break;
        size_t mid = n / 2;
        std::vector<BYTE> dacl_b(p, p + mid), sacl_b(p + mid, p + n);
        if (dacl_b.size() > 65532) dacl_b.resize(65532);
        if (sacl_b.size() > 65532) sacl_b.resize(65532);
        ACL_ *dacl = (ACL_ *)dacl_b.data();
        ACL_ *sacl = (ACL_ *)sacl_b.data();
        if (dacl->AclSize > dacl_b.size()) dacl->AclSize = (WORD)dacl_b.size();
        if (sacl->AclSize > sacl_b.size()) sacl->AclSize = (WORD)sacl_b.size();
        sid_buf own = tt_sec::user_sid(), grp = tt_sec::none_group_sid();
        SD_ abs{};
        tt_sec::tt_InitializeSecurityDescriptor(&abs, 1);
        fn_set_sd_owner(&abs, own.b, (fl & 1) != 0);
        fn_set_sd_group(&abs, grp.b, (fl & 2) != 0);
        if (fn_is_valid_acl(dacl)) fn_set_sd_dacl(&abs, TRUE, dacl, (fl & 4) != 0);
        if (fn_is_valid_acl(sacl)) fn_set_sd_sacl(&abs, TRUE, sacl, (fl & 8) != 0);
        exercise_valid_sd(&abs, (size_t)-1, fl);
        break;
    }
    default: {
        /* AddAccessAllowedAceEx / AddMandatoryAce + compose_dacl */
        std::vector<BYTE> acl_b(256, 0);
        tt_sec::tt_InitializeAcl((ACL_ *)acl_b.data(), (DWORD)acl_b.size(), 2);
        sid_buf s = tt_sec::user_sid();
        if (n >= 8 && p[0] == 1 && p[1] <= 15 && (size_t)(8 + 4 * p[1]) <= n) {
            memcpy(s.b, p, 8 + 4 * p[1]);
        }
        DWORD mask = n >= 4 ? (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24) : 0x1F01FFu;
        fn_add_allow_ex((ACL_ *)acl_b.data(), 2, fl & 0x1F, mask, s.b);
        sid_buf ml = tt_sec::make_sid(16, { (fl & 0x20) ? 12288u : 4096u });
        std::vector<BYTE> sacl_b(128, 0);
        tt_sec::tt_InitializeAcl((ACL_ *)sacl_b.data(), (DWORD)sacl_b.size(), 2);
        fn_add_mand((ACL_ *)sacl_b.data(), 2, fl & 0x1F, mask & 0xF, ml.b);

        eff_dacl parent = tt_sec::profile_root();
        tt_sec::acl_overflow = false;
        (void)tt_sec::compose_dacl(acl_b.data(), true, (WORD)(fl << 8), (fl & 1) != 0, &parent, (fl & 2) != 0, s.b, s.b, &file_mapping);
        break;
    }
    }
    return 0;
}

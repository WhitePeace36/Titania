/* Application Compatibility Shim Database (.sdb) binary parser (src/apphelp.cpp):
 * exercises SDB header & tag tree walking (sdb_parse_tag_header, SdbGetFirstChild,
 * SdbGetNextChild, SdbGetTagFromTagID, SdbRead*Tag, SdbGetStringTagPtr, SdbFindFirstTag,
 * SdbFindFirstNamedTag, SdbGetIndex, SdbFindFirstDWORDIndexedTag, SdbFindFirstStringIndexedTag,
 * SdbGetBinaryTagData, SdbGetTagDataSize, SdbReadStringTag, SdbReadMappedStringTag,
 * SdbQueryDataExTagID, SdbUnpackAppCompatData) on exact-sized SDB buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "apphelp.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

namespace {

void walk_sdb_tree(PDB pdb, TAGID parent, int depth, int &budget)
{
    if (depth > 8 || budget <= 0) return;
    TAGID cur = tt_SdbGetFirstChild(pdb, parent);
    while (cur != TAGID_NULL_ && budget-- > 0) {
        TAG tag = tt_SdbGetTagFromTagID(pdb, cur);
        tt_SdbGetTagDataSize(pdb, cur);
        WORD ttype = tag & TAG_TYPE_MASK_;
        switch (ttype) {
        case TAG_TYPE_DWORD_:
            tt_SdbReadDWORDTag(pdb, cur, 0);
            break;
        case TAG_TYPE_WORD_:
            tt_SdbReadWORDTag(pdb, cur, 0);
            break;
        case TAG_TYPE_QWORD_:
            tt_SdbReadQWORDTag(pdb, cur, 0);
            break;
        case TAG_TYPE_STRING_:
        case TAG_TYPE_STRINGREF_: {
            tt_SdbGetStringTagPtr(pdb, cur);
            WCHAR sbuf[64];
            tt_SdbReadStringTag(pdb, cur, sbuf, 64);
            break;
        }
        case TAG_TYPE_BINARY_: {
            tt_SdbGetBinaryTagData(pdb, cur);
            BYTE bbuf[64];
            tt_SdbReadBinaryTag(pdb, cur, bbuf, sizeof bbuf);
            break;
        }
        case TAG_TYPE_LIST_:
            walk_sdb_tree(pdb, cur, depth + 1, budget);
            break;
        default:
            break;
        }
        cur = tt_SdbGetNextChild(pdb, parent, cur);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    uint16_t tag_q = (uint16_t)(in.byte() | ((uint16_t)in.byte() << 8));
    uint32_t key_dw = in.u32();
    if (in.n > 65536) in.n = 65536;

    /* 1. Register an in-memory PdbEntry with exact fuzzed bytes (or valid 12-byte SDB header prefix) */
    PdbEntry pe;
    if ((mode & 1) && in.n >= SDB_HEADER_SIZE_) {
        pe.data.assign(in.p, in.p + in.n);
    } else {
        pe.data.resize(SDB_HEADER_SIZE_ + in.n);
        DWORD maj = 2, min = 1, magic = SDB_MAGIC_;
        memcpy(pe.data.data() + 0, &maj, 4);
        memcpy(pe.data.data() + 4, &min, 4);
        memcpy(pe.data.data() + 8, &magic, 4);
        if (in.n) memcpy(pe.data.data() + SDB_HEADER_SIZE_, in.p, in.n);
    }

    PDB pdb = pdb_register(std::move(pe));
    if (pdb) {
        int budget = 128;
        walk_sdb_tree(pdb, TAGID_ROOT_, 0, budget);

        /* Exercise tag finders, named tag lookup, and index lookups */
        TAGID db_ti = tt_SdbFindFirstTag(pdb, TAGID_ROOT_, TAG_DATABASE_);
        if (db_ti != TAGID_NULL_) {
            TAGID exe_ti = tt_SdbFindFirstNamedTag(pdb, db_ti, TAG_EXE_, TAG_NAME_, (const WCHAR *)u"app.exe");
            if (exe_ti != TAGID_NULL_) {
                WCHAR mbuf[32];
                tt_SdbReadStringTag(pdb, exe_ti, mbuf, 32);
                tt_SdbReadBinaryTag(pdb, exe_ti, (BYTE *)mbuf, sizeof mbuf);
            }
            tt_SdbFindFirstTag(pdb, db_ti, tag_q);
        }

        TAGID idx_ti = tt_SdbGetIndex(pdb, TAG_EXE_, TAG_NAME_, nullptr);
        if (idx_ti != TAGID_NULL_) {
            FIND_INFO_ fi{};
            TAGID hit = tt_SdbFindFirstStringIndexedTag(pdb, TAG_EXE_, TAG_NAME_, (const WCHAR *)u"app.exe", &fi);
            if (hit != TAGID_NULL_) tt_SdbFindNextStringIndexedTag(pdb, &fi);
        }
        TAGID didx_ti = tt_SdbGetIndex(pdb, TAG_EXE_, TAG_CHECKSUM_, nullptr);
        if (didx_ti != TAGID_NULL_) {
            FIND_INFO_ fi{};
            TAGID hit = tt_SdbFindFirstDWORDIndexedTag(pdb, TAG_EXE_, TAG_CHECKSUM_, key_dw, &fi);
            if (hit != TAGID_NULL_) tt_SdbFindNextDWORDIndexedTag(pdb, &fi);
        }

        tt_SdbCloseDatabase(pdb);
    }

    /* 2. GUID / layer token / unpacked appcompat data parsers */
    if (in.n >= 2) {
        size_t wlen = std::min<size_t>(in.n / 2, 128);
        std::u16string ws(wlen, 0);
        memcpy(ws.data(), in.p, wlen * 2);
        GUID g{};
        parse_guid_u16(ws, &g);
        make_index_key_u16(ws);
        std::vector<std::u16string> toks;
        split_layer_tokens(ws, toks);
    }
    if (in.n >= sizeof(PackedAppCompatData)) {
        std::vector<BYTE> acpd(in.p, in.p + sizeof(PackedAppCompatData));
        SDBQUERYRESULT_ qr{};
        tt_SdbUnpackAppCompatData(nullptr, nullptr, acpd.data(), &qr);
        tt_SdbGetAppCompatDataSize(acpd.data());
    }
    return 0;
}

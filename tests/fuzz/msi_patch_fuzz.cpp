/* MSI transform (.mst) and patch (.msp) binary parser (src/msi_patch.cpp):
 * exercises transform_apply (normal + DryScan + XformTrack), transform_view_apply,
 * read_suminfo, split_semicolons, and version_less on fuzzed CFB storages against
 * an in-memory seeded MSI Database containing Property, File, Component, Feature,
 * Media, PatchPackage, and Binary tables. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "msi_patch.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

namespace {

std::unique_ptr<msi::Database> make_base_db()
{
    auto db = std::make_unique<msi::Database>();
    db->codepage = 1252;
    auto exec = [&](const char16_t *sql) {
        db->run(ustr(sql), nullptr, nullptr);
    };
    exec(u"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    exec(u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')");
    exec(u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    exec(u"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Title` CHAR(64) PRIMARY KEY `Feature`)");
    exec(u"INSERT INTO `Feature` (`Feature`, `Title`) VALUES ('Main', 'Main Feature')");
    exec(u"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38) PRIMARY KEY `Component`)");
    exec(u"INSERT INTO `Component` (`Component`, `ComponentId`) VALUES ('Comp1', '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}')");
    exec(u"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    exec(u"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('F1', 'Comp1', 'app.exe', 1024, 1)");
    exec(u"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `Cabinet` CHAR(255) PRIMARY KEY `DiskId`)");
    exec(u"INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, '#cab1.cab')");
    exec(u"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)");
    return db;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    /* 1. Try parsing the input as a CFB storage (.mst transform or .msp patch) */
    msi::Storage stg;
    if (stg.open_mem(in.p, in.n)) {
        msi::StgStreams root_ss = msi::scan(stg, 0);
        msi::SummaryInfo si;
        msi::read_suminfo(stg, root_ss, si);

        /* Collect storage indices to apply: root (0) plus up to 3 child substorages */
        std::vector<uint32_t> sidxs = { 0 };
        for (uint32_t ci : stg.children(0)) {
            if (stg.dir[ci].type == 1 && sidxs.size() < 4) sidxs.push_back(ci);
        }

        for (uint32_t sidx : sidxs) {
            std::string why;
            if ((mode & 3) == 0) {
                auto db = make_base_db();
                msi::XformTrack tr;
                msi::transform_apply(db.get(), stg, sidx, 0x3F, &tr, why, (mode & 4) != 0, nullptr);
            } else if ((mode & 3) == 1) {
                auto db = make_base_db();
                msi::DryScan dry;
                msi::transform_apply(db.get(), stg, sidx, 0x3F, nullptr, why, false, &dry);
            } else {
                auto db = make_base_db();
                msi::transform_view_apply(db.get(), stg, sidx, why);
            }
        }
    }

    /* 2. String & version helpers */
    if (in.n >= 2 && in.n <= 1024) {
        size_t wlen = in.n / 2;
        ustr u((const char16_t *)in.p, wlen);
        auto parts = msi::split_semicolons(u);
        if (parts.size() >= 2) msi::version_less(parts[0], parts[1]);
    }
    return 0;
}

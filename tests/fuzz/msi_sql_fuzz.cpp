/* The Windows Installer SQL subset (src/msi_db.cpp tokenize/parse/sql_execute) on an in-memory
 * database: a few seeded tables, then the input's statements (one per line, UTF-8), each with a
 * parameter record for '?' markers. */
#include "fuzz_common.h"
#include "msi.h"
#include <stdlib.h>

using namespace msi;

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

static const char16_t *const setup[] = {
    u"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
    u"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileSize` LONG NOT NULL, `Sequence` SHORT NOT NULL, `Data` OBJECT PRIMARY KEY `File`)",
    u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Fuzz')",
    u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0')",
    u"INSERT INTO `File` (`File`, `Component_`, `FileSize`, `Sequence`) VALUES ('a.dll', 'C1', 100, 1)",
    u"INSERT INTO `File` (`File`, `Component_`, `FileSize`, `Sequence`) VALUES ('b.exe', 'C2', 200, 2)",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 8192) return 0;
    Ptr<Database> db(new Database());
    if (db->open(u"fuzz.msi", 3, ustr())) abort();
    for (const char16_t *s : setup) if (db->run(s, nullptr, nullptr)) abort();
    Ptr<Record> params(new Record(3));
    params->f[1] = Field::of(u"x"); params->f[2] = Field::of(7);
    std::string text((const char *)data, size);
    size_t pos = 0, nstmt = 0;
    while (pos <= text.size() && nstmt++ < 16) {
        size_t e = text.find('\n', pos);
        if (e == std::string::npos) e = text.size();
        std::string line = text.substr(pos, e - pos);
        pos = e + 1;
        ustr q = u16(line.c_str());
        std::vector<Ptr<Record>> out;
        db->run(q, params.get(), &out);
        for (auto &r : out) for (auto &f : r->f) f.str();
        std::shared_ptr<Query> pq;
        if (!sql_prepare(db.get(), q, pq) && pq) { std::vector<ustr> n, t; sql_columns(db.get(), *pq, n, t); }
    }
    return 0;
}

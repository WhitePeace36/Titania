/* Windows Installer databases (src/msi_db.cpp): the compound file, string pool, _Tables/_Columns and
 * the summary information on open; then every table loaded and selected through SQL, every stream
 * read and the virtual _Tables/_Columns/_Streams tables. The input is a whole .msi file. */
#include "fuzz_common.h"
#include "msi.h"
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

using namespace msi;

/* FUZZ_WRITE_SEEDS=DIR: a package written by msi_db.cpp's own writer (tables with strings, integers and a binary
 * stream, a stored stream, the summary information) as the seed */
static void write_seed(const char *dir)
{
    std::string path = std::string(dir) + "/written.msi";
    Ptr<Database> db(new Database());
    if (db->open(u16(path.c_str()), 3, ustr())) abort();
    static const char16_t *const q[] = {
        u"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
        u"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Size` LONG, `Seq` SHORT NOT NULL, `Data` OBJECT PRIMARY KEY `File`, `Seq`)",
        u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Fuzz')",
        u"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{00000000-0000-0000-0000-000000000001}')",
        u"INSERT INTO `File` (`File`, `Size`, `Seq`) VALUES ('a.dll', 70000, 1)",
        u"INSERT INTO `File` (`File`, `Size`, `Seq`) VALUES ('b.exe', -1, 2)",
    };
    for (auto s : q) if (db->run(s, nullptr, nullptr)) abort();
    auto b = std::make_shared<Blob>();
    b->data.assign(5000, 0x5A);   /* past the 4096-byte mini stream cutoff */
    db->set_stream(u"payload.cab", b);
    db->suminfo->props[2].type = 30; db->suminfo->props[2].s = "Fuzz title";
    db->suminfo->props[14].type = 3; db->suminfo->props[14].i = 200;
    if (db->commit()) abort();
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    if (const char *d = getenv("FUZZ_WRITE_SEEDS")) { write_seed(d); exit(0); }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int fd = memfd_create("msi", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data, size) != (ssize_t)size) abort();
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    Ptr<Database> db(new Database());
    if (db->open(u16(path), 0, ustr()) == 0) {
        std::vector<ustr> names = db->table_order;
        for (auto &c : db->columns) names.push_back(c.first);
        names.push_back(u"_Tables"); names.push_back(u"_Columns"); names.push_back(u"_Streams");
        size_t budget = 64;
        for (const ustr &n : names) {
            if (!budget--) break;
            if (n.find(u'`') != ustr::npos || n.size() > 64) continue;
            db->table(n);
            std::vector<Ptr<Record>> out;
            db->run(u"SELECT * FROM `" + n + u"`", nullptr, &out);
            for (auto &r : out) for (auto &f : r->f) { f.str(); f.integer(); }
        }
        size_t sb = 32;
        for (const ustr &s : db->stream_names()) {
            if (!sb--) break;
            std::shared_ptr<Blob> b = db->stream(s);
            std::function<bool(uint64_t, void *, size_t)> rd;
            uint64_t sz = 0;
            if (db->stream_reader(s, rd, sz) && sz) { uint8_t buf[64]; size_t k = sz < sizeof buf ? (size_t)sz : sizeof buf; rd(0, buf, k); rd(sz - k, buf, k); }
        }
        if (db->suminfo) for (UINT pid = 0; pid < 20; pid++) { db->suminfo->str(pid); db->suminfo->integer(pid); }
        if (db->suminfo) { std::vector<uint8_t> s = db->suminfo->save(); SummaryInfo si; si.load(s); }
    }
    close(fd);
    return 0;
}

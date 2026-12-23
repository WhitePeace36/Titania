/* src/util/dump_union.h: every order of whole and cut dumps gives each row once (a host program). Bug: 400 of 430 sockets
 * closed between the two dumps, the second one came in one message and each socket that stayed was listed twice. */
#include "util/dump_union.h"
#include <stdio.h>

struct row { uint64_t cookie; };
static int check(const char *name, tt_dump a, std::vector<row> ra, tt_dump b, std::vector<row> rb, bool ok, int dumps, std::vector<uint64_t> want)
{
    std::vector<row> rows; int calls = 0;
    bool got = tt_dump_united(rows, [&](bool first, std::vector<row> &out) {
        calls++;
        const std::vector<row> &r = first ? ra : rb;
        out.insert(out.end(), r.begin(), r.end());
        return first ? a : b;
    });
    std::vector<uint64_t> have;
    for (const row &r : rows) have.push_back(r.cookie);
    bool good = got == ok && calls == dumps && (!ok || have == want);
    printf("%s%s: %zu rows, %d dumps\n", good ? "" : "FAIL ", name, have.size(), calls);
    return !good;
}
int main()
{
    int bad = 0;
    bad += check("whole", TT_DUMP_WHOLE, { { 1 }, { 2 } }, TT_DUMP_WHOLE, {}, true, 1, { 1, 2 });
    bad += check("parts, then whole", TT_DUMP_PARTS, { { 1 }, { 2 }, { 3 } }, TT_DUMP_WHOLE, { { 1 }, { 3 } }, true, 2, { 1, 2, 3 });
    bad += check("parts, then parts", TT_DUMP_PARTS, { { 1 }, { 1 }, { 3 } }, TT_DUMP_PARTS, { { 2 }, { 3 } }, true, 2, { 1, 3, 2 });
    bad += check("parts, then failed", TT_DUMP_PARTS, { { 1 } }, TT_DUMP_FAILED, {}, false, 2, {});
    bad += check("failed", TT_DUMP_FAILED, {}, TT_DUMP_WHOLE, { { 1 } }, false, 1, {});
    puts(bad ? "FAIL" : "DUMP_UNION OK");
    return bad != 0;
}

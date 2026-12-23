/* A kernel list dumped into messages (sock_diag): a row can be missing or double at the cut between two messages, never
 * inside one. dump(first, rows) appends its rows and says how it came; the second dump has its cuts elsewhere. The rows
 * of both are united by their cookie (a row that ended in between was there during the call). */
#pragma once
#include <algorithm>
#include <set>
#include <stdint.h>
#include <vector>

enum tt_dump { TT_DUMP_FAILED, TT_DUMP_WHOLE, TT_DUMP_PARTS };
template <class Row, class Dump> static bool tt_dump_united(std::vector<Row> &rows, Dump dump)
{
    tt_dump r = dump(true, rows);
    if (r != TT_DUMP_PARTS) return r == TT_DUMP_WHOLE;
    if (dump(false, rows) == TT_DUMP_FAILED) return false;   /* (also when this one is whole: the first one's rows are there too) */
    std::set<uint64_t> seen;
    rows.erase(std::remove_if(rows.begin(), rows.end(), [&](const Row &x) { return !seen.insert(x.cookie).second; }), rows.end());
    return true;
}

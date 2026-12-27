/* A kernel table read as text from /proc (route, arp, tcp, ...). The kernel hands out at most a page of it per read and
 * finds its place again by counting rows, so an entry added or removed between two reads makes rows missing or double.
 * A table that came in several parts is read until two readings have the same rows, each reading with its cuts elsewhere
 * (bug: always at the same rows, so the ones behind a cut were missing in every reading while others kept closing). */
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <set>
#include <stdio.h>
#include <string>
#include <unistd.h>

/* the whole file; first: the size of the first read, it moves the cuts; *parts: how many reads it took. false: it cannot be opened or read */
static inline bool tt_proc_table_once(const char *path, std::string &out, int *parts, size_t first = 4096)
{
    out.clear(); *parts = 0;
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    ssize_t n;
    for (;;) {
        size_t at = out.size();
        const size_t want = at ? 4096 : first;
        out.resize(at + want);
        do n = read(fd, &out[at], want); while (n < 0 && errno == EINTR);
        out.resize(at + (n > 0 ? (size_t)n : 0));
        if (n <= 0) break;
        ++*parts;
    }
    close(fd);
    return n == 0;
}
/* bit n of columns: column n (from 0) belongs to a row's key, the others are its state. The rows of all readings are
 * united, each key once: a list that never holds still misses nothing that was there all the time. columns 0: rows
 * belong to the row before them (igmp), the last reading is taken */
static inline bool tt_proc_table_text(const char *path, unsigned columns, std::string &out)
{
    std::string text; int parts;
    if (!tt_proc_table_once(path, out, &parts)) return false;
    std::set<std::string> seen, last, now;
    for (int i = 0; parts > 1 && i < 12; i++) {
        if (i && !tt_proc_table_once(path, text, &parts, 4096 - (size_t)(i * 5 % 12) * 341 /* twelfths of a page, neighbours far apart */)) return false;
        if (!columns) {
            if (i && text == out) return true;
            if (i) out.swap(text);
            continue;
        }
        if (!i) { text.swap(out); out.clear(); }
        now.clear();
        for (size_t at = 0, end; at < text.size(); at = end) {
            end = text.find('\n', at);
            end = end == std::string::npos ? text.size() : end + 1;
            std::string key;
            size_t p = at;
            for (int col = 0; p < end; col++) {
                size_t from = text.find_first_not_of(" \t\n", p);
                if (from >= end) break;
                p = text.find_first_of(" \t\n", from);
                if (p > end) p = end;
                if (columns >> (col & 31) & 1) key.append(text, from, p - from).append(1, ' ');
            }
            if (seen.insert(key).second) out.append(text, at, end - at);
            now.insert(std::move(key));
        }
        if (i && now == last) return true;
        last.swap(now);
        if (parts < 2) return true;
    }
    return true;
}
/* fopen(path, "re") for such a table; NULL when it cannot be read */
static inline FILE *tt_proc_table_open(const char *path, unsigned columns)
{
    std::string text;
    if (!tt_proc_table_text(path, columns, text)) return NULL;
    FILE *f = fmemopen(NULL, text.size() + 1, "w+");
    if (f && (fwrite(text.data(), 1, text.size(), f) != text.size() || fflush(f))) { fclose(f); return NULL; }
    if (f) rewind(f);
    return f;
}

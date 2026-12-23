/* src/util/proc_table.h on the kernel's own UDP table, in a host program: sockets that stay open are in it once each, although
 * others of the same port close after the first part of every reading. Bug: every reading was cut at the same rows, so the
 * ones behind the first cut were missing in all of them. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <set>
#include <stdio.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static const int STAY = 120, GO = 8;
static int port, gone[GO], parts, readings;
static int udp()
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), one = 1;
    sockaddr_in a = {}; socklen_t n = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((uint16_t)port);
    if (s < 0 || setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) || bind(s, (sockaddr *)&a, sizeof a) || getsockname(s, (sockaddr *)&a, &n)) { perror("FAIL socket"); _exit(1); }
    port = ntohs(a.sin_port);
    return s;
}
static int open_table(const char *path, int flags)
{
    for (int &s : gone) s = udp();   /* the newest ones: in front of the others */
    parts = 0; readings++;
    return open(path, flags);
}
static ssize_t read_table(int fd, void *b, size_t size)
{
    ssize_t n = read(fd, b, size);
    if (++parts == 1) for (int s : gone) close(s);
    return n;
}
#define open open_table
#define read read_table
#include "util/proc_table.h"
#undef open
#undef read

int main()
{
    std::set<unsigned long> stay;
    for (int i = 0; i < STAY; i++) { struct stat st; int s = udp(); fstat(s, &st); stay.insert(st.st_ino); }
    std::string text;
    if (!tt_proc_table_text("/proc/net/udp", 0x206 /* both addresses, inode */, text)) { puts("FAIL: no table"); return 1; }
    std::map<unsigned long, int> rows;
    for (size_t at = text.find('\n'); at != std::string::npos && at + 1 < text.size(); at = text.find('\n', at + 1)) {
        unsigned long inode;
        if (sscanf(text.c_str() + at + 1, "%*s %*s %*s %*s %*s %*s %*s %*s %*s %lu", &inode) == 1) rows[inode]++;
    }
    int missing = 0, twice = 0;
    for (unsigned long i : stay) { missing += !rows.count(i); twice += rows.count(i) && rows[i] > 1; }
    printf("%d sockets, %d readings: %d missing, %d more than once\n", STAY, readings, missing, twice);
    const bool ok = !missing && !twice && readings > 1;
    puts(ok ? "PROC_TABLE OK" : "FAIL");
    return !ok;
}

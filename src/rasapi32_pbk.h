/* rasapi32's phonebook files (rasphone.pbk) and the credentials saved for their entries: src/rasapi32_pbk.cpp */
#pragma once
#include "titania.h"
#include <stdint.h>
#include <string>
#include <vector>

namespace pbk {

/* a "key=value" line of an entry (UTF-8, trimmed) */
struct line { std::string key, value; };

/* an entry: its "[name]" header and the lines up to the next header. Sections stay bytes until one is read or
 * changed; a changed or new one (`edit` >= 0) is written anew, every other one byte for byte as it was read */
struct section {
    uint32_t off, len;            /* the section in file::bytes (header line to the next header) */
    uint32_t name_off, name_len;  /* the name between '[' and the last ']' */
    int32_t edit;                 /* index in file::edits, -1: unchanged */
    bool utf8;                    /* Encoding=1: UTF-8, else the ANSI code page */
    bool gone;                    /* deleted */
};
struct edited { std::string name; std::vector<line> lines; };

struct file {
    std::u16string path;          /* the full Windows path */
    std::string unix_path;
    bool all_users = false;       /* the all-users phonebook (RASENTRYNAME REN_AllUsers) */
    bool is_default = false;      /* one of the two system phonebooks: missing means empty */
    bool exists = false;
    bool read_only = false;       /* locked, not writable (no write access, READONLY): commit fails */
    bool too_long = false;        /* an entry being changed has more lines than are read: commit fails */
    std::string bytes;
    uint32_t head = 0;            /* bytes before the first section */
    std::vector<section> secs;
    std::vector<edited> edits;

    std::u16string name(int i) const;
    int find(const WCHAR *name) const;          /* the first live entry of that name (case-insensitive), -1 */
    std::vector<line> &lines(int i);            /* the entry's lines, for reading or changing (marks it changed) */
    std::vector<line> read_lines(int i, bool *cut = nullptr) const;  /* the entry's lines, read only (cut: set when longer than read) */
    int add(const WCHAR *name);
    void rename(int i, const WCHAR *name);
    void remove(int i) { secs[(size_t)i].gone = true; }
    bool changed() const;
    void parse();
};

/* the phonebooks a path names: NULL or "" the all-users and the user's (in that order), else the file it names.
 * 0, or ERROR_INVALID_PARAMETER (unreadable string), ERROR_CANNOT_OPEN_PHONEBOOK */
DWORD books(const WCHAR *path, std::vector<file> *out);
/* reads f (no lock: writers replace the file whole). 0 (a missing file leaves f.exists false),
 * ERROR_CANNOT_OPEN_PHONEBOOK (not a file, no access), ERROR_CANNOT_LOAD_PHONEBOOK (unreadable, too big) */
DWORD load(file &f);

/* read-modify-write under an exclusive lock that other processes honour: fn(f) changes the freshly read f and
 * returns 0 to have it written (to a temporary file renamed over the phonebook) or an error to leave it.
 * A phonebook that cannot be written is still locked (fn may change only what is outside it); its commit fails
 * with ERROR_CANNOT_WRITE_PHONEBOOK */
DWORD lock_load(file &f, bool create, int *fd);
DWORD commit(file &f);
void unlock(int fd);
template <typename F> DWORD modify(file &f, bool create, F &&fn)
{
    int fd = -1;
    if (DWORD r = lock_load(f, create, &fd)) return r;
    DWORD r = fn(f);
    if (!r && f.changed()) r = commit(f);
    unlock(fd);
    return r;
}

/* the line helpers: blocks of an entry are the entry's own keys, NETCOMPONENTS=, each MEDIA= (a link, subentry) and
 * in a link its DEVICE= block with one group per phone number (PhoneNumber= and the keys after it) */
struct span { size_t b, e; };
span entry_block(const std::vector<line> &l);
int link_count(const std::vector<line> &l);
span link_block(const std::vector<line> &l, int i);   /* i from 0; {e,e} past the last */
span device_block(const std::vector<line> &l, span link);
std::vector<span> phone_groups(const std::vector<line> &l, span dev);
const std::string *get(const std::vector<line> &l, span s, const char *key);
void set(std::vector<line> &l, span s, const char *key, const std::string &value);   /* at the end of s when missing */
bool key_is(const std::string &k, const char *key);

/* what RasSetCredentials / RasSetEntryDialParams / RasSetEapUserData save for an entry (its DialParamsUID): never in
 * the phonebook; DPAPI-protected (crypt32 CryptProtectData, the prefix's key) where Windows keeps LSA secrets */
enum { S_USER = 1, S_PASSWORD = 2, S_DOMAIN = 4, S_PSK = 0x10, S_CALLBACK = 0x100, S_EAP = 0x200 };
struct secret {
    DWORD have = 0;
    std::u16string user, password, domain, psk, callback;
    std::string eap;
    ~secret();
};
/* the user's records are the calling user's (its SID in the value name); all-users ones are machine-protected.
 * Callers serialise read-modify-write under the entry's phonebook lock (modify) */
bool secret_get(bool all_users, DWORD uid, secret *s);
DWORD secret_put(bool all_users, DWORD uid, const secret &s);   /* nothing in s (have 0): removed */
void secret_drop(DWORD uid);                                     /* every user's and the all-users record (the entry is deleted) */
void wipe(std::string &s);
void wipe(std::u16string &s);

} // namespace pbk

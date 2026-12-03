/* The registry's hive files (src/registry.cpp): a snapshot (system.reg / user.reg text) and a change
 * log. The input is the snapshot, a NUL, then the log; both are read into a private tree as
 * load_hive does (load_text, the log header, apply_records), the tree is written out with write_key
 * and read back, and every log record parsed is written with op_text and parsed again. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/registry.cpp"
#include <sys/mman.h>

void tt_mutex_region(pthread_mutex_t *) {}
void tt_event_set(tt_object *) {}
void tt_object_release(tt_object *) {}
/* referenced by code the harness never reaches (registry start-up, handles) */
char *tt_env_get(const char *) { return nullptr; }
const char *tt_user_name(void) { return "fuzz"; }
tt_object *tt_handle_get(HANDLE, int) { abort(); }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); reg.loading = true; return 0; }

static uint64_t load_mem(Key *root, const char *d, size_t n)
{
    int fd = memfd_create("hive", MFD_CLOEXEC);
    if (fd < 0 || write(fd, d, n) != (ssize_t)n) abort();
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    uint64_t e = load_text(root, path);
    close(fd);
    return e;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *d = (const char *)data;
    const char *z = (const char *)memchr(d, 0, size);
    size_t sn = z ? (size_t)(z - d) : size;
    Key root;
    load_mem(&root, d, sn);
    if (z) {
        std::string log(z + 1, size - sn - 1);   /* NUL-terminated copy, as read_from gives */
        const char *nl = (const char *)memchr(log.data(), '\n', log.size());
        uint64_t le = 0; bool boot = false;
        size_t head = 0;
        if (nl && parse_log_header(log.c_str(), &le, &boot)) head = (size_t)(nl - log.data()) + 1;
        apply_records(&root, log.data() + head, log.size() - head, false);
        if (!boot) prune_volatile(&root);
        /* each record through op_text and back */
        size_t pos = head;
        for (int i = 0; i < 64 && pos < log.size(); i++) {
            size_t e = log.find('\n', pos);
            if (e == std::string::npos) break;
            std::string line = log.substr(pos, e - pos);
            pos = e + 1;
            Op op;
            char *exact = strdup(line.c_str());   /* exactly the line and its NUL on the heap: ASan sees reads past it */
            bool parsed = parse_op(exact, op);
            free(exact);
            if (!parsed) continue;
            std::string t = op_text(op);
            Op op2;
            if (t.empty() || t.back() != '\n') abort();
            t.pop_back();
            if (!parse_op(t.c_str(), op2) || op2.kind != op.kind || op2.path != op.path || op2.val.name != op.val.name) abort();
        }
    }
    /* the tree as a snapshot, read back */
    char *buf = nullptr; size_t bn = 0;
    FILE *f = open_memstream(&buf, &bn);
    fprintf(f, "TITANIA REGISTRY 1 1\n");
    for (auto &c : root.children) write_key(f, c.second, c.second->name, true);
    fclose(f);
    Key again;
    load_mem(&again, buf, bn);
    free(buf);
    destroy_children(&root);
    destroy_children(&again);
    return 0;
}

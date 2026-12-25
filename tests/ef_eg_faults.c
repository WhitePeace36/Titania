/* LD_PRELOAD helper for tests/test_p2_ef_eg_errors_1440.c:
 *  - posix_spawn: if envp contains PROTON_EAC_RUNTIME=TT_SPAWN_ERR=<NAME>, returns that errno directly.
 *  - pwritev2 / pwritev64v2 / write: if the first 16 bytes match TT_EFEG_<NAME>, fails with that errno. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

static int tag_errno(const void *p, size_t n)
{
    if (!p || n < 16) return 0;
    if (!memcmp(p, "TT_EFEG_ENOSPC__", 16)) return ENOSPC;
    if (!memcmp(p, "TT_EFEG_EDQUOT__", 16)) return EDQUOT;
    if (!memcmp(p, "TT_EFEG_EFBIG___", 16)) return EFBIG;
    if (!memcmp(p, "TT_EFEG_EIO_____", 16)) return EIO;
    return 0;
}

static int spawn_err_from_env(char *const envp[])
{
    static const char pfx[] = "PROTON_EAC_RUNTIME=TT_SPAWN_ERR=";
    const size_t n = sizeof(pfx) - 1;
    if (!envp) return 0;
    for (size_t i = 0; envp[i]; i++) {
        if (strncmp(envp[i], pfx, n)) continue;
        const char *v = envp[i] + n;
        if (!strcmp(v, "ENOMEM"))  return ENOMEM;
        if (!strcmp(v, "EAGAIN"))  return EAGAIN;
        if (!strcmp(v, "EMFILE"))  return EMFILE;
        if (!strcmp(v, "ENOEXEC")) return ENOEXEC;
        if (!strcmp(v, "E2BIG"))   return E2BIG;
        if (!strcmp(v, "EACCES"))  return EACCES;
        if (!strcmp(v, "ENOENT"))  return ENOENT;
    }
    return 0;
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *fa,
                const posix_spawnattr_t *attr,
                char *const argv[], char *const envp[])
{
    int e = spawn_err_from_env(envp);
    if (e) return e;
    int (*next)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                const posix_spawnattr_t *, char *const[], char *const[]) =
        (int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                 const posix_spawnattr_t *, char *const[], char *const[]))dlsym(RTLD_NEXT, "posix_spawn");
    return next(pid, path, fa, attr, argv, envp);
}

ssize_t write(int fd, const void *buf, size_t count)
{
    int e = tag_errno(buf, count);
    if (e) { errno = e; return -1; }
    ssize_t (*next)(int, const void *, size_t) =
        (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    return next(fd, buf, count);
}

ssize_t pwritev2(int fd, const struct iovec *iov, int iovcnt, off_t off, int flags)
{
    if (iovcnt > 0 && iov) {
        int e = tag_errno(iov[0].iov_base, iov[0].iov_len);
        if (e) { errno = e; return -1; }
    }
    ssize_t (*next)(int, const struct iovec *, int, off_t, int) =
        (ssize_t (*)(int, const struct iovec *, int, off_t, int))dlsym(RTLD_NEXT, "pwritev2");
    return next(fd, iov, iovcnt, off, flags);
}

#ifdef __i386__
ssize_t pwritev64v2(int fd, const struct iovec *iov, int iovcnt, off64_t off, int flags)
{
    if (iovcnt > 0 && iov) {
        int e = tag_errno(iov[0].iov_base, iov[0].iov_len);
        if (e) { errno = e; return -1; }
    }
    ssize_t (*next)(int, const struct iovec *, int, off64_t, int) =
        (ssize_t (*)(int, const struct iovec *, int, off64_t, int))dlsym(RTLD_NEXT, "pwritev64v2");
    return next(fd, iov, iovcnt, off, flags);
}
#endif

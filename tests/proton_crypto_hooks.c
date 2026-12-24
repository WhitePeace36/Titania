/* LD_PRELOAD helper for test_proton_crypto_1440 (H7S-8 ENOSPC + OVL-4 fake usbfs). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

/* ---- H7S-8: inject ENOSPC on write() or close() of CAPI long-container name file ---- */
static pthread_mutex_t capi_mu = PTHREAD_MUTEX_INITIALIZER;
static int capi_fds[32];
static int capi_fd_n;

static int capi_mode(void)
{
    const char *f = getenv("TT_CAPI_FAULT_FILE");
    if (f && *f) {
        int fd = (int)syscall(SYS_openat, AT_FDCWD, f, O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) return 0;
        char c = 0;
        ssize_t r = syscall(SYS_read, fd, &c, 1);
        syscall(SYS_close, fd);
        if (r == 1 && c == 'w') return 1;
        if (r == 1 && c == 'c') return 2;
        return 0;
    }
    const char *m = getenv("TT_CAPI_ENOSPC");
    if (!m || !*m) return 0;
    if (!strcmp(m, "write")) return 1;
    if (!strcmp(m, "close")) return 2;
    return 0;
}

static int path_is_capi_name(const char *p)
{
    if (!p) return 0;
    if (!strstr(p, "/crypto/capi/")) return 0;
    size_t n = strlen(p);
    return (n >= 5 && !strcmp(p + n - 5, "/name")) ||
           (n >= 9 && !strcmp(p + n - 9, "/name.tmp"));
}

static void capi_track(int fd)
{
    if (fd < 0) return;
    pthread_mutex_lock(&capi_mu);
    if (capi_fd_n < 32) capi_fds[capi_fd_n++] = fd;
    pthread_mutex_unlock(&capi_mu);
}

static int capi_has(int fd, int remove_it)
{
    int found = 0;
    pthread_mutex_lock(&capi_mu);
    for (int i = 0; i < capi_fd_n; i++) {
        if (capi_fds[i] == fd) {
            found = 1;
            if (remove_it) capi_fds[i] = capi_fds[--capi_fd_n];
            break;
        }
    }
    pthread_mutex_unlock(&capi_mu);
    return found;
}

/* ---- OVL-4: fake usbfs device with async URB submit/discard/reap and slow sync bulk/ctrl ---- */
static pthread_mutex_t usb_mu = PTHREAD_MUTEX_INITIALIZER;
static int usb_fd = -1;
static struct usbdevfs_urb *usb_pending[32];
static int usb_pending_n;
static struct usbdevfs_urb *usb_done[32];
static int usb_done_n;

static void usb_signal_locked(void)
{
    if (usb_fd >= 0) {
        uint64_t one = 1;
        (void)syscall(SYS_write, usb_fd, &one, sizeof one);
    }
}

static void usb_drain_locked(void)
{
    if (usb_fd >= 0 && usb_done_n == 0) {
        uint64_t v = 0;
        (void)syscall(SYS_read, usb_fd, &v, sizeof v);
    }
}

static void *usb_complete_thread(void *arg)
{
    struct usbdevfs_urb *u = (struct usbdevfs_urb *)arg;
    usleep(25000);
    pthread_mutex_lock(&usb_mu);
    for (int i = 0; i < usb_pending_n; i++) {
        if (usb_pending[i] == u) {
            usb_pending[i] = usb_pending[--usb_pending_n];
            if (u->type == USBDEVFS_URB_TYPE_BULK && (u->endpoint & 0x80)) {
                static const char payload[16] = "WINUSB_IN_OK____";
                int n = u->buffer_length < 16 ? u->buffer_length : 16;
                if (n > 0 && u->buffer) memcpy(u->buffer, payload, (size_t)n);
                u->actual_length = n;
            } else if (u->type == USBDEVFS_URB_TYPE_BULK) {
                u->actual_length = u->buffer_length;
            } else if (u->type == USBDEVFS_URB_TYPE_CONTROL) {
                unsigned char *b = (unsigned char *)u->buffer;
                int data_len = u->buffer_length > 8 ? u->buffer_length - 8 : 0;
                if (b && (b[0] & 0x80)) {
                    static const char cpay[8] = "CTRL_OK!";
                    int n = data_len < 8 ? data_len : 8;
                    if (n > 0) memcpy(b + 8, cpay, (size_t)n);
                    u->actual_length = n;
                } else {
                    u->actual_length = data_len;
                }
            }
            u->status = 0;
            if (usb_done_n < 32) usb_done[usb_done_n++] = u;
            usb_signal_locked();
            break;
        }
    }
    pthread_mutex_unlock(&usb_mu);
    return NULL;
}

static int maybe_open_usb(const char *p)
{
    const char *node = getenv("TT_FAKE_USB_NODE");
    if (!p || !node || !*node || strcmp(p, node)) return -2;
    pthread_mutex_lock(&usb_mu);
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    usb_fd = fd;
    usb_pending_n = 0;
    usb_done_n = 0;
    pthread_mutex_unlock(&usb_mu);
    return fd;
}

#define WRAP_OPEN(name) \
int name(const char *p, int fl, ...) { \
    static int (*next)(const char *, int, mode_t); \
    if (!next) next = (int (*)(const char *, int, mode_t))dlsym(RTLD_NEXT, #name); \
    mode_t m = 0; \
    if (fl & (O_CREAT | O_TMPFILE)) { va_list v; va_start(v, fl); m = (mode_t)va_arg(v, int); va_end(v); } \
    int ufd = maybe_open_usb(p); \
    if (ufd != -2) return ufd; \
    int fd = next(p, fl, m); \
    if (fd >= 0 && capi_mode() && path_is_capi_name(p)) capi_track(fd); \
    return fd; \
}
WRAP_OPEN(open)
WRAP_OPEN(open64)

#define WRAP_OPENAT(name) \
int name(int dfd, const char *p, int fl, ...) { \
    static int (*next)(int, const char *, int, mode_t); \
    if (!next) next = (int (*)(int, const char *, int, mode_t))dlsym(RTLD_NEXT, #name); \
    mode_t m = 0; \
    if (fl & (O_CREAT | O_TMPFILE)) { va_list v; va_start(v, fl); m = (mode_t)va_arg(v, int); va_end(v); } \
    int fd = next(dfd, p, fl, m); \
    if (fd >= 0 && capi_mode() && p) { \
        if (path_is_capi_name(p)) { \
            capi_track(fd); \
        } else if ((!strcmp(p, "name") || !strcmp(p, "name.tmp")) && dfd >= 0) { \
            char lp[64], dir[1024]; \
            snprintf(lp, sizeof lp, "/proc/self/fd/%d", dfd); \
            ssize_t r = readlink(lp, dir, sizeof dir - 1); \
            if (r > 0) { dir[r] = '\0'; if (strstr(dir, "/crypto/capi/")) capi_track(fd); } \
        } \
    } \
    return fd; \
}
WRAP_OPENAT(openat)
WRAP_OPENAT(openat64)

ssize_t write(int fd, const void *buf, size_t n)
{
    static ssize_t (*next)(int, const void *, size_t);
    if (!next) next = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    if (capi_mode() == 1 && capi_has(fd, 0)) {
        errno = ENOSPC;
        return -1;
    }
    return next(fd, buf, n);
}

int close(int fd)
{
    static int (*next)(int);
    if (!next) next = (int (*)(int))dlsym(RTLD_NEXT, "close");
    if (capi_has(fd, 1)) {
        (void)next(fd);
        if (capi_mode() == 2) {
            errno = ENOSPC;
            return -1;
        }
        return 0;
    }
    pthread_mutex_lock(&usb_mu);
    if (fd >= 0 && fd == usb_fd) {
        usb_fd = -1;
        usb_pending_n = 0;
        usb_done_n = 0;
    }
    pthread_mutex_unlock(&usb_mu);
    return next(fd);
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    static int (*next)(struct pollfd *, nfds_t, int);
    if (!next) next = (int (*)(struct pollfd *, nfds_t, int))dlsym(RTLD_NEXT, "poll");
    int ufd = __atomic_load_n(&usb_fd, __ATOMIC_RELAXED);
    if (ufd < 0 || !fds || nfds == 0 || nfds > 16) return next(fds, nfds, timeout);
    int idx = -1;
    for (nfds_t i = 0; i < nfds; i++) {
        if (fds[i].fd == ufd && (fds[i].events & POLLOUT)) { idx = (int)i; break; }
    }
    if (idx < 0) return next(fds, nfds, timeout);
    struct pollfd copy[16];
    memcpy(copy, fds, nfds * sizeof(struct pollfd));
    copy[idx].events = (short)((copy[idx].events & ~POLLOUT) | POLLIN);
    int r = next(copy, nfds, timeout);
    for (nfds_t i = 0; i < nfds; i++) fds[i].revents = copy[i].revents;
    if (copy[idx].revents & POLLIN) {
        fds[idx].revents = (short)((copy[idx].revents & ~POLLIN) | POLLOUT);
    }
    return r;
}

int ioctl(int fd, unsigned long req, ...)
{
    static int (*next)(int, unsigned long, void *);
    if (!next) next = (int (*)(int, unsigned long, void *))dlsym(RTLD_NEXT, "ioctl");
    va_list v; va_start(v, req); void *arg = va_arg(v, void *); va_end(v);
    int ufd = __atomic_load_n(&usb_fd, __ATOMIC_RELAXED);
    if (ufd < 0 || fd != ufd) return next(fd, req, arg);

    if (req == (unsigned long)USBDEVFS_CLAIMINTERFACE ||
        req == (unsigned long)USBDEVFS_RELEASEINTERFACE ||
        req == (unsigned long)USBDEVFS_CLEAR_HALT ||
        req == (unsigned long)USBDEVFS_SETINTERFACE) {
        return 0;
    }
    if (req == (unsigned long)USBDEVFS_BULK || req == (unsigned long)USBDEVFS_CONTROL) {
        usleep(400000);
        errno = ETIMEDOUT;
        return -1;
    }
    if (req == (unsigned long)USBDEVFS_SUBMITURB) {
        struct usbdevfs_urb *u = (struct usbdevfs_urb *)arg;
        int quick = 0;
        if (u->type == USBDEVFS_URB_TYPE_BULK) {
            if ((u->endpoint & 0x80) && u->buffer_length == 16) quick = 1;
            else if (!(u->endpoint & 0x80)) quick = 1;
        } else if (u->type == USBDEVFS_URB_TYPE_CONTROL && u->buffer && u->buffer_length >= 8) {
            unsigned char bReq = ((unsigned char *)u->buffer)[1];
            if (bReq == 0xEE) { errno = EPIPE; return -1; }
            if (bReq == 0xAA || bReq == 0xCC) quick = 1;
        }
        pthread_mutex_lock(&usb_mu);
        if (usb_pending_n < 32) usb_pending[usb_pending_n++] = u;
        pthread_mutex_unlock(&usb_mu);
        if (quick) {
            pthread_t th;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&attr, 64 << 10);
            if (pthread_create(&th, &attr, usb_complete_thread, u) != 0) {
                pthread_attr_destroy(&attr);
                errno = ENOMEM;
                return -1;
            }
            pthread_attr_destroy(&attr);
        }
        return 0;
    }
    if (req == (unsigned long)USBDEVFS_DISCARDURB) {
        struct usbdevfs_urb *u = (struct usbdevfs_urb *)arg;
        int found = 0;
        pthread_mutex_lock(&usb_mu);
        for (int i = 0; i < usb_pending_n; i++) {
            if (usb_pending[i] == u) {
                usb_pending[i] = usb_pending[--usb_pending_n];
                if (u->type == USBDEVFS_URB_TYPE_CONTROL && u->buffer && u->buffer_length >= 12 &&
                    ((unsigned char *)u->buffer)[1] == 0xDD) {
                    /* Simulate URB completing cleanly in kernel right before DISCARDURB ran */
                    memcpy((unsigned char *)u->buffer + 8, "DONE", 4);
                    u->status = 0;
                    u->actual_length = 4;
                    if (usb_done_n < 32) usb_done[usb_done_n++] = u;
                    usb_signal_locked();
                    pthread_mutex_unlock(&usb_mu);
                    errno = EINVAL;
                    return -1;
                }
                u->status = -ENOENT;
                u->actual_length = 0;
                if (usb_done_n < 32) usb_done[usb_done_n++] = u;
                usb_signal_locked();
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&usb_mu);
        if (!found) { errno = EINVAL; return -1; }
        return 0;
    }
    if (req == (unsigned long)USBDEVFS_REAPURBNDELAY) {
        struct usbdevfs_urb **out = (struct usbdevfs_urb **)arg;
        pthread_mutex_lock(&usb_mu);
        if (usb_done_n == 0) {
            usb_drain_locked();
            pthread_mutex_unlock(&usb_mu);
            errno = EAGAIN;
            return -1;
        }
        *out = usb_done[0];
        for (int i = 1; i < usb_done_n; i++) usb_done[i - 1] = usb_done[i];
        usb_done_n--;
        usb_drain_locked();
        pthread_mutex_unlock(&usb_mu);
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

/* ---- RH-36 #4: xattr errno preservation across security.* EPERM and user.* ENOSPC/EOPNOTSUPP ---- */
static int xattr_mode(void)
{
    const char *m = getenv("TT_XATTR_MODE");
    if (!m || !*m) return 0;
    if (!strcmp(m, "notsup_perm")) return 1;
    if (!strcmp(m, "nospc_notsup")) return 2;
    return 0;
}

ssize_t flistxattr(int fd, char *list, size_t size)
{
    static ssize_t (*next)(int, char *, size_t);
    if (!next) next = (ssize_t (*)(int, char *, size_t))dlsym(RTLD_NEXT, "flistxattr");
    int xm = xattr_mode();
    if (!xm) return next(fd, list, size);
    static const char fake1[] = "user.DOSATTRIB\0security.selinux\0";
    static const char fake2[] = "user.DOSATTRIB\0user.titania.sd\0";
    const char *src = xm == 1 ? fake1 : fake2;
    size_t len = xm == 1 ? sizeof(fake1) - 1 : sizeof(fake2) - 1;
    if (size == 0) return (ssize_t)len;
    if (size < len) { errno = ERANGE; return -1; }
    memcpy(list, src, len);
    return (ssize_t)len;
}

ssize_t fgetxattr(int fd, const char *name, void *value, size_t size)
{
    static ssize_t (*next)(int, const char *, void *, size_t);
    if (!next) next = (ssize_t (*)(int, const char *, void *, size_t))dlsym(RTLD_NEXT, "fgetxattr");
    if (!xattr_mode()) return next(fd, name, value, size);
    static const char v[] = "val";
    if (size == 0) return 3;
    if (size < 3) { errno = ERANGE; return -1; }
    memcpy(value, v, 3);
    return 3;
}

int fsetxattr(int fd, const char *name, const void *value, size_t size, int flags)
{
    static int (*next)(int, const char *, const void *, size_t, int);
    if (!next) next = (int (*)(int, const char *, const void *, size_t, int))dlsym(RTLD_NEXT, "fsetxattr");
    int xm = xattr_mode();
    if (!xm) return next(fd, name, value, size, flags);
    if (xm == 1) {
        errno = !strncmp(name, "security.", 9) ? EPERM : EOPNOTSUPP;
        return -1;
    }
    errno = !strcmp(name, "user.DOSATTRIB") ? ENOSPC : EOPNOTSUPP;
    return -1;
}

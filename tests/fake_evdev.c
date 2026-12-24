/* LD_PRELOAD for test_pads_feel_1440.exe motors: the file $TT_FAKE_PAD is an evdev pad with force feedback whose upload can
 * take long, as on Steam's virtual pads (EVIOCSFF waits for the program that made the device). $TT_FAKE_PAD.log gets a line
 * for each write. Strong motor 0x1111: button A is pressed during the upload, which ends once $TT_FAKE_PAD.go1 exists;
 * 0x2222: the pad is unplugged during it, it ends with $TT_FAKE_PAD.go2 (each after 3 s at the latest). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int pad = -1, other = -1, uploading;   /* the program's descriptor, the device's end of it */

static void say(const char *fmt, ...)
{
    char p[4096], l[128];
    va_list v; va_start(v, fmt); int n = vsnprintf(l, sizeof l, fmt, v); va_end(v);
    snprintf(p, sizeof p, "%s.log", getenv("TT_FAKE_PAD"));
    int fd = (int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0 || syscall(SYS_write, fd, l, n) != n) abort();
    syscall(SYS_close, fd);
}
static int is_pad(const char *p)
{
    const char *f = getenv("TT_FAKE_PAD");
    if (!p || !f || strcmp(p, f) || pad >= 0) return 0;
    int s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, s)) abort();
    other = s[1];
    return pad = s[0], 1;
}
#define OPEN(name) int name(const char *p, int fl, ...) { \
    static int (*next)(const char *, int, int); if (!next) next = (int (*)(const char *, int, int))dlsym(RTLD_NEXT, #name); \
    va_list v; va_start(v, fl); int m = va_arg(v, int); va_end(v); return is_pad(p) ? pad : next(p, fl, m); }
OPEN(open) OPEN(open64)

int close(int fd)
{
    static int (*next)(int); if (!next) next = (int (*)(int))dlsym(RTLD_NEXT, "close");
    if (fd >= 0 && fd == pad) { say("close%s\n", uploading ? " in use" : ""); pad = -1; }
    return next(fd);
}
ssize_t write(int fd, const void *b, size_t n)
{
    static ssize_t (*next)(int, const void *, size_t); if (!next) next = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    if (fd < 0 || fd != pad) return next(fd, b, n);
    const struct input_event *e = b;
    if (e->code == FF_GAIN) say("gain %d\n", e->value); else say("play %d %d\n", e->code, e->value);
    return (ssize_t)n;
}
static void until(const char *go)
{
    char p[4096];
    snprintf(p, sizeof p, "%s.%s", getenv("TT_FAKE_PAD"), go);
    for (int t = 0; t < 1500 && access(p, F_OK); t++) usleep(2000);
}
static int upload(struct ff_effect *e)
{
    int strong = e->u.rumble.strong_magnitude;
    say("upload %d %d\n", strong, e->u.rumble.weak_magnitude);
    __atomic_store_n(&uploading, 1, __ATOMIC_SEQ_CST);
    if (strong == 0x1111) {
        struct input_event a[2] = { { .type = EV_KEY, .code = BTN_SOUTH, .value = 1 }, { .type = EV_SYN } };
        if (send(other, a, sizeof a, 0) != sizeof a) abort();
        until("go1");
    } else if (strong == 0x2222) { shutdown(other, SHUT_RDWR); until("go2"); }
    __atomic_store_n(&uploading, 0, __ATOMIC_SEQ_CST);
    if (strong == 0x2222) return errno = ENODEV, -1;
    e->id = 0;
    return 0;
}
static int answer(unsigned long req, void *arg)
{
    unsigned nr = _IOC_NR(req), n = _IOC_SIZE(req);
    unsigned char *b = arg;
#define BIT(k) (b[(k) / 8] |= (unsigned char)(1 << ((k) % 8)))
    if (req == (unsigned long)EVIOCSFF) return upload(arg);
    if (req == (unsigned long)EVIOCGEFFECTS) return *(int *)arg = 16, 0;
    if (nr == _IOC_NR(EVIOCGID)) return *(struct input_id *)arg = (struct input_id){ BUS_USB, 0x045e, 0x028e, 0x110 }, 0;
    if (nr >= _IOC_NR(EVIOCGABS(0)) && nr < _IOC_NR(EVIOCGABS(ABS_CNT)))
        return *(struct input_absinfo *)arg = (struct input_absinfo){ .minimum = -32768, .maximum = 32767 }, 0;
    if (_IOC_DIR(req) != _IOC_READ) return 0;
    memset(b, 0, n);
    if (nr == _IOC_NR(EVIOCGBIT(EV_KEY, 0))) for (int k = BTN_SOUTH; k <= BTN_THUMBR; k++) BIT(k);
    if (nr == _IOC_NR(EVIOCGBIT(EV_ABS, 0))) { BIT(ABS_X); BIT(ABS_Y); }
    if (nr == _IOC_NR(EVIOCGBIT(EV_FF, 0))) { BIT(FF_RUMBLE); BIT(FF_GAIN); }
    if (nr == _IOC_NR(EVIOCGNAME(0))) strcpy(arg, "Slow Pad");
    return (int)n;
}
int ioctl(int fd, unsigned long req, ...)
{
    static int (*next)(int, unsigned long, void *); if (!next) next = (int (*)(int, unsigned long, void *))dlsym(RTLD_NEXT, "ioctl");
    va_list v; va_start(v, req); void *arg = va_arg(v, void *); va_end(v);
    return fd >= 0 && fd == pad && _IOC_TYPE(req) == 'E' ? answer(req, arg) : next(fd, req, arg);
}

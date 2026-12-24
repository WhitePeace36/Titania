/* A stand-in for libasound.so.2 (LD_LIBRARY_PATH; test_pads_feel_1440.exe midi): a sequencer with one keyboard, whose input is
 * what programs send to its output. The coder between events and MIDI bytes is the real one of the host's library, which needs
 * no sound device. Program change 100 stands for what a keyboard does not send as bytes: an NRPN and a 14 bit controller. */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>

static int wire[2] = { -1, -1 };
static void *real(const char *name)
{
    static void *h;
    static const char *const at[] = {
#if __SIZEOF_POINTER__ == 4
        "/usr/lib32/libasound.so.2", "/usr/lib/i386-linux-gnu/libasound.so.2",
#else
        "/usr/lib/libasound.so.2", "/usr/lib/x86_64-linux-gnu/libasound.so.2", "/usr/lib64/libasound.so.2",
#endif
    };
    for (unsigned i = 0; !h && i < sizeof at / sizeof *at; i++) h = dlopen(at[i], RTLD_NOW | RTLD_LOCAL);
    void *f = h ? dlsym(h, name) : NULL;
    if (!f) abort();
    return f;
}
#define REAL(ret, name, types, args) ret name types { return ((ret (*) types)real(#name)) args; }
REAL(int, snd_midi_event_new, (size_t n, snd_midi_event_t **d), (n, d))
REAL(void, snd_midi_event_free, (snd_midi_event_t *d), (d))
REAL(void, snd_midi_event_reset_encode, (snd_midi_event_t *d), (d))
REAL(void, snd_midi_event_reset_decode, (snd_midi_event_t *d), (d))
REAL(void, snd_midi_event_no_status, (snd_midi_event_t *d, int on), (d, on))
REAL(long, snd_midi_event_encode, (snd_midi_event_t *d, const unsigned char *b, long n, snd_seq_event_t *e), (d, b, n, e))
REAL(long, snd_midi_event_decode, (snd_midi_event_t *d, unsigned char *b, long n, const snd_seq_event_t *e), (d, b, n, e))

struct _snd_seq_client_info { int client; };
struct _snd_seq_port_info { int client, port; };
int snd_seq_open(snd_seq_t **h, const char *name, int streams, int mode)
{
    (void)name; (void)streams; (void)mode;
    if (wire[0] < 0 && pipe2(wire, O_CLOEXEC | O_NONBLOCK)) return -1;
    *h = calloc(1, 1);
    return 0;
}
int snd_seq_close(snd_seq_t *h) { free(h); return 0; }
int snd_seq_client_id(snd_seq_t *h) { (void)h; return 128; }
int snd_seq_set_client_name(snd_seq_t *h, const char *n) { (void)h; (void)n; return 0; }
int snd_seq_client_info_malloc(snd_seq_client_info_t **i) { *i = calloc(1, sizeof **i); return 0; }
void snd_seq_client_info_free(snd_seq_client_info_t *i) { free(i); }
void snd_seq_client_info_set_client(snd_seq_client_info_t *i, int c) { i->client = c; }
int snd_seq_query_next_client(snd_seq_t *h, snd_seq_client_info_t *i) { (void)h; if (i->client >= 20) return -2; i->client = 20; return 0; }
int snd_seq_client_info_get_client(const snd_seq_client_info_t *i) { return i->client; }
const char *snd_seq_client_info_get_name(snd_seq_client_info_t *i) { (void)i; return "Fake"; }
int snd_seq_port_info_malloc(snd_seq_port_info_t **i) { *i = calloc(1, sizeof **i); return 0; }
void snd_seq_port_info_free(snd_seq_port_info_t *i) { free(i); }
void snd_seq_port_info_set_client(snd_seq_port_info_t *i, int c) { i->client = c; }
void snd_seq_port_info_set_port(snd_seq_port_info_t *i, int p) { i->port = p; }
int snd_seq_query_next_port(snd_seq_t *h, snd_seq_port_info_t *i) { (void)h; return i->port >= 0 ? -2 : (i->port = 0); }
int snd_seq_port_info_get_port(const snd_seq_port_info_t *i) { return i->port; }
const char *snd_seq_port_info_get_name(const snd_seq_port_info_t *i) { (void)i; return "Fake Keyboard"; }
unsigned snd_seq_port_info_get_capability(const snd_seq_port_info_t *i)
{ (void)i; return SND_SEQ_PORT_CAP_READ | SND_SEQ_PORT_CAP_SUBS_READ | SND_SEQ_PORT_CAP_WRITE | SND_SEQ_PORT_CAP_SUBS_WRITE; }
int snd_seq_create_simple_port(snd_seq_t *h, const char *n, unsigned c, unsigned t) { (void)h; (void)n; (void)c; (void)t; return 0; }
int snd_seq_connect_to(snd_seq_t *h, int p, int c, int d) { (void)h; (void)p; (void)c; (void)d; return 0; }
int snd_seq_connect_from(snd_seq_t *h, int p, int c, int d) { (void)h; (void)p; (void)c; (void)d; return 0; }

static void put(const void *p, size_t n) { if (write(wire[1], p, n) != (ssize_t)n) abort(); }
int snd_seq_event_output_direct(snd_seq_t *h, snd_seq_event_t *e)
{
    (void)h;
    if (e->type == SND_SEQ_EVENT_PGMCHANGE && e->data.control.value == 100) {
        snd_seq_event_t x = *e;
        x.type = SND_SEQ_EVENT_NONREGPARAM; x.data.control.param = 0x81; x.data.control.value = 0x102;
        put(&x, sizeof x);
        x.type = SND_SEQ_EVENT_CONTROL14; x.data.control.param = 1; x.data.control.value = 0x183;
        put(&x, sizeof x);
        return 0;
    }
    put(e, sizeof *e);
    if (snd_seq_ev_is_variable(e)) put(e->data.ext.ptr, e->data.ext.len);
    return 0;
}
int snd_seq_event_input(snd_seq_t *h, snd_seq_event_t **e)
{
    static snd_seq_event_t ev;
    static char data[4096];
    (void)h;
    *e = NULL;
    if (read(wire[0], &ev, sizeof ev) != sizeof ev) return -11;
    if (snd_seq_ev_is_variable(&ev)) {
        if (ev.data.ext.len > sizeof data || read(wire[0], data, ev.data.ext.len) != (ssize_t)ev.data.ext.len) abort();
        ev.data.ext.ptr = data;
    }
    *e = &ev;
    return 1;
}
int snd_seq_poll_descriptors_count(snd_seq_t *h, short ev) { (void)h; (void)ev; return 1; }
int snd_seq_poll_descriptors(snd_seq_t *h, struct pollfd *p, unsigned n, short ev) { (void)h; (void)n; *p = (struct pollfd){ wire[0], ev, 0 }; return 1; }

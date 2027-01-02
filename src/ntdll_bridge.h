#ifndef TITANIA_NTDLL_BRIDGE_H
#define TITANIA_NTDLL_BRIDGE_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define TT_NTDLL_BRIDGE_MAGIC  0x54544E54
#define TT_NTDLL_BRIDGE_MAGIC2 ((uintptr_t)0x54544232u)

#ifdef __x86_64__
#define TT_EOS_MAP_MAGIC_HANDLE ((void *)(uintptr_t)0x5454454F534D4150ULL)
#define TT_EOS_MAX_SECS 8
#define TT_EOS_WP_MAX_RANGES 64
#define TT_EOS_WP_MAX_HITS   512
#define TT_EOS_WP_NPHASES    5 /* 0=hdr/ext, 1=sec, 2=mprot(txt), 3=mprot(hdr), 4=mprot(data/ro) */

struct tt_eos_wp_range {
    uintptr_t lo;
    uintptr_t hi;
    uintptr_t tag_base;
    int orig_prot;
    uint32_t bit_base;
    uint8_t tag_id; /* 0=ntdll, 1=peb, 2=peb_ldr, 3=ntdll.so, 4=kuser, 5=kuser_disp, 6=ntdll.so.rodata, 7=teb, 8=sysframe, 9=so_hdr_sym, 10=so_relro, 11=self_pe, 12=so_text, 13=so_data, 14=ctrl_so, 15=titania */
};

struct tt_eos_wp_hit {
    uintptr_t fault_addr;
    uintptr_t rip;
    uintptr_t offset;
    uint64_t err_code;
    uint8_t tag_id;
    int8_t sec_idx; /* -1=hdr/ext, 0..nsecs-1=section, -2=mprot(txt), -3=mprot(hdr), -4=mprot(data/ro) */
    uint32_t step_idx; /* 1-based single-step index when RFLAGS.TF re-arming is active, 0 otherwise */
};

struct tt_eos_map_sec {
    uint32_t rva;
    uint32_t len;
    int prot;
    int is_data;
};

struct tt_eos_saved_page {
    uint32_t rva;
    const uint8_t *bytes;
};

struct tt_eos_map_req {
    int op; /* 0=full PE map, 1=single mmap, 2=single mprotect */
    void *op_addr;
    size_t op_len;
    int op_prot;
    int op_flags;
    off_t op_off;
    void *mmap_ret;
    uint8_t *base;
    size_t map_len;
    size_t total_size;
    size_t txt_rva;
    size_t txt_len;
    size_t ro_rva;
    size_t ro_len;
    size_t data_len;
    int fd;
    int do_reserve;
    const uint8_t *hdr;
    const uint8_t *saved_data;
    uint32_t iat_lo;
    const void *iat_vals;
    size_t iat_bytes;
    uint32_t dir_rva;
    uint32_t dir_end;
    const char *restore_eat_name;
    struct tt_eos_map_sec secs[TT_EOS_MAX_SECS];
    int nsecs;
    const struct tt_eos_saved_page *saved_pages;
    size_t n_saved_pages;
    void (*pre_mmap_diag)(void *teb);
    void *diag_teb;
    int watchpoint_diag; /* 0=off, 1=hdr+mprot, 2=hdr+sections+mprot */
    struct tt_eos_wp_range *wp_ranges;
    int wp_n_ranges;
    uint32_t wp_total_pages;
    uint64_t *wp_armed_bits;
    size_t wp_armed_words;
    struct tt_eos_wp_hit *wp_hits;
    uint32_t wp_max_hits;
    uint32_t wp_total_hits;
    uint32_t wp_phase_hits[TT_EOS_WP_NPHASES];
    uint64_t wp_phase_armed[TT_EOS_WP_NPHASES];
    uint32_t wp_phase_tags[TT_EOS_WP_NPHASES];
    uint64_t wp_phase_dur_ns[TT_EOS_WP_NPHASES];
    uint32_t wp_phase_fails[TT_EOS_WP_NPHASES];
    uint32_t wp_step_budget;
    uint32_t wp_steps_used;
    void *wp_sud_sel;
    uintptr_t wp_sud_lo;
    uintptr_t wp_sud_len;
    int executed;
    int ok;
    int err_out;
};
#endif

struct tt_ntdll_bridge {
    uint32_t size;
    uint32_t ok;
    void *(*nt_mmap)(void *, size_t, int, int, int, off_t);
    int (*nt_mprotect)(void *, size_t, int);
    int (*nt_munmap)(void *, size_t);
    int (*nt_sigprocmask)(int, const sigset_t *, sigset_t *);
    int (*nt_sigaltstack)(const stack_t *, stack_t *);
    int (*nt_prctl)(int, unsigned long, unsigned long, unsigned long, unsigned long);
    int (*nt_sigaction)(int, const struct sigaction *, struct sigaction *);
    void (*get_counters)(uint64_t out[4]);
    void (*set_diag_enabled)(int);
    void (*set_ntdll_unix_call)(void *);
#ifdef __x86_64__
    long (*nt_arch_prctl)(int, unsigned long);
    long (*nt_rt_sigaction)(int, const void *, void *, size_t);
    void (*set_sigsys_handler)(void *);
    void (*set_sig_handler)(int, void *);
    void (*get_ucall_sites)(void *out[3]);
    void (*init_syscall_tables)(void *const *, uint32_t, void *const *, uint32_t, void *, void *const *, void *const *, void *);
    void (*register_win32u_sdt)(void);
    void *(*get_syscall_table)(void);
    void (*set_syscall_dispatcher)(void *);
    void (*set_unix_call_dispatcher)(void *);
    void (*set_eos_map_req)(struct tt_eos_map_req *);
    uint32_t (*eos_map_image)(struct tt_eos_map_req *);
    void (*get_wp_ctl_bounds)(uintptr_t out[4]);
    void (*wp_arm_ext)(struct tt_eos_map_req *, int8_t, uintptr_t, uintptr_t);
    void (*wp_disarm_ext)(struct tt_eos_map_req *);
    void *sig_trampolines[8];
#endif
};

#endif

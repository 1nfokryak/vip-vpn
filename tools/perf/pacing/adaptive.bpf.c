/* Только для стенда с синтетическими узлами TEST-NET-1. Без загрузчика. */
#include <linux/bpf.h>
#include <asm-generic/socket.h>
#include "adaptive.h"

#define SEC(name) __attribute__((section(name), used))
#define LAB_SERVICE 19091
#define LAB_ORIGIN 19092
#define INET4 2
#define NODE(n) __builtin_bswap32(0xc0000200U + (n))

_Static_assert(sizeof(int) == 4, "SO_MAX_PACING_RATE требует 4-байтовый int");

struct flow {
    struct rate_state rate;
    __u64 at_us, acked;
    __u32 sent, retrans, windows, errors;
    __u32 observer, inactive;
};

struct {
    int (*type)[BPF_MAP_TYPE_SK_STORAGE];
    int (*map_flags)[BPF_F_NO_PREALLOC];
    int *key;
    struct flow *value;
} flows SEC(".maps");

static void *(*storage)(void *, struct bpf_sock *, void *, __u64) =
    (void *)BPF_FUNC_sk_storage_get;
static long (*set_flags)(struct bpf_sock_ops *, int) =
    (void *)BPF_FUNC_sock_ops_cb_flags_set;
static long (*get_opt)(struct bpf_sock_ops *, int, int, void *, int) =
    (void *)BPF_FUNC_getsockopt;
static long (*set_opt)(struct bpf_sock_ops *, int, int, void *, int) =
    (void *)BPF_FUNC_setsockopt;
static __u64 (*clock_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;

static inline void snapshot(struct flow *f, struct bpf_sock_ops *ops, __u64 now)
{
    f->at_us = now;
    f->sent = ops->data_segs_out;
    f->retrans = ops->total_retrans;
    f->acked = ops->bytes_acked;
}

SEC("sockops")
int sample(struct bpf_sock_ops *ops)
{
    if (ops->family != INET4 || !ops->is_fullsock || ops->local_ip4 != NODE(1))
        return 1;
    int downstream = ops->local_port == LAB_SERVICE && ops->remote_ip4 == NODE(2);
    int upstream = ops->remote_port == __builtin_bswap32(LAB_ORIGIN) &&
                   ops->remote_ip4 == NODE(3);
    if (!downstream && !upstream)
        return 1;
    int establish = (downstream && ops->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) ||
                    (upstream && ops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB);
    if (!establish && ops->op != BPF_SOCK_OPS_RTT_CB)
        return 1;
    struct bpf_sock *sk = ops->sk;
    if (!sk)
        return 1;
    struct flow *f = storage(&flows, sk, 0, establish ? BPF_SK_STORAGE_GET_F_CREATE : 0);
    if (!f || f->inactive)
        return 1;
    __u64 now = clock_ns() / 1000;
    if (establish) {
        f->observer = upstream;
        f->rate.cap = UNLIMITED;
        snapshot(f, ops, now);
        if (set_flags(ops, ops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_RTT_CB_FLAG)) {
            f->errors++;
            f->inactive = 1;
        }
        return 1;
    }
    __u64 elapsed = now - f->at_us;
    __u32 sent = ops->data_segs_out - f->sent;
    if (elapsed < 250000 || (sent < 128 && elapsed <= MAX_SAMPLE_US))
        return 1;
    __u32 retrans = ops->total_retrans - f->retrans;
    __u64 acked = ops->bytes_acked - f->acked;
    snapshot(f, ops, now);
    f->windows++;
    if (f->observer)
        return 1;
    __u32 rate = next_rate(&f->rate, sent, retrans, acked, elapsed);
    if (rate == f->rate.cap)
        return 1;
    /* Не перезаписываем ограничение другого владельца сокета. */
    __u32 current = 0;
    if (get_opt(ops, SOL_SOCKET, SO_MAX_PACING_RATE, &current, sizeof(int)) ||
        current != f->rate.cap) {
        f->errors++;
        f->inactive = 1;
        return 1;
    }
    if (set_opt(ops, SOL_SOCKET, SO_MAX_PACING_RATE, &rate, sizeof(int))) {
        f->errors++;
        return 1;
    }
    f->rate.cap = rate;
    return 1;
}

char program_license[] SEC("license") = "GPL";

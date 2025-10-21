// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TC_ACT_UNSPEC -1
#define TC_ACT_SHOT   2
#define TC_ACT_STOLEN 4

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128);
} events SEC(".maps");

static const char EVENT = '.';

const volatile int action = TC_ACT_STOLEN;

SEC("tcx/egress")
int drop_egress(struct __sk_buff* skb) {
    struct bpf_dynptr ptr;
    if (bpf_dynptr_from_skb(skb, 0, &ptr) != 0) {
        return TC_ACT_UNSPEC;
    }

    u16 l3_proto;
    u32 dst_addr;
    u16 dst_port;

    bpf_dynptr_read(&l3_proto, sizeof(l3_proto), &ptr, 12, 0);
    bpf_dynptr_read(&dst_addr, sizeof(dst_addr), &ptr, 30, 0);
    bpf_dynptr_read(&dst_port, sizeof(dst_port), &ptr, 36, 0);

    if (l3_proto == bpf_htons(0x0800) && dst_addr == bpf_htonl(0x01010101) &&
        dst_port == bpf_htons(80)) {
        bpf_ringbuf_output(&events, (void*)&EVENT, 1, 0);
        return action;
    }

    return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

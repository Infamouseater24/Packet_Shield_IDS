#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>

// Define a map for rate limiting (Key: Source IP, Value: Packet Count)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64);
} rate_limit_map SEC(".maps");

// Define a Perf Event Array for sending logs to user space
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// Metadata structure to send to user space
struct packet_metadata {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u64 timestamp;
    __u8 payload[64];
};

SEC("xdp")
int xdp_packet_shield(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet Header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    // Parse IP Header
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;
    
    // Rate Limiting Logic (Simple Counter)
    __u64 *count = bpf_map_lookup_elem(&rate_limit_map, &src_ip);
    if (count) {
        __sync_fetch_and_add(count, 1);
        if (*count > 1000) { // Limit: 1000 packets (per whatever interval user space clears it)
            return XDP_DROP;
        }
    } else {
        __u64 initial_value = 1;
        bpf_map_update_elem(&rate_limit_map, &src_ip, &initial_value, BPF_ANY);
    }

    // Prepare metadata for logging
    struct packet_metadata meta;
    meta.src_ip = ip->saddr;
    meta.dst_ip = ip->daddr;
    meta.protocol = ip->protocol;
    meta.timestamp = bpf_ktime_get_ns();
    meta.src_port = 0;
    meta.dst_port = 0;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)(ip + 1);
        if ((void *)(tcp + 1) <= data_end) {
            meta.src_port = tcp->source;
            meta.dst_port = tcp->dest;
            
            // Copy payload
            void *payload = (void *)(tcp + 1);
            __builtin_memset(meta.payload, 0, 64);
            if (payload + 64 <= data_end) {
                // bpf_probe_read_kernel(&meta.payload, 64, payload); // Helper needed if direct access not allowed, but XDP allows direct access
                 // Manual copy loop or helper
                #pragma clang loop unroll(full)
                for (int i = 0; i < 64; i++) {
                     meta.payload[i] = ((__u8*)payload)[i];
                }
            }
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)(ip + 1);
        if ((void *)(udp + 1) <= data_end) {
            meta.src_port = udp->source;
            meta.dst_port = udp->dest;
            
            // Copy payload
            void *payload = (void *)(udp + 1);
             __builtin_memset(meta.payload, 0, 64);
            if (payload + 64 <= data_end) {
                 #pragma clang loop unroll(full)
                for (int i = 0; i < 64; i++) {
                     meta.payload[i] = ((__u8*)payload)[i];
                }
            }
        }
    }

    // Send to user space via Ring Buffer / Perf Event
    // Flags: BPF_F_CURRENT_CPU
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &meta, sizeof(meta));

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

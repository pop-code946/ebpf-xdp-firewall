#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
// IPv4 fragmentation flag masks
#define IP_RF       0x8000
#define IP_DF       0x4000
#define IP_MF       0x2000
#define IP_OFFSET   0x1FFF
// SYN flood detection configuration
#define SYN_LIMIT       100
#define SYN_WINDOW_NS   1000000000ULL
// UDP flood detection configuration
#define UDP_LIMIT       100U
#define UDP_WINDOW_NS   1000000000ULL
// TCP port-scan detection configuration
#define PORT_SCAN_LIMIT       20
#define PORT_SCAN_WINDOW_NS   10000000000ULL
// IP blocking configuration
#define BLOCK_DURATION_NS 60000000000ULL



// Compiler barrier: stops clang from optimizing away verifier-required checks
#define barrier_var(var) asm volatile("" : "+r"(var))

// Information stored for each source IP
struct ip_stats {
    __u64 packets;
    __u64 bytes;
    __u64 last_seen_ns;
};

// Information stored for SYN flood detection
struct syn_rate_state {
    struct bpf_spin_lock lock;
    __u64 window_start_ns;
    __u32 syn_count;
    __u32 syn_dropped;
};

// Information stored for UDP flood detection
struct udp_rate_state {
    struct bpf_spin_lock lock;
    __u64 window_start_ns;
    __u32 udp_count;
    __u32 udp_dropped;
};

// Identifies a source-target pair
struct port_scan_key {
    __u32 source_ip;
    __u32 destination_ip;
};

// Stores the port-scan information for that pair
struct port_scan_state {
    struct bpf_spin_lock lock;

    __u64 window_start_ns;

    __u32 port_count;
    __u32 scan_detected;

    // Remember the distinct destination ports
    __u16 ports[PORT_SCAN_LIMIT];
};

// Map used for blocking malicious source IPs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, __u64);
} blocked_ips SEC(".maps");

// Create a hash map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct ip_stats);
} source_stats SEC(".maps");

// Map used for SYN flood detection
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct syn_rate_state);
} syn_rate_map SEC(".maps");

// Map used for UDP flood detection
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct udp_rate_state);
} udp_rate_map SEC(".maps");

// Map used for TCP port-scan detection
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct port_scan_key);
    __type(value, struct port_scan_state);
} port_scan_map SEC(".maps");


SEC("xdp")


int firewall(struct xdp_md *ctx)
{

//first finding the data start addr and data_end addr, using long for ip 64 bit format
void *data =(void *)(long)ctx->data;
void *data_end=(void *)(long)ctx->data_end;

//step 2 we need to if the packet is bigger than ethernet header 14 bits

struct ethhdr *eth=data;

 if((void *)(eth +1)>data_end){
 return XDP_DROP;
 }
 
  //step 3 check if it is the correct ip type
  
   if(eth->h_proto != bpf_htons(ETH_P_IP)){
   return XDP_PASS;
   }
   struct iphdr *ip=(void *)(eth +1);
    
//check if data packet is bigger than least ip size 20 bits
if((void *)(ip+1)>data_end){
return XDP_DROP;
}
//check if ip version is 4
if(ip->version !=4){
return XDP_DROP;
}

//check if ip header leangth less than 5
if(ip->ihl <5){
return XDP_DROP;
}


//find ihl header leangth and then see in packet is sMaller than ip+ihl
__u32 i_h_l=ip->ihl *4;

if (i_h_l < 20 || i_h_l > 60) {
    return XDP_DROP;
}

if((void *)ip +i_h_l>data_end){
return XDP_DROP;
}

__u16 tot_length=bpf_ntohs(ip->tot_len);

if(i_h_l>tot_length){
return XDP_DROP;
}


if((void *)ip +tot_length>data_end){
return XDP_DROP;
}

//ebpf map code resposible to storing and retreaving and editing ip data


__u32 source_ip =ip->saddr;

// Check whether the source IP is already blocked
__u64 block_check_time = bpf_ktime_get_ns();

__u64 *blocked_until;

blocked_until = bpf_map_lookup_elem(
    &blocked_ips,
    &source_ip
);

if (blocked_until) {

    // A value of 0 means a permanent block
    if (*blocked_until == 0 || block_check_time < *blocked_until) {
        return XDP_DROP;
    }

    // Block expired, remove the entry
    bpf_map_delete_elem(
        &blocked_ips,
        &source_ip
    );
}

struct ip_stats initial_stats={};

bpf_map_update_elem(
    &source_stats,
    &source_ip,
    &initial_stats,
    BPF_NOEXIST
);

struct ip_stats *stats;

stats = bpf_map_lookup_elem(
    &source_stats,
    &source_ip
);

if(stats){

    // Current kernel monotonic timestamp
    __u64 now = bpf_ktime_get_ns();

    // Increment packet count
    __sync_fetch_and_add(&stats->packets, 1);

    // Add IPv4 packet length
    __sync_fetch_and_add(&stats->bytes, tot_length);

    // Update last-seen timestamp
    stats->last_seen_ns = now;
}







// Extract IPv4 fragmentation field
__u16 frag = bpf_ntohs(ip->frag_off);

// Reject reserved flag
if (frag & IP_RF) {
    return XDP_DROP;
}

// Calculate IPv4 payload length
__u32 ip_payload_length = tot_length - i_h_l;

// Check whether packet is fragmented
if (frag & (IP_MF | IP_OFFSET)) {

    // DF cannot coexist with fragmentation
    if (frag & IP_DF) {
        return XDP_DROP;
    }

    // Reject empty fragments
    if (ip_payload_length == 0) {
        return XDP_DROP;
    }

    // Non-final fragment payload must be multiple of 8
    if ((frag & IP_MF) && (ip_payload_length & 7)) {
        return XDP_DROP;
    }

    // Calculate fragment offset in bytes
    __u32 fragment_offset = (frag & IP_OFFSET) * 8;

    // Check maximum possible IPv4 payload size
    if (fragment_offset + ip_payload_length > 65535 - 20) {
        return XDP_DROP;
    }

    // Let Linux handle fragment reassembly
    return XDP_PASS;
}


//CHECKING WHAT TYPE OF networking protocol it is



void *l4 = (void *)ip + i_h_l;
barrier_var(l4);                      // hide provenance so clang keeps the checks below

if (ip->protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = l4;

    if ((void *)(tcp + 1) > data_end)         // verifier-visible bounds proof
        return XDP_DROP;

    if (ip_payload_length < sizeof(struct tcphdr))   // semantic check
        return XDP_DROP;

    if (tcp->doff < 5)
        return XDP_DROP;

    __u32 tcp_h_l = tcp->doff * 4;
    if (tcp_h_l > ip_payload_length)
        return XDP_DROP;

    __u16 source_port      = bpf_ntohs(tcp->source);
    __u16 destination_port = bpf_ntohs(tcp->dest);
    
    // Detect initial TCP SYN packets
    if (tcp->syn == 1 && tcp->ack == 0) {

        // Get current monotonic kernel time
        __u64 now = bpf_ktime_get_ns();
        
        // =====================================
// TCP PORT SCAN DETECTION
// =====================================

// Reuse the 'now' timestamp already declared
// inside this initial SYN condition.

// Identify the source-target pair
struct port_scan_key scan_key = {};
scan_key.source_ip = ip->saddr;
scan_key.destination_ip = ip->daddr;

// Prepare initial tracking state
struct port_scan_state initial_scan = {};
initial_scan.window_start_ns = now;

// Create entry if this pair is not tracked yet
bpf_map_update_elem(
    &port_scan_map,
    &scan_key,
    &initial_scan,
    BPF_NOEXIST
);

// Retrieve tracking state
struct port_scan_state *scan_state;

scan_state = bpf_map_lookup_elem(
    &port_scan_map,
    &scan_key
);

if (scan_state) {

    __u32 should_drop = 0;
    __u32 port_found = 0;

    // Protect shared tracking information
    bpf_spin_lock(&scan_state->lock);

    // Reset state when the time window expires
    if (now - scan_state->window_start_ns >= PORT_SCAN_WINDOW_NS) {

        scan_state->window_start_ns = now;
        scan_state->port_count = 0;
        scan_state->scan_detected = 0;
    }

    // If already detected, continue blocking SYN packets
    if (scan_state->scan_detected) {

        should_drop = 1;

    } else {

        // Check whether this destination port was already recorded
        #pragma unroll
        for (int i = 0; i < PORT_SCAN_LIMIT; i++) {

            if (i >= scan_state->port_count)
                break;

            if (scan_state->ports[i] == destination_port) {
                port_found = 1;
                break;
            }
        }

        // Only count a new destination port
        if (!port_found) {

            // Have we already recorded the allowed number of ports?
            if (scan_state->port_count >= PORT_SCAN_LIMIT) {

                // A new distinct port beyond the limit means a scan
                scan_state->scan_detected = 1;
                should_drop = 1;

            } else {

                // Remember this new destination port
                scan_state->ports[scan_state->port_count] = destination_port;

                scan_state->port_count++;
            }
        }
    }

    // Release lock before returning
    bpf_spin_unlock(&scan_state->lock);

    // Drop the packet if scanning was detected
if (should_drop) {

    __u64 block_until = now + BLOCK_DURATION_NS;

    bpf_map_update_elem(
        &blocked_ips,
        &source_ip,
        &block_until,
        BPF_NOEXIST
    );

    return XDP_DROP;
}
}

        // Prepare an initial state for a new source IP
        struct syn_rate_state initial_syn = {};
        initial_syn.window_start_ns = now;

        // Insert only if this source IP is not already tracked
        bpf_map_update_elem(
            &syn_rate_map,
            &source_ip,
            &initial_syn,
            BPF_NOEXIST
        );

        // Retrieve this source IP's SYN tracking state
        struct syn_rate_state *syn_state;

        syn_state = bpf_map_lookup_elem(
            &syn_rate_map,
            &source_ip
        );

        if (syn_state) {

            __u32 should_drop = 0;

            // Prevent simultaneous CPUs from modifying this state
            bpf_spin_lock(&syn_state->lock);

            // Has the one-second window expired?
            if (now - syn_state->window_start_ns >= SYN_WINDOW_NS) {

                // Start a fresh window
                syn_state->window_start_ns = now;
                syn_state->syn_count = 0;
            }

            // Count this SYN packet
            syn_state->syn_count++;

            // Check whether the threshold has been exceeded
            if (syn_state->syn_count > SYN_LIMIT) {
                syn_state->syn_dropped++;
                should_drop = 1;
}

            // Release the lock before returning
            bpf_spin_unlock(&syn_state->lock);

if (should_drop) {

    __u64 block_until = now + BLOCK_DURATION_NS;

    bpf_map_update_elem(
        &blocked_ips,
        &source_ip,
        &block_until,
        BPF_NOEXIST
    );

    return XDP_DROP;
}
        }
    }    
    
    
    
    
}
else if (ip->protocol == IPPROTO_UDP) {
    struct udphdr *udp = l4;

    if ((void *)(udp + 1) > data_end)         // covers all 8 bytes, so udp->len is safe
        return XDP_DROP;

    if (ip_payload_length < sizeof(struct udphdr))
        return XDP_DROP;

    __u16 udp_length = bpf_ntohs(udp->len);   // use the struct field, not a manual +4 pointer
    if (udp_length < sizeof(struct udphdr) || udp_length != ip_payload_length)
        return XDP_DROP;

    __u16 source_port      = bpf_ntohs(udp->source);
    __u16 destination_port = bpf_ntohs(udp->dest);
    
    // UDP FLOOD DETECTION

    // Get current kernel time
    __u64 now = bpf_ktime_get_ns();

    // Prepare initial state for a new source IP
    struct udp_rate_state initial_udp = {};
    initial_udp.window_start_ns = now;

    // Insert entry only if source IP doesn't exist
    bpf_map_update_elem(
        &udp_rate_map,
        &source_ip,
        &initial_udp,
        BPF_NOEXIST
    );

    // Retrieve source IP's UDP tracking state
    struct udp_rate_state *udp_state;

    udp_state = bpf_map_lookup_elem(
        &udp_rate_map,
        &source_ip
    );

    if (udp_state) {

        __u32 should_drop = 0;

        // Protect shared counter
        bpf_spin_lock(&udp_state->lock);

        // Check whether the time window expired
        if (now - udp_state->window_start_ns >= UDP_WINDOW_NS) {

            // Reset the window
            udp_state->window_start_ns = now;
            udp_state->udp_count = 0;
        }

        // Count this UDP packet
        udp_state->udp_count++;

        // Check threshold
        if (udp_state->udp_count > UDP_LIMIT) {
            udp_state->udp_dropped++;
            should_drop = 1;
}

        // Release lock
        bpf_spin_unlock(&udp_state->lock);

        // Drop packet if threshold exceeded
if (should_drop) {

    // Calculate block expiration time
    __u64 block_until = now + BLOCK_DURATION_NS;

    // Add source IP to blocklist
    bpf_map_update_elem(
        &blocked_ips,
        &source_ip,
        &block_until,
        BPF_NOEXIST
    );

    return XDP_DROP;
}
    }    
    
    
    if (destination_port == 53) { /* DNS */ }
}
else if (ip->protocol == IPPROTO_ICMP) {
    struct icmphdr *icmp = l4;

if ((void *)(icmp + 1) > data_end)
    return XDP_DROP;

if (ip_payload_length < sizeof(struct icmphdr))
    return XDP_DROP;

    if (icmp->type == ICMP_ECHO) { }
    else if (icmp->type == ICMP_ECHOREPLY) { }
}

return XDP_PASS;

}


char LICENSE[] SEC("license")="GPL";


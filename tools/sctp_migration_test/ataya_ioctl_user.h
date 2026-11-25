/* Userspace-safe mirror of sctp/ataya_ioctl.h from the ataya_sctp_drv
 * v0.0.3 (kernel 6.8) branch, commit 72a229e. Kept byte-for-byte
 * structurally identical to the kernel header; only the typedefs are
 * swapped for userspace equivalents so this can be compiled without
 * kernel headers. Do not diverge from sctp/ataya_ioctl.h without
 * updating this copy to match.
 */
#ifndef __ATAYA_IOCTL_USER_H__
#define __ATAYA_IOCTL_USER_H__

#include <stdint.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <sys/socket.h>

/* __u8/__u16/__u32/__u64/__s32/__s64/__be16 come from <linux/types.h>
 * above (matches the kernel ABI exactly). Only the plain lowercase
 * kernel-internal aliases need a userspace shim. */
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
typedef int64_t  s64;

union ataya_addr {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
    struct sockaddr sa;
};

struct ataya_sockaddr_entry {
    union ataya_addr a;
    __u8 state;
    __u8 valid;
};

struct ataya_bind_addr {
    u16 port;
    struct ataya_sockaddr_entry entry;
};

struct ataya_ep_common {
    int hashent;
    int type;
    int refcnt;
    u8 dead;
    struct ataya_bind_addr bind_addr;
};

struct ataya_cookie {
    __u32 my_vtag;
    __u32 peer_vtag;
    __u32 my_ttag;
    __u32 peer_ttag;
    s64 expiration;
    __u16 sinit_num_ostreams;
    __u16 sinit_max_instreams;
    __u32 initial_tsn;
    union ataya_addr peer_addr;
    __u16 my_port;
    __u8 prsctp_capable;
    __u8 padding;
    __u32 adaptation_ind;
    __u8 auth_random[36];
    __u8 auth_hmacs[10];
    __u8 auth_chunks[20];
    __u32 raw_addr_list_len;
};

struct ataya_tsnmap {
    __u32 base_tsn;
    __u32 cumulative_tsn_ack_point;
    __u32 max_tsn_seen;
    __u16 len;
    __u16 pending_data;
    __u16 num_dup_tsns;
};

struct ataya_inithdr_host {
    __u32 init_tag;
    __u32 a_rwnd;
    __u16 num_outbound_streams;
    __u16 num_inbound_streams;
    __u32 initial_tsn;
};

struct ataya_cacc {
    __u32 next_tsn_at_change;
    char changeover_active;
    char cycling_changeover;
    char cacc_saw_newack;
};

struct ataya_pl {
    __u32 last_rtx_chunks;
    __u16 pmtu;
    __u16 probe_size;
    __u16 probe_high;
    __u8 probe_count:3;
    __u8 raise_count:5;
    __u8 state;
};

struct ataya_transport {
    int refcnt;

    __u32 rto_pending:1,
        hb_sent:1,
        pmtu_pending:1,
        dst_pending_confirm:1,
        sack_generation:1;
    u32 dst_cookie;
    union ataya_addr ipaddr;
    unsigned long rto;
    __u32 rtt;
    __u32 rttvar;
    __u32 srtt;
    __u32 cwnd;
    __u32 ssthresh;
    __u32 partial_bytes_acked;
    __u32 flight_size;
    __u32 burst_limited;
    union ataya_addr saddr;
    unsigned long hbinterval;
    unsigned long probe_interval;
    unsigned long sackdelay;
    __u32 sackfreq;
    int mtu_info;
    u64 last_time_heard;
    unsigned long last_time_sent;
    unsigned long last_time_ecne_reduced;
    __be16 encap_port;
    __u16 pathmaxrxt;
    __u32 flowlabel;
    __u8  dscp;
    __u16 pf_retrans;
    __u16 ps_retrans;
    __u32 pathmtu;
    __u32 param_flags;
    int init_sent_count;
    int state;
    unsigned short error_count;
    struct ataya_cacc cacc;
    struct ataya_pl pl;
    __u64 hb_nonce;
};

struct ataya_peer {
    __u32 rwnd;
    __u16 transport_count;
    __u16 port;

    union ataya_addr primary_addr;
    struct ataya_transport primary_path;

    struct ataya_tsnmap tsn_map;
    __be16 addip_disabled_mask;
    __u16 ecn_capable:1,
        ipv4_address:1,
        ipv6_address:1,
        hostname_address:1,
        asconf_capable:1,
        prsctp_capable:1,
        reconf_capable:1,
        intl_capable:1,
        auth_capable:1,
        sack_needed:1,
        sack_generation:1,
        zero_window_announced:1;
    __u32   sack_cnt;
    __u32   adaptation_ind;
    struct ataya_inithdr_host i;
    int cookie_len;
    __u32 addip_serial;
};

struct ataya_stream_out {
    union {
        __u32 mid;
        __u16 ssn;
    };
    __u32 mid_uo;
};

struct ataya_stream_in {
    union {
        __u32 mid;
        __u16 ssn;
    };
    __u32 mid_uo;
    __u32 fsn;
    __u32 fsn_uo;
    char pd_mode;
    char pd_mode_uo;
};

struct ataya_stream {
    __u16 outcnt;
    __u16 incnt;

    struct ataya_stream_out out[2];
    struct ataya_stream_in in[2];
};

struct ataya_outq {
    unsigned int out_qlen;
    unsigned int error;
    __u32 outstanding_bytes;
    char fast_rtx;
    char cork;
};

struct ataya_ulpq {
    char pd_mode;
};

struct ataya_priv_assoc_stats {
    __u64 max_obs_rto;
    __u64 isacks;
    __u64 osacks;
    __u64 opackets;
    __u64 ipackets;
    __u64 rtxchunks;
    __u64 outofseqtsns;
    __u64 idupchunks;
    __u64 gapcnt;
    __u64 ouodchunks;
    __u64 iuodchunks;
    __u64 oodchunks;
    __u64 iodchunks;
    __u64 octrlchunks;
    __u64 ictrlchunks;
};

struct ataya_association {
    struct ataya_ep_common base;

    __s32 assoc_id;

    struct ataya_cookie c;

    struct ataya_peer peer;

    int state;
    int overall_error_count;
    u64 cookie_life;
    unsigned long rto_initial;
    unsigned long rto_max;
    unsigned long rto_min;
    int max_burst;
    int max_retrans;
    __u16 pf_retrans;
    __u16 ps_retrans;
    __u16 max_init_attempts;
    __u16 init_retries;
    unsigned long max_init_timeo;
    unsigned long hbinterval;
    unsigned long probe_interval;
    __be16 encap_port;
    __u16 pathmaxrxt;
    __u32 flowlabel;
    __u8  dscp;
    __u8  pmtu_pending;
    __u32 pathmtu;
    __u32 param_flags;
    __u32 sackfreq;
    unsigned long sackdelay;
    int shutdown_retries;
    __u32 next_tsn;
    __u32 ctsn_ack_point;
    __u32 adv_peer_ack_point;
    __u32 highest_sacked;
    __u32 fast_recovery_exit;
    __u8 fast_recovery;
    __u16 unack_data;
    __u32 rtx_data_chunks;
    __u32 rwnd;
    __u32 a_rwnd;
    __u32 rwnd_over;
    __u32 rwnd_press;
    int sndbuf_used;
    int rmem_alloc;
    __u32 frag_point;
    __u32 user_frag;
    int init_err_counter;
    int init_cycle;
    __u16 default_stream;
    __u16 default_flags;
    __u32 default_ppid;
    __u32 default_context;
    __u32 default_timetolive;
    __u32 default_rcv_context;

    struct ataya_stream stream;
    struct ataya_outq outqueue;
    struct ataya_ulpq ulpq;

    __u32 last_ecne_tsn;
    __u32 last_cwr_tsn;
    int numduptsns;

    __u32 addip_serial;
    int src_out_of_asoc_ok;

    __u16 default_hmac_id;
    __u16 active_key_id;
    __u8 need_ecne:1,
        temp:1,
        pf_expose:2,
        force_delay:1;
    __u8 strreset_enable;
    __u8 strreset_outstanding;
    __u32 strreset_outseq;
    __u32 strreset_inseq;
    __u32 strreset_result[2];

    struct ataya_priv_assoc_stats stats;

    int sent_cnt_removable;

    __u16 subscribe;

    __u64 abandoned_unsent[4];
    __u64 abandoned_sent[4];
};

struct ataya_endpoint {
    __u8 secret_key[32];
    __u32 sndbuf_policy;
    __u32 rcvbuf_policy;

    __u16 active_key_id;
    __u8  ecn_enable:1,
          auth_enable:1,
          intl_enable:1,
          prsctp_enable:1,
          asconf_enable:1,
          reconf_enable:1;
    __u8  strreset_enable;
    u32 secid;
    u32 peer_secid;
};

struct dump_sctp_sess {
    u32 local_ip;
    u32 peer_ip;
    u16 local_port;
    u16 peer_port;

    u32 status;

    struct ataya_association asoc;
};

struct restore_sctp_sess {
    u32 local_ip;
    u32 reserved0;
    u16 local_port;
    u16 reserved1;

    u32 status;

    struct ataya_association asoc;
};

struct local_tsn {
    __u32 next_tsn;
    __u32 reserved0;
};

struct peer_tsn {
    __u32 base_tsn;
    __u32 cumulative_tsn_ack_point;
    __u32 max_tsn_seen;
    __u32 reserved0;
};

struct dump_sctp_sndrcv {
    u32 local_ip;
    u32 peer_ip;
    u16 local_port;
    u16 peer_port;
    u32 reserved0;

    u32 status;

    __s32 assoc_id;

    struct local_tsn local;
    struct peer_tsn peer;
    struct ataya_stream_out out[2];
    struct ataya_stream_in in[2];
};

#define ATAYA_DUMP_SCTP_SESS        _IOWR('i', 20, struct dump_sctp_sess)
#define ATAYA_RESTORE_SCTP_SESS     _IOWR('i', 21, struct restore_sctp_sess)
#define ATAYA_DUMP_SCTP_SNDRCV      _IOWR('i', 22, struct dump_sctp_sndrcv)

#endif /* __ATAYA_IOCTL_USER_H__ */

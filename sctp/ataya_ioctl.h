// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef __ATAYA_IOCTL_H__
#define __ATAYA_IOCTL_H__ 

// Tested on Ubuntu:
//      NAME="Ubuntu"
//      VERSION="20.04.6 LTS (Focal Fossa)"
//      ID=ubuntu
//      ID_LIKE=debian
//      PRETTY_NAME="Ubuntu 20.04.6 LTS"
//      VERSION_ID="20.04"
//      HOME_URL="https://www.ubuntu.com/"
//      SUPPORT_URL="https://help.ubuntu.com/"
//      BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
//      PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
//      VERSION_CODENAME=focal
//      UBUNTU_CODENAME=focal
//
// SCTP module source from:
//      Link: git://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/focal
//      Branch: Ubuntu-hwe-5.15-5.15.0-91.101_20.04.1
//      Most recent logs:
//      commit 7b68efcd2a474fbd064e6c3aa1f90d0a0d783186 (HEAD, tag: Ubuntu-hwe-5.15-5.15.0-91.101_20.04.1, origin/hwe-5.15-prep, origin/hwe-5.15-next)
//      Author: Stefan Bader <stefan.bader@canonical.com>
//      Date:   Thu Nov 16 14:58:44 2023 +0100

// Ref: union sctp_addr
union ataya_addr {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
    struct sockaddr sa;
};

// Ref: struct sctp_sockaddr_entry
struct ataya_sockaddr_entry {
    union ataya_addr a;
    __u8 state;
    __u8 valid;
};

// Ref: struct sctp_bind_addr
struct ataya_bind_addr {
    u16 port;

    // struct list_head address_list;
    // Create local listening IP:Port like sctp_sockaddr_entry
    // In Ataya, only one IP:port binded with a socket
    struct ataya_sockaddr_entry entry;
};

// Ref: struct sctp_ep_common
struct ataya_ep_common {
    // struct hlist_node node;
    // Init when restore
    int hashent;

    int type;
    int refcnt;
    u8 dead;

    /* What socket does this endpoint belong to?  */
    // struct sock *sk;
    // Listener

    /* Cache netns and it won't change once set */
    // struct net *net;
    // Listener

    /* This is where we receive inbound chunks.  */
    // struct sctp_inq   inqueue;
    // Init when restore

    /* This substructure includes the defining parameters of the
     * endpoint:
     * bind_addr.port is our shared port number.
     * bind_addr.address_list is our set of local IP addresses.
     */
    struct ataya_bind_addr bind_addr;
};

// Ref: struct sctp_cookie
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
    // struct sctp_init_chunk peer_init[];
};

// Ref: struct sctp_tsnmap
struct ataya_tsnmap {
    // unsigned long *tsn_map;
    // Memory allocation

    __u32 base_tsn;
    __u32 cumulative_tsn_ack_point;
    __u32 max_tsn_seen;
    __u16 len;
    __u16 pending_data;
    __u16 num_dup_tsns;
    // __be32 dup_tsns[SCTP_MAX_DUP_TSNS];
};

// Ref: struct sctp_inithdr_host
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

// Ref: struct sctp_transport
struct ataya_transport {
    int refcnt;

    __u32 rto_pending:1,
        hb_sent:1,
        pmtu_pending:1,
        dst_pending_confirm:1,
        sack_generation:1;
    u32 dst_cookie;
    // struct flowi fl;
    union ataya_addr ipaddr;
    unsigned long rto;
    __u32 rtt; 
    __u32 rttvar;
    __u32 srtt;
    __u32 cwnd;
    __u32 ssthresh;
    __u32 partial_bytes_acked;
    __u32 flight_size;  /* TODO: It may need to set as zero while restore */
    __u32 burst_limited;
    // struct dst_entry *dst;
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
    // It is a list of SCTP_transport's
    // struct list_head transport_addr_list;

    __u32 rwnd;
    __u16 transport_count;
    __u16 port;

    // struct sctp_transport *primary_path;
    union ataya_addr primary_addr;
    // struct sctp_transport *active_path;
    // struct sctp_transport *retran_path;
    // struct sctp_transport *last_sent_to;
    // struct sctp_transport *last_data_from;
    // In Ataya case, there is only one transport on
    // a SCTP socket. And so, primary_path, active_path,
    // retrans_path, last_sent_to, and last_data_from points
    // same transport. We dump primary_path information only.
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
    // void *cookie;
    int cookie_len;
    __u32 addip_serial;
    // struct sctp_random_param *peer_random;
    // struct sctp_chunks_param *peer_chunks;
    // struct sctp_hmac_algo_param *peer_hmacs;
};

// Ref: sctp_stream_out
struct ataya_stream_out {
    union {
        __u32 mid;
        __u16 ssn;
    };
    __u32 mid_uo;
    // struct sctp_stream_out_ext *ext;
    // __u8 state;
};

// Ref: sctp_stream_in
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


// Ref: struct sctp_stream
struct ataya_stream {
    __u16 outcnt;
    __u16 incnt;

    // We support at most two entries
    struct ataya_stream_out out[2];
    struct ataya_stream_in in[2];
};

// Ref: struct sctp_outq
struct ataya_outq {
    unsigned int out_qlen;
    unsigned int error;
    __u32 outstanding_bytes;
    char fast_rtx;
    char cork;
};

// Ref: struct sctp_ulpq
struct ataya_ulpq {
    char pd_mode;
};

/* SCTP_GET_ASSOC_STATS counters */
// Ref: struct sctp_priv_assoc_stats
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

// Ref: struct sctp_association
struct ataya_association {
    struct ataya_ep_common base;

    // struct list_head asocs;

    __s32 assoc_id;

    // struct sctp_endpoint *ep;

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
    // unsigned long timeouts[SCTP_NUM_TIMEOUT_TYPES];
    // struct timer_list timers[SCTP_NUM_TIMEOUT_TYPES];
    // struct sctp_transport *shutdown_last_sent_to;
    // struct sctp_transport *init_last_sent_to;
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

    // SCTP_PR_SCTP_MAX
    __u64 abandoned_unsent[4];
    __u64 abandoned_sent[4];
};

// Ref: struct sctp_endpoint
struct ataya_endpoint {
    __u8 secret_key[32]; /* [SCTP_SECRET_SIZE] */
    // __u8 *digest;
    __u32 sndbuf_policy;
    __u32 rcvbuf_policy;

    // NULL while doing the dump
    // struct crypto_shash **auth_hmacs;
    // struct sctp_hmac_algo_param *auth_hmacs_list;
    // struct sctp_chunks_param *auth_chunk_list;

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
    // __u16 unack_data;
    __u32 reserved0;
};

struct peer_tsn {
    __u32 base_tsn; /* Next TSN */
    __u32 cumulative_tsn_ack_point; /* Current Acknowledged TSN */
    __u32 max_tsn_seen; /* Max received TSN equivalent to cumulative */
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

    // retrieve information from sctp_tsnmap
    struct local_tsn local;
    struct peer_tsn peer;
    // retrieve ssn and other info from sctp_stream_{in, out}
    struct ataya_stream_out out[2];
    struct ataya_stream_in in[2];
};

#define ATAYA_DUMP_SCTP_SESS        _IOWR('i', 20, struct dump_sctp_sess)
#define ATAYA_RESTORE_SCTP_SESS     _IOWR('i', 21, struct restore_sctp_sess)
#define ATAYA_DUMP_SCTP_SNDRCV      _IOWR('i', 22, struct dump_sctp_sndrcv)

int ataya_ioctl_dump(struct dump_sctp_sess *dump);
int ataya_ioctl_restore(struct socket *sock, struct restore_sctp_sess *dump);

#endif //__ATAYA_IOCTL_H__

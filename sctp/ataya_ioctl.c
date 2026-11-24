// SPDX-License-Identifier: GPL-2.0-or-later

#include <linux/list.h>
#include <linux/spinlock.h>
#include <net/sctp/sctp.h>
#include <net/sctp/sm.h>

#include "ataya_log.h"
#include "ataya_ioctl.h"
#include "ataya_util.h"

extern sctp_timer_event_t *sctp_timer_events[SCTP_NUM_TIMEOUT_TYPES];
extern void sctp_assoc_bh_rcv(struct work_struct *work);
extern struct sctp_transport *sctp_transport_init(struct net *net,
						  struct sctp_transport *peer,
						  const union sctp_addr *addr,
						  gfp_t gfp);

extern void asctp_dentry_add(u32 lip, u32 pip, u16 lport, u16 pport,
    __s32 assoc_id, struct sctp_association *asoc,
    struct sctp_transport *t);

static void aioctl_dump_sctp_sockaddr_entry(struct sctp_sockaddr_entry *e,
    struct ataya_sockaddr_entry *ataya_e)
{
    ASCTP_LOG4("---Dump sctp_sockaddr_entry(%#lx) - e: %p ---\n",
        sizeof(*e), e);
    
    memcpy(&ataya_e->a, &e->a, sizeof(e->a));
    ataya_e->state = e->state;
    ataya_e->valid = e->valid;
}

static void aioctl_dump_sctp_bind_addr(struct sctp_bind_addr *b,
    struct ataya_bind_addr *ataya_b) 
{
    struct sctp_sockaddr_entry *addr;

    ASCTP_LOG4("---Dump sctp_bind_addr(%#lx) - b: %p ---\n",
        sizeof(*b), b);

    ataya_b->port = b->port;
    
    if (!list_empty(&b->address_list)) {
        // address_list field will have no.of struct sctp_sockaddr_entry
        addr = list_entry(b->address_list.next,
				  struct sctp_sockaddr_entry, list);
        aioctl_dump_sctp_sockaddr_entry(addr,
            &ataya_b->entry);
    }
}

#ifdef ATAYA_SUPPORT_VER_5_15_0_134
static void aioctl_dump_sctp_ep_common(struct sctp_ep_common *base, int hashent,
#else
static void aioctl_dump_sctp_ep_common(struct sctp_ep_common *base,
#endif
    struct ataya_ep_common *ataya_base)
{
    ASCTP_LOG4("---Dump sctp_ep_common(%#lx): base: %p BEGIN---\n",
        sizeof(*base), base);

#ifdef ATAYA_SUPPORT_VER_5_15_0_134
    ataya_base->hashent = hashent;
#else
    ataya_base->hashent = base->hashent;
#endif
    ataya_base->type = base->type;
    ataya_base->refcnt = refcount_read(&base->refcnt);
    ataya_base->dead = base->dead;

    // We don't need to dump the base->inqueue, and it could
    // be created with default while restore.

    aioctl_dump_sctp_bind_addr(&base->bind_addr,
        &ataya_base->bind_addr);
}

static void aioctl_dump_sctp_transport(struct sctp_transport *t,
    struct ataya_transport *ataya_t)
{
    ASCTP_LOG4("---Dump sctp_transport(%#lx) - t: %p---\n",
        sizeof(*t), t);

    // struct list_head transports;
    //  struct rhlist_head node;
    /* Is an entry of association -> peer -> transport_list*/

    ataya_t->refcnt = refcount_read(&t->refcnt);

    ataya_t->rto_pending = t->rto_pending;
    ataya_t->hb_sent = t->hb_sent;
    ataya_t->pmtu_pending = t->pmtu_pending;
    ataya_t->dst_pending_confirm = t->dst_pending_confirm;
    ataya_t->sack_generation = t->sack_generation;
    ataya_t->dst_cookie = t->dst_cookie;

    // struct flowi fl;
    // No need to dump, but generate it while restore

    // union sctp_addr ipaddr
    memcpy(&ataya_t->ipaddr, &t->ipaddr, sizeof(t->ipaddr));

    // struct sctp_af *af_specific
    // No need to dump, but set appropriate ptr while restore

    // struct sctp_association *asoc;
    // No need to dump, but set which assoication do we belong to?

    ataya_t->rto = t->rto;
    ataya_t->rtt = t->rtt;
    ataya_t->rttvar = t->rttvar;
    ataya_t->srtt = t->srtt;
    ataya_t->cwnd = t->cwnd;
    ataya_t->ssthresh = t->ssthresh;
    ataya_t->partial_bytes_acked = t->partial_bytes_acked;
    ataya_t->flight_size = t->flight_size;
    ataya_t->burst_limited = t->burst_limited;
    ataya_t->hbinterval = t->hbinterval;
    ataya_t->probe_interval = t->probe_interval;
    ataya_t->sackdelay = t->sackdelay;
    
    // struct dst_entry *dst;
    // No need to dump, but generate it while restore

    // union sctp_addr saddr
    memcpy(&ataya_t->saddr, &t->saddr, sizeof(t->saddr));

    ataya_t->sackfreq = t->sackfreq;
        
    // atomic_t mtu_info;
    // TODO:

    // We may set the proper time while restore using 
    // API ktime_get()
    ataya_t->last_time_heard = t->last_time_heard;
    ataya_t->last_time_sent = t->last_time_sent;
    ataya_t->last_time_ecne_reduced = t->last_time_ecne_reduced;
    // Note:  __be16 encap_port
    ataya_t->encap_port = t->encap_port;
    ataya_t->pathmaxrxt = t->pathmaxrxt;
    ataya_t->flowlabel = t->flowlabel;
    ataya_t->dscp = t->dscp;

    ataya_t->pf_retrans = t->pf_retrans;
    ataya_t->ps_retrans = t->ps_retrans;
    ataya_t->pathmtu = t->pathmtu;
    ataya_t->param_flags = t->param_flags;
    ataya_t->init_sent_count = t->init_sent_count;
    ataya_t->state = t->state;
    ataya_t->error_count = t->error_count;

    // Timer & Others
    // struct timer_list T3_rtx_timer
    // struct timer_list hb_timer
    // struct timer_list proto_unreach_timer
    // struct timer_list reconf_timer
    // struct timer_list probe_timer
    // struct list_head transmitted
    // struct sctp_packet packet
    // struct list_head send_ready;
    // No need to dump, but init it while restore

    // cacc
    ataya_t->cacc.next_tsn_at_change = t->cacc.next_tsn_at_change;
    ataya_t->cacc.changeover_active = t->cacc.changeover_active;
    ataya_t->cacc.cycling_changeover = t->cacc.cycling_changeover;
    ataya_t->cacc.cacc_saw_newack = t->cacc.cacc_saw_newack;

    // pl
    // last_rtx_chunks and raise_count were removed from struct sctp_transport's
    // pl member upstream between 5.15 and 6.8; left unset here on 6.8.
    ataya_t->pl.pmtu = t->pl.pmtu;
    ataya_t->pl.probe_size = t->pl.probe_size;
    ataya_t->pl.probe_high = t->pl.probe_high;
    ataya_t->pl.probe_count = t->pl.probe_count;
    ataya_t->pl.state = t->pl.state;

    ataya_t->hb_nonce = t->hb_nonce;
}

static void aioctl_dump_sctp_cookie(struct sctp_cookie *c,
    struct ataya_cookie *ataya_c)
{
    ASCTP_LOG4("---Dump sctp_cookie (Bytes: %#lx) c: %p ---\n",
        sizeof(*c),  c);

    ataya_c->my_vtag = c->my_vtag;
    ataya_c->peer_vtag = c->peer_vtag;
    ataya_c->my_ttag = c->my_ttag;
    ataya_c->peer_ttag = c->peer_ttag;
    
    ataya_c->expiration = c->expiration;
    ataya_c->sinit_num_ostreams = c->sinit_num_ostreams;
    ataya_c->sinit_max_instreams = c->sinit_max_instreams;

    ataya_c->initial_tsn = c->initial_tsn;

    // union sctp_addr peer_addr;
    memcpy(&ataya_c->peer_addr, &c->peer_addr, sizeof(c->peer_addr));

    ataya_c->my_port = c->my_port;
    ataya_c->prsctp_capable = c->prsctp_capable;
    ataya_c->padding = c->padding;
    ataya_c->adaptation_ind = c->adaptation_ind;

    memcpy(&ataya_c->auth_random, &c->auth_random, sizeof(c->auth_random));
    memcpy(&ataya_c->auth_random, &c->auth_hmacs, sizeof(c->auth_hmacs));
    memcpy(&ataya_c->auth_random, &c->auth_chunks, sizeof(c->auth_chunks));
   

    ataya_c->raw_addr_list_len = c->raw_addr_list_len;

    // struct sctp_init_chunk peer_init[];
    // Let assume zero length of peer_init
}

static void aioctl_dump_sctp_tsnmap(struct sctp_tsnmap *tsn,
    struct ataya_tsnmap *ataya_tsn)
{
    ASCTP_LOG4("---Dump sctp_tsnmap---\n");
    
    // For tsn_map, to use sctp_tsnmap_init() to create the tsn_map while restore
    ataya_tsn->base_tsn = tsn->base_tsn;
    ataya_tsn->cumulative_tsn_ack_point = tsn->cumulative_tsn_ack_point;
    ataya_tsn->max_tsn_seen = tsn->max_tsn_seen;
    ataya_tsn->len = tsn->len;
    ataya_tsn->pending_data = tsn->pending_data;
    ataya_tsn->num_dup_tsns = tsn->num_dup_tsns;
    // Let assume no duplicated tsn present and didn't dump dup_tsns[]
}

static void aioctl_dump_sctp_inithdr_host(struct sctp_inithdr_host *i,
    struct ataya_inithdr_host *ataya_i)
{
    ASCTP_LOG4("---Dump sctp_inithdr_host---\n");
    
    ataya_i->init_tag = i->init_tag;
    ataya_i->a_rwnd = i->a_rwnd;
    ataya_i->num_outbound_streams = i->num_outbound_streams;
    ataya_i->num_inbound_streams = i->num_inbound_streams;
    ataya_i->initial_tsn = i->initial_tsn;
}

static void aioctl_dump_asoc_peer(struct sctp_association *asoc,
    struct ataya_peer *ataya_p)
{
    ASCTP_LOG4("---Dump sctp_association.peer---\n");

    // struct list_head transport_addr_list;
    // We will dump the data of primary path instead of 
    // iterating this list

    ataya_p->rwnd = asoc->peer.rwnd;
    ataya_p->transport_count = asoc->peer.transport_count;
    ataya_p->port = asoc->peer.port;

    if (asoc->peer.primary_path) {
        aioctl_dump_sctp_transport(asoc->peer.primary_path,
            &ataya_p->primary_path);
    } else {
        ASCTP_LOG0("TODO: primary sctp_transport is not set\n");
    }
    
    memcpy(&ataya_p->primary_addr, &asoc->peer.primary_addr,
        sizeof(asoc->peer.primary_addr));

    // While restore, we have to set the primary_path as
    // active_path, retran_path, last_sent_to, and last_data_from
    
    // struct sctp_tsnmap tsn_map
    aioctl_dump_sctp_tsnmap(&asoc->peer.tsn_map,
        &ataya_p->tsn_map);

    ataya_p->addip_disabled_mask = asoc->peer.addip_disabled_mask;
   
    // Capabilities
    ataya_p->ecn_capable = asoc->peer.ecn_capable;
    ataya_p->ipv4_address = asoc->peer.ipv4_address;
    ataya_p->ipv6_address = asoc->peer.ipv6_address;
    // hostname_address (deprecated SCTP_PARAM_HOST_NAME_ADDRESS support) was
    // removed from struct sctp_association's peer member between 5.15 and
    // 6.8; left unset here on 6.8.
    ataya_p->asconf_capable = asoc->peer.asconf_capable;
    ataya_p->prsctp_capable = asoc->peer.prsctp_capable;
    ataya_p->reconf_capable = asoc->peer.reconf_capable;
    ataya_p->intl_capable = asoc->peer.intl_capable;
    ataya_p->auth_capable = asoc->peer.auth_capable;
    ataya_p->sack_needed = asoc->peer.sack_needed;
    ataya_p->sack_generation = asoc->peer.sack_generation;
    ataya_p->zero_window_announced = asoc->peer.zero_window_announced;
    
    ataya_p->sack_cnt = asoc->peer.sack_cnt;
    ataya_p->adaptation_ind = asoc->peer.adaptation_ind;
    
    // struct sctp_inithdr_host i;
    aioctl_dump_sctp_inithdr_host(&asoc->peer.i,
        &ataya_p->i);

    if (asoc->peer.cookie) {
        ASCTP_LOG0("TODO: peer.cookie have data and length: %d\n",
            asoc->peer.cookie_len);
    }

    ataya_p->cookie_len = asoc->peer.cookie_len;
    ataya_p->addip_serial = asoc->peer.addip_serial;

    // SCTP-AUTH:
    // Let assume there is no SCTP_AUTH enabled and don't dump
    // asoc->peer.peer_random, asoc->peer.peer_chunks, and asoc->peer.peer_hmacs
}

static void aioctl_dump_sctp_stream(struct sctp_stream *st,
    struct ataya_stream *ataya_st)
{
    struct sctp_stream_in *in;
    struct sctp_stream_out *out;
    int i;

    ASCTP_LOG4("---Dump sctp_stream---\n");

    ataya_st->outcnt = st->outcnt;
    ataya_st->incnt = st->incnt;

    // Dump the stream in & out for identifiers of 0 and 1
    for (i = 0; i < 2; i++) {
        in = SCTP_SI(st, i);
        if (in) {
            ataya_st->in[i].mid = in->mid;
            ataya_st->in[i].mid_uo = in->mid_uo;
            ataya_st->in[i].fsn = in->fsn;
            ataya_st->in[i].fsn_uo = in->fsn_uo;
            ataya_st->in[i].pd_mode = in->pd_mode;
            ataya_st->in[i].pd_mode_uo = in->pd_mode_uo;
            ASCTP_LOG4("IN stream: %u ssn: %#x\n", i, ataya_st->in[i].ssn);
        }
    }
    for (i = 0; i < 2; i++) {
        out = SCTP_SO(st, i);
        if (out) {
            ataya_st->out[i].mid = out->mid;
            ataya_st->out[i].mid_uo = out->mid_uo;
            ASCTP_LOG4("OUT stream: %u ssn: %#x\n", i, ataya_st->out[i].ssn);
        }
    }
    // struct sctp_stream_out *out_curr;
    // union of schedulers
    // struct sctp_stream_interleave *si;
}

static void aioctl_dump_sctp_outq(struct sctp_outq *q,
    struct ataya_outq *ataya_q)
{
    ASCTP_LOG4("---Dump sctp_outq---\n");

    // struct sctp_association *asoc
    // struct list_head out_chunk_list;
    //  struct sctp_sched_ops *sched;    
    // No need to dump but it should be set while
    // restoring

    ataya_q->out_qlen = q->out_qlen;
    ataya_q->error = q->error;

    // TODO:
    // struct list_head control_chunk_list;
    // struct list_head sacked;
    // struct list_head retransmit
    // struct list_head abandoned;

    ataya_q->outstanding_bytes = q->outstanding_bytes;
    ataya_q->fast_rtx = q->fast_rtx;
    ataya_q->cork = q->cork;
}

static void aioctl_dump_sctp_ulpq(struct sctp_ulpq *q,
    struct ataya_ulpq *ataya_q)
{
    ASCTP_LOG4("---Dump sctp_ulpq BEGIN---\n");

    ataya_q->pd_mode = q->pd_mode;
   
    // struct sctp_association *asoc;
    // No need to dump, set the association in which belongs to
    // while restore

    // struct sk_buff_head reasm;
    // struct sk_buff_head reasm_uo;
    // struct sk_buff_head lobby;
    // No need to dump, Initialize above structures while restore
}

// Reference: sctp_association_init()
#ifdef ATAYA_SUPPORT_VER_5_15_0_134
static void aioctl_dump_sctp_asoc(struct sctp_association *asoc, int hashent,
#else
static void aioctl_dump_sctp_asoc(struct sctp_association *asoc,
#endif
    struct ataya_association *ataya_asoc)
{
    ASCTP_LOG4("---Dump sctp_association (Bytes: %#lx) asoc: %p BEGIN---\n",
        sizeof(*asoc),  asoc);

#ifdef ATAYA_SUPPORT_VER_5_15_0_134
    aioctl_dump_sctp_ep_common(&asoc->base, hashent,
        &ataya_asoc->base);
#else
    aioctl_dump_sctp_ep_common(&asoc->base,
        &ataya_asoc->base);
#endif

    // struct list_head asocs;
    // We don't need to dump asocs,

    // sctp_assoc_t assoc_id;
    ataya_asoc->assoc_id = asoc->assoc_id;

    // struct sctp_endpoint *ep;
    // We don't need to dump the ep because it will be hooked
    // after accept()

    // struct sctp_cookie c;
    aioctl_dump_sctp_cookie(&asoc->c,
        &ataya_asoc->c);

    /* This is all information about our peer.  */
    aioctl_dump_asoc_peer(asoc, &ataya_asoc->peer);

    ataya_asoc->state = asoc->state;
    ataya_asoc->overall_error_count = asoc->overall_error_count;
    ataya_asoc->cookie_life = asoc->cookie_life;
    ataya_asoc->rto_initial = asoc->rto_initial;
    ataya_asoc->rto_max = asoc->rto_max;
    ataya_asoc->rto_min = asoc->rto_min;
    ataya_asoc->max_burst = asoc->max_burst;
    ataya_asoc->max_retrans = asoc->max_retrans;
    ataya_asoc->pf_retrans = asoc->pf_retrans;
    ataya_asoc->ps_retrans =  asoc->ps_retrans;
    ataya_asoc->max_init_attempts = asoc->max_init_attempts;
    ataya_asoc->init_retries = asoc->init_retries;
    ataya_asoc->max_init_timeo = asoc->max_init_timeo;
    ataya_asoc->hbinterval = asoc->hbinterval;
    ataya_asoc->probe_interval = asoc->probe_interval;
    ataya_asoc->encap_port = asoc->encap_port;
    ataya_asoc->pathmaxrxt = asoc->pathmaxrxt;
    ataya_asoc->flowlabel = asoc->flowlabel;
    ataya_asoc->dscp = asoc->dscp;
    ataya_asoc->pmtu_pending = asoc->pmtu_pending;
    ataya_asoc->pathmtu = asoc->pathmtu;
    ataya_asoc->param_flags = asoc->param_flags;
    ataya_asoc->sackfreq = asoc->sackfreq;
    ataya_asoc->sackdelay = asoc->sackdelay;

    // TODO:
    //      unsigned long timeouts[SCTP_NUM_TIMEOUT_TYPES];
    //      struct timer_list timers[SCTP_NUM_TIMEOUT_TYPES];

    // TODO: if primary path is differ with below
    // than dump that transport
    // struct sctp_transport *shutdown_last_sent_to;
    // struct sctp_transport *init_last_sent_to;

    ataya_asoc->shutdown_retries = asoc->shutdown_retries;
    ataya_asoc->next_tsn = asoc->next_tsn;
    ataya_asoc->ctsn_ack_point = asoc->ctsn_ack_point;
    ataya_asoc->adv_peer_ack_point = asoc->adv_peer_ack_point;
    ataya_asoc->highest_sacked = asoc->highest_sacked;
    ataya_asoc->fast_recovery_exit = asoc->fast_recovery_exit;
    ataya_asoc->fast_recovery = asoc->fast_recovery;
    ataya_asoc->unack_data = asoc->unack_data;
    ataya_asoc->rtx_data_chunks = asoc->rtx_data_chunks;
    ataya_asoc->rwnd = asoc->rwnd;
    ataya_asoc->a_rwnd = asoc->a_rwnd;
    ataya_asoc->rwnd_over = asoc->rwnd_over;
    ataya_asoc->rwnd_press = asoc->rwnd_press;
    ataya_asoc->sndbuf_used = asoc->sndbuf_used;
    ataya_asoc->frag_point = asoc->frag_point;
    ataya_asoc->user_frag = asoc->user_frag;
    ataya_asoc->rmem_alloc = atomic_read(&asoc->rmem_alloc);

    // TODO: wait_queue_head_t wait

    ataya_asoc->init_err_counter = asoc->init_err_counter;
    ataya_asoc->init_cycle = asoc->init_cycle;
    ataya_asoc->default_stream = asoc->default_stream;
    ataya_asoc->default_flags = asoc->default_flags;
    ataya_asoc->default_ppid = asoc->default_ppid;
    ataya_asoc->default_context = asoc->default_context;
    ataya_asoc->default_timetolive = asoc->default_timetolive;
    ataya_asoc->default_rcv_context = asoc->default_rcv_context;
    
    // struct sctp_stream stream;
    aioctl_dump_sctp_stream(&asoc->stream,
        &ataya_asoc->stream);

    // struct sctp_outq outqueue;
    aioctl_dump_sctp_outq(&asoc->outqueue,
       &ataya_asoc->outqueue);

    // struct sctp_ulpq ulpq;
    aioctl_dump_sctp_ulpq(&asoc->ulpq,
        &ataya_asoc->ulpq);

    ataya_asoc->last_ecne_tsn = asoc->last_ecne_tsn;
    ataya_asoc->last_cwr_tsn = asoc->last_cwr_tsn;
    ataya_asoc->numduptsns = asoc->numduptsns;

    // Support
    // struct sctp_chunk *addip_last_asconf;
    // struct list_head asconf_ack_list;    <Empty>
    // struct list_head addip_chunk_list;   <Empty>
    // No need to dump but init while restoring

    ataya_asoc->addip_serial = asoc->addip_serial;
    ataya_asoc->src_out_of_asoc_ok = asoc->src_out_of_asoc_ok;

    // union sctp_addr *asconf_addr_del_pending;
    // struct sctp_transport *new_transport;
    // No need to dump or init while restoring

    // struct list_head endpoint_shared_keys
    // struct sctp_auth_bytes *asoc_shared_key;
    // struct sctp_shared_key *shkey;
    // No need to dump but init while restoring

    ataya_asoc->default_hmac_id = asoc->default_hmac_id;
    ataya_asoc->active_key_id = asoc->active_key_id;
    ataya_asoc->need_ecne = asoc->need_ecne;
    ataya_asoc->temp = asoc->temp;
    ataya_asoc->pf_expose = asoc->pf_expose;
    ataya_asoc->force_delay = asoc->force_delay;
    ataya_asoc->strreset_enable = asoc->strreset_enable;
    ataya_asoc->strreset_outstanding = asoc->strreset_outstanding;
    ataya_asoc->strreset_outseq = asoc->strreset_outseq;

    ataya_asoc->strreset_inseq = asoc->strreset_inseq;
    ataya_asoc->strreset_result[0] = asoc->strreset_result[0];
    ataya_asoc->strreset_result[1] = asoc->strreset_result[1];

    // struct sctp_chunk *strreset_chunk;
    // No need to dump but init while restoring

    // struct sctp_priv_assoc_stats stats;
    // SCTP_GET_ASSOC_STATS
    ASCTP_LOG4("get sctp_priv_assoc_stats by getsockopt SCTP_GET_ASSOC_STATS\n");

    ataya_asoc->sent_cnt_removable = asoc->sent_cnt_removable;
    ataya_asoc->subscribe = asoc->subscribe;

    //  __u64 abandoned_unsent[SCTP_PR_INDEX(MAX) + 1];
    //  __u64 abandoned_sent[SCTP_PR_INDEX(MAX) + 1];
    // SCTP_PR_ASSOC_STATUS
    //      policy: SCTP_PR_SCTP_ALL
    ASCTP_LOG4("get abandoned_unsent & abandoned_sent by SCTP_PR_ASSOC_STATUS\n");
}

static int aioctl_dump_sctp_one(struct sctp_endpoint *ep, struct sctp_transport *t,
    void *p)
{
    struct sctp_association *asoc = t->asoc;
    struct sock *sk =  t->asoc->base.sk;
    struct inet_sock *inet = inet_sk(sk);
    struct dump_sctp_sess *dump = (struct dump_sctp_sess *) p;
    struct sctp_sock *sp = NULL;
    int err = 0;

    ASCTP_LOG4("In sctp_dump_one():\n");

    sctp_association_hold(asoc);
    // sctp_endpoint_hold(ep); /* We hold the association */
    sctp_transport_hold(t);
    lock_sock(sk);
    if (sk != asoc->base.sk) {
        release_sock(sk);
        sk = asoc->base.sk;
        inet = inet_sk(sk);
        lock_sock(sk);
    }

    if (asoc->base.dead) {
        ASCTP_LOG0("Aosc: %p is in dead state\n", asoc);
        err = -1;
        goto out;
    }

    ASCTP_LOG4("Family: %d Port-S: %d D: %d\n",
        sk->sk_family, inet->inet_sport, inet->inet_dport);
    ASCTP_LOG4("AsocID: %#x\n", asoc->assoc_id);
    ASCTP_LOG4("MyVtag: %#x PeerVTag: %#x\n", asoc->c.my_vtag, asoc->c.peer_vtag);

    sk = ep->base.sk;
	if (!sctp_sstate(sk, ESTABLISHED)) {
        ASCTP_LOG0("sk: %p state is not SCTP_SS_ESTABLISHED\n", sk);
        err = -1;
        goto out;
    }

    // Add dump entry into the list
    asctp_dentry_add(dump->local_ip,
        dump->peer_ip, dump->local_port,
        dump->peer_port, asoc->assoc_id,
        asoc, t);

    sp = sctp_sk(sk);
    ASCTP_LOG4("sk: %p ep: %p t: %p asoc: %p sp: %p\n",
        sk, ep, t, asoc, sp);
    ASCTP_LOG4("sctp_sock -> type: %#x sctp_hmac_alg: %s ep: %p\n",
        sp->type, sp->sctp_hmac_alg?sp->sctp_hmac_alg:"NULL", sp->ep);

#ifdef ATAYA_SUPPORT_VER_5_15_0_134
    aioctl_dump_sctp_asoc(asoc, ep->hashent, &dump->asoc);
#else
    aioctl_dump_sctp_asoc(asoc, &dump->asoc);
#endif

out:
    release_sock(sk);
    sctp_transport_put(t);
    // sctp_endpoint_put(ep);
    sctp_association_put(asoc);
    return err;
}

static int ataya_transport_lookup_process(sctp_callback_t cb, struct net *net,
	const union sctp_addr *laddr, const union sctp_addr *paddr, void *p)
{
	struct sctp_transport *transport;
	struct sctp_endpoint *ep;
	int err = -ENOENT;

	rcu_read_lock();
	transport = sctp_addrs_lookup_transport(net, laddr, paddr, 0, 0);
	if (!transport) {
        ASCTP_LOG0("Failed to find the transport\n");
		rcu_read_unlock();
		return err;
	}
	ep = transport->asoc->ep;
	if (!sctp_endpoint_hold(ep)) { /* asoc can be peeled off */
        ASCTP_LOG0("Failed to hold the endpoint\n");
		sctp_transport_put(transport);
		rcu_read_unlock();
		return err;
	}
	rcu_read_unlock();

	err = cb(ep, transport, p);
	sctp_endpoint_put(ep);
	sctp_transport_put(transport);
	return err;
}

int ataya_ioctl_dump(struct dump_sctp_sess *dump) 
{
    struct net *net = current->nsproxy->net_ns;
    union sctp_addr laddr, paddr;
    int ret;

    if (net)
        ASCTP_LOG4("Current: net_ns: %p\n", net);

    memset(&laddr, 0, sizeof(laddr));
    laddr.v4.sin_addr.s_addr = htonl(dump->local_ip);
    laddr.v4.sin_port = htons(dump->local_port);
    laddr.v4.sin_family = AF_INET;
    ASCTP_LOG4("Laddr: %#x-%#x\n", laddr.v4.sin_addr.s_addr, laddr.v4.sin_port);

    memset(&paddr, 0, sizeof(paddr));
    paddr.v4.sin_addr.s_addr = htonl(dump->peer_ip);
    paddr.v4.sin_port = htons(dump->peer_port);
    paddr.v4.sin_family = AF_INET;
    ASCTP_LOG4("Paddr: %#x-%#x\n", paddr.v4.sin_addr.s_addr, paddr.v4.sin_port);

    ret = ataya_transport_lookup_process(aioctl_dump_sctp_one,
        net,
        &laddr,
        &paddr,
        (void *)dump);
    if (ret < 0) {
        ASCTP_LOG0("Failed to dump in lookup process: %d\n", ret);
        dump->status = 1;
    }

    return ret;
}

static void ataya_cookie_copy(struct sctp_cookie *sc,
    struct ataya_cookie *ac)
{
    sc->my_vtag = ac->my_vtag;
    sc->peer_vtag = ac->peer_vtag;
    sc->my_ttag = ac->my_ttag;
    sc->peer_ttag = ac->peer_ttag;
    sc->expiration = ac->expiration;
    sc->sinit_num_ostreams = ac->sinit_num_ostreams;
    sc->sinit_max_instreams = ac->sinit_max_instreams;
    sc->initial_tsn = ac->initial_tsn;
    memcpy(&sc->peer_addr, &ac->peer_addr, sizeof(sc->peer_addr));
    sc->my_port = ac->my_port;
    sc->prsctp_capable = ac->prsctp_capable;
    sc->padding = ac->padding;
    sc->adaptation_ind = ac->adaptation_ind;
    memcpy(&sc->auth_random, &ac->auth_random, 36);
    memcpy(&sc->auth_hmacs, &ac->auth_hmacs, 10);
    memcpy(&sc->auth_chunks, &ac->auth_chunks, 20);
    sc->raw_addr_list_len = ac->raw_addr_list_len;
}

// Ref: sctp_association_init()
static struct sctp_association *ataya_association_init(struct sctp_association *asoc,
    struct sctp_endpoint *ep, struct sock *sk, struct restore_sctp_sess *rest,
    enum sctp_scope scope, gfp_t gfp)
{
    struct sctp_sock *sp;
    struct sctp_paramhdr *p;
    int i;

    sp = sctp_sk((struct sock *)sk);

    asoc->ep = (struct sctp_endpoint *)ep;
    asoc->base.sk = (struct sock *)sk;
    asoc->base.net = sock_net(sk);

    sctp_endpoint_hold(asoc->ep);
    sock_hold(asoc->base.sk);

    asoc->base.type = SCTP_EP_TYPE_ASSOCIATION;

    refcount_set(&asoc->base.refcnt, 1);

    // We don't need to restore it from dump because of bind_addr's
    // IP may differ
    sctp_bind_addr_init(&asoc->base.bind_addr, ep->base.bind_addr.port);

    asoc->state = SCTP_STATE_CLOSED;
    asoc->cookie_life = rest->asoc.cookie_life;
    asoc->user_frag = rest->asoc.user_frag;

    asoc->max_retrans = rest->asoc.max_retrans;
    asoc->pf_retrans  = rest->asoc.pf_retrans;
    asoc->ps_retrans  = rest->asoc.ps_retrans;
    asoc->pf_expose   = rest->asoc.pf_expose;

    asoc->rto_initial = rest->asoc.rto_initial;
    asoc->rto_max = rest->asoc.rto_max;
    asoc->rto_min = rest->asoc.rto_min;

    asoc->hbinterval = rest->asoc.hbinterval;
    asoc->probe_interval = rest->asoc.probe_interval;

    asoc->encap_port = rest->asoc.encap_port;

    asoc->pathmaxrxt = rest->asoc.pathmaxrxt;

    asoc->flowlabel = rest->asoc.flowlabel;
    asoc->dscp = rest->asoc.dscp;

    asoc->sackdelay = rest->asoc.sackdelay;
    asoc->sackfreq = rest->asoc.sackfreq;

    asoc->param_flags = rest->asoc.param_flags;

    asoc->max_burst = rest->asoc.max_burst;
    asoc->subscribe = rest->asoc.subscribe;

    asoc->timeouts[SCTP_EVENT_TIMEOUT_T1_COOKIE] = asoc->rto_initial;
    asoc->timeouts[SCTP_EVENT_TIMEOUT_T1_INIT] = asoc->rto_initial;
    asoc->timeouts[SCTP_EVENT_TIMEOUT_T2_SHUTDOWN] = asoc->rto_initial;

    asoc->timeouts[SCTP_EVENT_TIMEOUT_T5_SHUTDOWN_GUARD]
        = 5 * asoc->rto_max;

    asoc->timeouts[SCTP_EVENT_TIMEOUT_SACK] = asoc->sackdelay;
    asoc->timeouts[SCTP_EVENT_TIMEOUT_AUTOCLOSE] = sp->autoclose * HZ;

    /* Initializes the timers */
    for (i = SCTP_EVENT_TIMEOUT_NONE; i < SCTP_NUM_TIMEOUT_TYPES; ++i)
        timer_setup(&asoc->timers[i], sctp_timer_events[i], 0);

    asoc->c.sinit_max_instreams = rest->asoc.c.sinit_max_instreams;
    asoc->c.sinit_num_ostreams  = rest->asoc.c.sinit_num_ostreams;
    asoc->max_init_attempts = rest->asoc.max_init_attempts;

    asoc->max_init_timeo = rest->asoc.max_init_timeo;

    asoc->rwnd = rest->asoc.rwnd;
    asoc->a_rwnd = rest->asoc.a_rwnd;

    asoc->peer.rwnd = rest->asoc.peer.rwnd;

    atomic_set(&asoc->rmem_alloc, 0);

    init_waitqueue_head(&asoc->wait);

    asoc->c.my_vtag = rest->asoc.c.my_vtag;
    asoc->c.my_port = ep->base.bind_addr.port;

    asoc->c.initial_tsn = rest->asoc.c.initial_tsn;

    asoc->next_tsn = rest->asoc.next_tsn;

    asoc->ctsn_ack_point = rest->asoc.ctsn_ack_point;
    asoc->adv_peer_ack_point = rest->asoc.adv_peer_ack_point;
    asoc->highest_sacked = rest->asoc.highest_sacked;
    asoc->last_cwr_tsn = rest->asoc.last_cwr_tsn;

    asoc->addip_serial = rest->asoc.addip_serial;
    asoc->strreset_outseq = rest->asoc.strreset_outseq;

    INIT_LIST_HEAD(&asoc->addip_chunk_list);
    INIT_LIST_HEAD(&asoc->asconf_ack_list);

    INIT_LIST_HEAD(&asoc->peer.transport_addr_list);

    asoc->peer.sack_needed = rest->asoc.peer.sack_needed;
    asoc->peer.sack_generation = rest->asoc.peer.sack_generation;

    sctp_inq_init(&asoc->base.inqueue);
    sctp_inq_set_th_handler(&asoc->base.inqueue, sctp_assoc_bh_rcv);

    sctp_outq_init(asoc, &asoc->outqueue);

    sctp_ulpq_init(&asoc->ulpq, asoc);
    // Note: ulpq's pd_mode is set to 0 (default) while dump, and don't
    // need to set. But, we may set it later.

    if (sctp_stream_init(&asoc->stream, asoc->c.sinit_num_ostreams, 0, gfp)) {
        ASCTP_LOG1("Failed to call sctp_stream_init for asoc\n");
        goto stream_free;
    }

    asoc->pathmtu = rest->asoc.pathmtu;
    sctp_assoc_update_frag_point(asoc);
    // Note: we don't need to restore asoc->frag_point for now, but
    // do it if required

    asoc->peer.ipv4_address = 1;
    if (asoc->base.sk->sk_family == PF_INET6)
        asoc->peer.ipv6_address = 1;
    INIT_LIST_HEAD(&asoc->asocs);

    asoc->default_stream = rest->asoc.default_stream;
    asoc->default_ppid = rest->asoc.default_ppid;
    asoc->default_flags = rest->asoc.default_flags;
    asoc->default_context = rest->asoc.default_context;
    asoc->default_timetolive = rest->asoc.default_timetolive;
    asoc->default_rcv_context = rest->asoc.default_rcv_context;

    INIT_LIST_HEAD(&asoc->endpoint_shared_keys);
    if (sctp_auth_asoc_copy_shkeys(ep, asoc, gfp)) {
        ASCTP_LOG1("Failed to call sctp_auth_asoc_copy_shkeys for asoc\n");
        goto stream_free;
    }

    // We don't need to restore becaue by default disable and
    // confirmed by dump process
    asoc->active_key_id = ep->active_key_id;
    asoc->strreset_enable = ep->strreset_enable;

    // We don't need to restore because auth was disabled,
    // but do it if needed
    if (ep->auth_hmacs_list)
        memcpy(asoc->c.auth_hmacs, ep->auth_hmacs_list,
            ntohs(ep->auth_hmacs_list->param_hdr.length));
    if (ep->auth_chunk_list)
        memcpy(asoc->c.auth_chunks, ep->auth_chunk_list,
            ntohs(ep->auth_chunk_list->param_hdr.length));

    // Restore
    p = (struct sctp_paramhdr *)asoc->c.auth_random;
    p->type = SCTP_PARAM_RANDOM;
    p->length = htons(sizeof(*p) + SCTP_AUTH_RANDOM_LENGTH);
    memcpy(p+1, rest->asoc.c.auth_random, SCTP_AUTH_RANDOM_LENGTH);
    return asoc;
stream_free:
    sctp_stream_free(&asoc->stream);
fail_init:
    sock_put(asoc->base.sk);
    sctp_endpoint_put(asoc->ep);
    return NULL;
}

// Ref: sctp_association_new()
static struct sctp_association *ataya_association_new(struct sctp_endpoint *ep,
    struct sock *sk, struct restore_sctp_sess *rest)
{
    struct sctp_association *asoc;

    asoc = kzalloc(sizeof(*asoc), GFP_KERNEL);
    if (!asoc) {
        ASCTP_LOG1("Failed to allocate memory for association\n");
        goto fail;
    }

    if (!ataya_association_init(asoc, ep, sk, rest,
        SCTP_SCOPE_PRIVATE, GFP_KERNEL)) {
        ASCTP_LOG1("Failed to init association\n");
        goto fail_init;
    }

    SCTP_DBG_OBJCNT_INC(assoc);

    return asoc;
fail_init:
    kfree(asoc);
fail:
    return NULL;
}

// Ref: sctp_unpack_cookie
static struct sctp_association *ataya_unpack_cookie(struct sctp_endpoint *ep,
    struct sock *sk, struct restore_sctp_sess *rest)
{
    struct sctp_association *asoc;
    union sctp_addr new;
    int ret;

    asoc = ataya_association_new(ep, sk, rest);
    if (!asoc) {
        ASCTP_LOG1("Association new is NULL\n");
        goto out;
    }

    asoc->peer.port = rest->asoc.peer.port;

    /* Populate the association from the cookie.  */
    ataya_cookie_copy(&asoc->c, &rest->asoc.c);

    if (sctp_assoc_set_bind_addr_from_cookie(asoc, &asoc->c,
        GFP_ATOMIC) < 0) {
        ASCTP_LOG1("Failed to bind addr from cookie NULL\n");
        goto fail;
    }

    /* Also, add the destination address. */
    memset(&new, 0, sizeof(new));
    memcpy(&new, &rest->asoc.base.bind_addr.entry.a, sizeof(new));
    // The dump and restore system ip may differ
    new.v4.sin_addr.s_addr = htonl(rest->local_ip);
    ret = sctp_add_bind_addr(&asoc->base.bind_addr, &new,
        sizeof(new), SCTP_ADDR_SRC,  GFP_ATOMIC);
    if (ret < 0) {
        ASCTP_LOG1("Failed to add the bind_addr\n");
    }

    asoc->next_tsn = rest->asoc.next_tsn;
    asoc->ctsn_ack_point = rest->asoc.ctsn_ack_point;
    asoc->addip_serial = rest->asoc.addip_serial;
    asoc->strreset_outseq = rest->asoc.strreset_outseq;
    asoc->adv_peer_ack_point = rest->asoc.adv_peer_ack_point;
    asoc->peer.prsctp_capable = rest->asoc.peer.prsctp_capable;
    asoc->peer.adaptation_ind = rest->asoc.peer.adaptation_ind;
    return asoc;
fail:
    kfree(asoc);
out:
    return NULL;
}

/* Allocate and initialize a new transport.  */
// Ref: sctp_transport_new
struct sctp_transport *ataya_transport_new(struct net *net,
    struct restore_sctp_sess *rest, gfp_t gfp)
{
    struct sctp_transport *transport;
    union sctp_addr addr;
    union ataya_addr *ipaddr;

    transport = kzalloc(sizeof(*transport), gfp);
    if (!transport) {
        ASCTP_LOG0("Failed to allocate memory\n");
        goto fail;
    }

    // memcpy(&addr, &rest->asoc.peer.primary_path.ipaddr, sizeof(addr));
    memset(&addr, 0, sizeof(addr));
    ipaddr = &rest->asoc.peer.primary_path.ipaddr;
    addr.v4.sin_family = ipaddr->v4.sin_family;
    addr.v4.sin_port = ipaddr->v4.sin_port;
    addr.v4.sin_addr.s_addr = ipaddr->v4.sin_addr.s_addr;
    dump_data_bytes((u8 *)&addr, sizeof(addr), "primary_path ipaddr");
    if (addr.v4.sin_family == 0) {
        ASCTP_LOG0("primary_path ipaddr sin_family is zero\n");
        goto fail_init;
    }
    if (!sctp_transport_init(net, transport, &addr, gfp)) {
        ASCTP_LOG0("Failed to init transport\n");
       goto fail_init;
    }

    // Restore the transport dumped values
    transport->rto = rest->asoc.peer.primary_path.rto;
    transport->param_flags = rest->asoc.peer.primary_path.param_flags;
    transport->pf_retrans = rest->asoc.peer.primary_path.pf_retrans;
    transport->hb_nonce = rest->asoc.peer.primary_path.hb_nonce;

    SCTP_DBG_OBJCNT_INC(transport);

    return transport;
fail_init:
    kfree(transport);
fail:
    return NULL;
}

// Add a transport
// Ref: sctp_assoc_add_peer
struct sctp_transport *ataya_assoc_add_peer(struct sctp_association *asoc,
    struct restore_sctp_sess *rest, gfp_t gfp)
{
    struct sctp_transport *t;
    struct sctp_sock *sp;

    sp = sctp_sk(asoc->base.sk);

    asoc->peer.port = rest->asoc.peer.port;
    t = ataya_transport_new(asoc->base.net, rest, gfp);
    if (!t) {
        ASCTP_LOG0("Failed to allocate a new transport\n");
        return NULL;
    }

    sctp_transport_set_owner(t, asoc);

    t->hbinterval = rest->asoc.peer.primary_path.hbinterval;
    t->probe_interval = rest->asoc.peer.primary_path.probe_interval;
    t->encap_port = rest->asoc.peer.primary_path.encap_port;
    t->pathmaxrxt = rest->asoc.peer.primary_path.pathmaxrxt;
    t->pf_retrans = rest->asoc.peer.primary_path.pf_retrans;
    t->ps_retrans = rest->asoc.peer.primary_path.ps_retrans;
    t->sackdelay = rest->asoc.peer.primary_path.sackdelay;
    t->sackfreq = rest->asoc.peer.primary_path.sackfreq;

    // TODO: if (addr->sa.sa_family == AF_INET6) {
    t->dscp = asoc->dscp;

    t->param_flags = asoc->param_flags;

    sctp_transport_route(t, NULL, sp);

    sctp_assoc_set_pmtu(asoc, asoc->pathmtu ?
        min_t(int, t->pathmtu, asoc->pathmtu) : t->pathmtu);

    t->pmtu_pending = 0;

    sctp_packet_init(&t->packet, t, asoc->base.bind_addr.port,
		asoc->peer.port);

    t->cwnd = rest->asoc.peer.primary_path.cwnd;

    t->ssthresh = rest->asoc.peer.primary_path.ssthresh;

    t->partial_bytes_acked = rest->asoc.peer.primary_path.partial_bytes_acked;
    t->flight_size = rest->asoc.peer.primary_path.flight_size;
    t->burst_limited = rest->asoc.peer.primary_path.burst_limited;

    t->rto = rest->asoc.peer.primary_path.rto;
    sctp_max_rto(asoc, t);

    t->state = rest->asoc.peer.primary_path.state;
    ASCTP_LOG4("transport state: %#x\n", t->state);

    /* Add this peer into the transport hashtable */
    if (sctp_hash_transport(t)) {
        sctp_transport_free(t);
        ASCTP_LOG0("Failed add hash table for transport\n");
        return NULL;
    }

    sctp_transport_pl_reset(t);

    /* Attach the remote transport to our asoc.  */
    list_add_tail_rcu(&t->transports, &asoc->peer.transport_addr_list);
    asoc->peer.transport_count++;

    // sctp_ulpevent_notify_peer_addr_change(peer, SCTP_ADDR_ADDED, 0);

    if (!asoc->peer.primary_path) {
        sctp_assoc_set_primary(asoc, t);
        asoc->peer.retran_path = t;
    }

    if (asoc->peer.active_path == asoc->peer.retran_path &&
        t->state != SCTP_UNCONFIRMED) {
        asoc->peer.retran_path = t;
    }

    return t;
}

int ataya_process_init(struct sctp_association *asoc,
    struct restore_sctp_sess *rest, gfp_t gfp)
{
    struct sctp_transport *t;

    asoc->encap_port = rest->asoc.encap_port;

    // Add transport
    t = ataya_assoc_add_peer(asoc, rest, gfp);
    if (!t) {
        ASCTP_LOG1("Failed to create a transport\n");
        return 1;
    }

    /* Process the initialization parameters.  */
    // TODO: sctp_walk_params(param, peer_init, init_hdr.params) {

    asoc->peer.auth_capable = rest->asoc.peer.auth_capable;
    asoc->peer.addip_disabled_mask = rest->asoc.peer.addip_disabled_mask;
    asoc->peer.asconf_capable = rest->asoc.peer.asconf_capable;

    asoc->peer.i.init_tag = rest->asoc.peer.i.init_tag;
    asoc->peer.i.a_rwnd = rest->asoc.peer.i.a_rwnd;
    asoc->peer.i.num_outbound_streams =
        rest->asoc.peer.i.num_outbound_streams;
    asoc->peer.i.num_inbound_streams =
         rest->asoc.peer.i.num_inbound_streams;
    asoc->peer.i.initial_tsn =
         rest->asoc.peer.i.initial_tsn;

    asoc->strreset_inseq = rest->asoc.strreset_inseq;

    asoc->c.sinit_num_ostreams = rest->asoc.c.sinit_num_ostreams;
    asoc->c.sinit_max_instreams = rest->asoc.c.sinit_max_instreams;

    asoc->c.peer_vtag = rest->asoc.c.peer_vtag;
    asoc->peer.rwnd = rest->asoc.peer.rwnd;

    // We will restore only one transport
    t->ssthresh = rest->asoc.peer.primary_path.ssthresh;

    if (!sctp_tsnmap_init(&asoc->peer.tsn_map, SCTP_TSN_MAP_INITIAL,
                asoc->peer.i.initial_tsn, gfp)) {
        ASCTP_LOG1("Failed to init the tsnmap\n");
        goto clean_up; 
    }
    // Restore it from dumped
    asoc->peer.tsn_map.base_tsn = rest->asoc.peer.tsn_map.base_tsn;
    asoc->peer.tsn_map.cumulative_tsn_ack_point = rest->asoc.peer.tsn_map.cumulative_tsn_ack_point;
    asoc->peer.tsn_map.max_tsn_seen = rest->asoc.peer.tsn_map.max_tsn_seen;
    asoc->peer.tsn_map.num_dup_tsns = rest->asoc.peer.tsn_map.num_dup_tsns;

    if (sctp_stream_init(&asoc->stream, asoc->c.sinit_num_ostreams,
        asoc->c.sinit_max_instreams, gfp)) {
        ASCTP_LOG1("Failed to init the stream\n");
        goto clean_up_stream;
    }

    asoc->frag_point = rest->asoc.frag_point;

    if (sctp_assoc_set_id(asoc, gfp)) {
        ASCTP_LOG1("Failed to set the asoc id\n");
        goto clean_up_stream;
    }
    ASCTP_LOG4("Restore asoc.id: %d dumped asoc.id: %d\n",
        asoc->assoc_id, rest->asoc.assoc_id);

    asoc->peer.addip_serial = rest->asoc.peer.addip_serial;
    return 0;
clean_up_stream:
    // TODO:
clean_up:
    // TODO:
    return 1;
}

// Ref:
// static void sctp_cmd_new_state(struct sctp_cmd_seq *cmds,
//                    struct sctp_association *asoc,
//                    enum sctp_state state)
static void ataya_asoc_new_state(struct sctp_association *asoc,
    enum sctp_state state)
{
    struct sock *sk = asoc->base.sk;

    asoc->state = state;

    // We are in the state of connect(), skip

    // Reset the timeout
    asoc->timeouts[SCTP_EVENT_TIMEOUT_T1_INIT] =
        asoc->rto_initial;
    asoc->timeouts[SCTP_EVENT_TIMEOUT_T1_COOKIE] =
        asoc->rto_initial;

    if (sctp_state(asoc, ESTABLISHED)) {
        if (asoc->peer.cookie) {
            // kfree(asoc->peer.cookie);
            ASCTP_LOG0("TODO: Cookie is non-null and free\n");
        }
        asoc->peer.cookie = NULL;
    }

    if (sctp_state(asoc, ESTABLISHED) ||
        sctp_state(asoc, CLOSED) ||
        sctp_state(asoc, SHUTDOWN_RECEIVED)) {
        /* Wake up any processes waiting in the asoc's wait queue in
         * sctp_wait_for_connect() or sctp_wait_for_sndbuf().
         */
        if (waitqueue_active(&asoc->wait))
            wake_up_interruptible(&asoc->wait);

        /* Wake up any processes waiting in the sk's sleep queue of
         * a TCP-style or UDP-style peeled-off socket in
         * sctp_wait_for_accept() or sctp_wait_for_packet().
         * For a UDP-style socket, the waiters are woken up by the
         * notifications.
         */
        if (!sctp_style(sk, UDP))
            sk->sk_state_change(sk);
    }

    // We are not in the state of SHUTDOWN_PENDING, skip
}

int ataya_ioctl_restore(struct socket *socket, struct restore_sctp_sess *rest) 
{
    struct sctp_sock *sp;
    struct sctp_endpoint *ep;
    struct sctp_association *asoc;
    struct sctp_transport *t;
#ifdef ATAYA_RESTORE_SSN_DEF
     struct sctp_stream_in *in;
    struct sctp_stream_out *out;
    int i, ret;
#else
    int ret;
#endif

    ASCTP_LOG4("Start restore for ip: %#x port: %#x\n",
        rest->local_ip, rest->local_port);

    if (!socket) {
        ASCTP_LOG1("Listener socket is NULL\n");
        goto out;
    }

    if (!socket->sk) {
        ASCTP_LOG1("Listener socket->sk is NULL\n");
        goto out;
    }

    sp = sctp_sk(socket->sk);
    ep = sp->ep;

    ASCTP_LOG4("socket: %p sk: %p sp: %p ep: %p\n",
        socket, socket->sk, sp, ep);
    
    // Ref: sctp_sf_do_5_1D_ce
    // Major top level function call flow
    // 1) sctp_unpack_cookie
    // 2) sctp_process_init
    // 3) sctp_auth_asoc_init_active_key (Not applicable)
    // 4) sctp_auth_chunk_verify (Not aplicable)
    // 5) sctp_make_cookie_ack (Implicit restore, not applicable)
    // 6) sctp_ulpevent_make_assoc_change (Not applicable)
    // 7) sctp_ulpevent_make_authkey (Not applicable)
    asoc = ataya_unpack_cookie(ep, socket->sk, rest);
    if (!asoc) {
        ASCTP_LOG0("Failed to unpack cookie\n");
        goto out;
    }

    ret = ataya_process_init(asoc, rest, GFP_ATOMIC);
    if (ret) {
        ASCTP_LOG0("Ataya process init failed\n");
        goto fail_asoc_init;
    }

    asoc->peer.auth_capable = rest->asoc.peer.auth_capable;
    if (asoc->peer.auth_capable) {
        ASCTP_LOG0("TODO: Auth for asoc\n");
        asoc->peer.auth_capable = 0;
    }

    asoc->peer.adaptation_ind = rest->asoc.peer.adaptation_ind;
    if (asoc->peer.adaptation_ind) {
        ASCTP_LOG0("TODO: Adaptation indication\n");
        asoc->peer.adaptation_ind = 0;
    }
    
#ifdef ATAYA_RESTORE_SSN_DEF
    // Init the stream's SSN and other info
    for (i = 0; i < 2; i++) {
        in = SCTP_SI(&asoc->stream, i);
        if (in) {
            in->mid = rest->asoc.stream.in[i].mid;
            in->mid_uo = rest->asoc.stream.in[i].mid_uo;
            in->fsn = rest->asoc.stream.in[i].fsn;
            in->fsn_uo = rest->asoc.stream.in[i].fsn_uo;
            in->pd_mode = rest->asoc.stream.in[i].pd_mode;
            in->pd_mode_uo = rest->asoc.stream.in[i].pd_mode_uo;
            ASCTP_LOG4("IN stream: %u ssn: %#x\n", i, in->ssn);
        }
    }
    for (i = 0; i < 2; i++) {
        out = SCTP_SO(&asoc->stream, i);
        if (out) {
            out->mid = rest->asoc.stream.out[i].mid;
            out->mid_uo = rest->asoc.stream.out[i].mid_uo;
            ASCTP_LOG4("OUT stream: %u ssn: %#x\n", i, out[i].ssn);
        }
    }
#endif

    // sctp_side_effects()
    // SCTP_CMD_NEW_ASOC
    sctp_endpoint_add_asoc(ep, asoc);
    // SCTP_CMD_NEW_STATE
    ataya_asoc_new_state(asoc, SCTP_STATE_ESTABLISHED);
    SCTP_INC_STATS(asoc->base.net, SCTP_MIB_CURRESTAB);
    SCTP_INC_STATS(asoc->base.net, SCTP_MIB_PASSIVEESTABS);

    // SCTP_CMD_HB_TIMERS_START
    list_for_each_entry(t, &asoc->peer.transport_addr_list, transports) {
        ASCTP_LOG4("transport state: %#x\n", t->state);
        // Reset the timer of transport like in sctp_assoc_update()
        sctp_transport_reset(t);
        sctp_transport_reset_hb_timer(t);
    }

    ASCTP_LOG4("Asoc max_retrans: %#x overall_error_count: %#x\n",
        asoc->max_retrans, asoc->overall_error_count);
    ASCTP_LOG4("End of restore for ip: %#x port: %#x\n",
        rest->local_ip, rest->local_port);
    return 0;
fail_asoc_init:
    //TODO: Cleanup association
    ASCTP_LOG0("Failed to restore asoc for ip: %#x port: %#x\n",
        rest->local_ip, rest->local_port);
    if (asoc)
        kfree(asoc);
out:
    return -1;
}

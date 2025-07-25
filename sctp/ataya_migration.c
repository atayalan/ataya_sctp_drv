// SPDX-License-Identifier: GPL-2.0-or-later

#include <linux/version.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/socket.h>
#include <linux/list.h>
#include <net/sctp/sctp.h>
#include <linux/spinlock.h>

#include "ataya_log.h"
#include "ataya_ioctl.h"
#include "ataya_util.h"

struct proc_dir_entry *proc_ataya_sctp = NULL;
struct proc_dir_entry *proc_listn = NULL;
struct proc_dir_entry *proc_est = NULL;
struct proc_dir_entry *proc_dump_sk = NULL;
struct proc_dir_entry *proc_restore_sk = NULL;
struct proc_dir_entry *proc_ioctl_sim = NULL;
struct proc_dir_entry *proc_released = NULL;
struct proc_dir_entry *proc_dbglvl = NULL;

int ataya_major = 0;
char ataya_chr[] = "atayactl";

// SCTP Session Dump
u32 dump_local_ip, dump_peer_ip;
u16 dump_local_port, dump_peer_port;
u32 rest_local_ip, rest_peer_ip;
u16 rest_local_port, rest_peer_port;

// SCTP Listener socket entry
typedef struct sctp_listener_entry {
    struct list_head list;
    struct socket *sock;
} sctp_lentry_t;

struct list_head ataya_sctp_listeners;
spinlock_t ataya_sctpl_l;

// ASCTP Dump entry
typedef struct asctp_dump_entry {
    struct list_head list;
    u32 local_ip;
    u32 peer_ip;
    u16 local_port;
    u16 peer_port;
    __s32 assoc_id;

    struct sock *sk;
    struct sctp_association *asoc;
    struct sctp_transport *t;
} asctp_dentry_t;

struct list_head ataya_sctp_dumps;
spinlock_t ataya_sctpd_l;

// By default, disabled ioctl simulation
u16 ioctl_sim = 0;
struct dump_sctp_sess *ioctl_dump_sctp = NULL;
struct restore_sctp_sess *ioctl_restore_sctp = NULL;

// Note: The dump entry lock will be held prior to call this function
struct asctp_dump_entry * asctp_dentry_get_by_associd(__s32 assoc_id)
{
    asctp_dentry_t *e = NULL, *sctp_d, *tmp;

    if (list_empty(&ataya_sctp_dumps)) {
        ASCTP_LOG0("There is no dump entry by asocid\n");
        goto out;
    }
	list_for_each_entry_safe(sctp_d, tmp, &ataya_sctp_dumps, list) {
        if (sctp_d->assoc_id == assoc_id) {
            e = sctp_d;
            break;
        }
    }
out:
    return e;
}

void asctp_dentry_remove_by_associd(__s32 assoc_id)
{
    asctp_dentry_t *sctp_d, *tmp;

    if (list_empty(&ataya_sctp_dumps)) {
        ASCTP_LOG0("There is no dump entry remove by asocid\n");
        return;
    }

    spin_lock(&ataya_sctpd_l);
	list_for_each_entry_safe(sctp_d, tmp, &ataya_sctp_dumps, list) {
        if (sctp_d->assoc_id == assoc_id) {
            ASCTP_LOG0("Removed asoc id: %d from dump list\n", assoc_id);
            list_del_init(&sctp_d->list);
            kfree(sctp_d);
            break;
        }
    }
    spin_unlock(&ataya_sctpd_l);
}

void asctp_dentry_remove_by_sk(struct sock *sk)
{
    asctp_dentry_t *sctp_d, *tmp;

    if (list_empty(&ataya_sctp_dumps)) {
        ASCTP_LOG0("There is no dump entry remove by sk: %p\n",
            sk);
        return;
    }

    spin_lock(&ataya_sctpd_l);
	list_for_each_entry_safe(sctp_d, tmp, &ataya_sctp_dumps, list) {
        if (sctp_d->sk == sk) {
            ASCTP_LOG0("Removed sk: %p from dump list\n", sctp_d->sk);
            list_del_init(&sctp_d->list);
            kfree(sctp_d);
            break;
        }
    }
    spin_unlock(&ataya_sctpd_l);
}

static void asctp_dentry_release_all(void)
{
    asctp_dentry_t *sctp_d, *tmp;

    ASCTP_LOG4("Remove all sctp dump list entries\n");

    if (list_empty(&ataya_sctp_dumps)) {
        ASCTP_LOG0("There is no dump entry exists\n");
        return;
    }

    spin_lock(&ataya_sctpd_l);
    list_for_each_entry_safe(sctp_d, tmp, &ataya_sctp_dumps, list) {
		list_del_init(&sctp_d->list);
        ASCTP_LOG0("Removed an entry asoc sk: %p id: %#x from dump list\n",
            sctp_d->sk, sctp_d->assoc_id);
		kfree(sctp_d);
	}
    spin_unlock(&ataya_sctpd_l);
}

static int asctp_dentry_count(void)
{
    asctp_dentry_t *sctp_d, *tmp;
    int cnt = 0;

    if (list_empty(&ataya_sctp_dumps)) {
        ASCTP_LOG0("There is no dump entry exists\n");
        return cnt;
    }

    spin_lock(&ataya_sctpd_l);
    list_for_each_entry_safe(sctp_d, tmp, &ataya_sctp_dumps, list) {
        cnt++;
	}
    spin_unlock(&ataya_sctpd_l);

    ASCTP_LOG4("Total dump entries: %d\n", cnt);

    return cnt;
}

void asctp_dentry_add(u32 lip, u32 pip, u16 lport, u16 pport,
    __s32 assoc_id, struct sctp_association *asoc,
    struct sctp_transport *t)
{
    asctp_dentry_t *sctp_d;

    sctp_d = kzalloc(sizeof(*sctp_d), GFP_KERNEL);
    if (!sctp_d) {
        ASCTP_LOG0("Failed to allocate memory\n");
        return;
    }

    sctp_d->local_ip = lip;
    sctp_d->peer_ip = pip;
    sctp_d->local_port = lport;
    sctp_d->peer_port = pport;
    sctp_d->assoc_id = assoc_id;
    sctp_d->sk = asoc->base.sk;
    sctp_d->asoc = asoc;
    sctp_d->t = t;
    INIT_LIST_HEAD(&sctp_d->list);

    spin_lock(&ataya_sctpd_l);
    list_add_tail(&sctp_d->list, &ataya_sctp_dumps);
    spin_unlock(&ataya_sctpd_l);
}

static int show_listn_info(struct seq_file *s)
{
    sctp_lentry_t *sctp_l, *tmp;
    
    seq_printf(s, "Listeners:\n");

    if (list_empty(&ataya_sctp_listeners)) {
        seq_printf(s, "There is no sctp listeners present\n");
        goto out;
    }
    spin_lock(&ataya_sctpl_l);
	list_for_each_entry_safe(sctp_l, tmp, &ataya_sctp_listeners, list) {
        struct socket *tsocket = sctp_l->sock;
        struct sctp_sock *sp = sctp_sk(tsocket->sk);
        seq_printf(s, "socket: %p sock: %p\n", sctp_l->sock, sctp_l->sock->sk);
        if (sctp_l->sock->file) {
           seq_printf(s, "file: %p\n", sctp_l->sock->file);
        }
        ASCTP_LOG4("---Listeners socket/sock---\n");
        ASCTP_LOG4("sock: %p sk: %p state: %d type: %u\n",
            tsocket, tsocket->sk, tsocket->state, tsocket->type);
        ASCTP_LOG4("---Listeners socket/sock/sctp_sock---\n");
        ASCTP_LOG4("type: %#x sctp_hmac_alg: %s ep: %p\n",
            sp->type, sp->sctp_hmac_alg?sp->sctp_hmac_alg:"NULL", sp->ep);
        // This endpoint's asocs list will have a no.of 4-way
        // handshake finished associations, later it will be dequeued
        // by applications accept() call
	}
    spin_unlock(&ataya_sctpl_l);
out:
    return 0;
}

static int listn_rd(struct seq_file *s, void *v) 
{
    struct net *net = current->nsproxy->net_ns;

    if (net)
        seq_printf(s, "Current: net_ns: %p\n", net);
    if (net && net->sctp.proc_net_sctp)
        seq_printf(s, "Current: proc_net_sctp %p\n", net->sctp.proc_net_sctp);

    show_listn_info(s);

    return 0;
}

static int listeners_read(struct inode *inode, struct file *file)
{
    return single_open(file, listn_rd, NULL);
}

static int show_est_info(struct seq_file *s)
{
    seq_printf(s, "Show Established sockets: \n");
    return 0;
}

static int est_rd(struct seq_file *s, void *v) 
{
    struct net *net = current->nsproxy->net_ns;

    if (net)
        seq_printf(s, "Current: dump_est - net_ns: %p\n", net);
    if (net && net->sctp.proc_net_sctp)
        seq_printf(s, "Current: dump_est - proc_net_sctp %p\n",
            net->sctp.proc_net_sctp);
    
    show_est_info(s);

    return 0;
}

static int est_read(struct inode *inode, struct file *file)
{
    return single_open(file, est_rd, NULL);
}

/* ------------------------------------------------------------------
 *                      Proc Dump
 * ------------------------------------------------------------------
 * */
static void dump_sctp_inq(struct sctp_inq *q) 
{
    ASCTP_LOG4("---Dump sctp_inq(%#lx) - q: %p BEGIN---\n",
        sizeof(*q), q);

    ASCTP_LOG4("TODO: struct list_head in_chunk_list\n");
    ASCTP_LOG4("in_progress: %p\n", q->in_progress);
    ASCTP_LOG4("TODO: struct work_struct immediate\n");

    ASCTP_LOG4("---Dump sctp_inq(%#lx) - q: %p END---\n",
        sizeof(*q), q);
}

static void dump_sctp_sockaddr_entry(struct sctp_sockaddr_entry *e)
{
    ASCTP_LOG4("---Dump sctp_sockaddr_entry(%#lx) - e: %p---\n",
        sizeof(*e), e);
    
    dump_data_bytes((u8 *) &e->a, sizeof(e->a), "sctp_addr");
    ASCTP_LOG0("state: %#x valid: %#x\n", e->state, e->valid);
}

static void dump_sctp_bind_addr(struct sctp_bind_addr *b) 
{
    struct sctp_sockaddr_entry *addr, *temp;

    ASCTP_LOG4("---Dump sctp_bind_addr(%#lx) - b: %p BEGIN---\n",
        sizeof(*b), b);

    ASCTP_LOG4("port: %#x\n", b->port);
    
    if (!list_empty(&b->address_list)) {
        ASCTP_LOG0("address_list is not empty\n");
        // address_list field will have no.of struct sctp_sockaddr_entry
        list_for_each_entry_safe(addr, temp, &b->address_list, list) {
            dump_sctp_sockaddr_entry(addr);
        }
    } else {
        ASCTP_LOG0("address_list is empty\n");
    }

    ASCTP_LOG4("---Dump sctp_bind_addr(%#lx) - b: %p END---\n",
        sizeof(*b), b);
}

static void dump_sctp_ep_common(struct sctp_ep_common *base)
{
    //  struct sctp_ep_common base;
    ASCTP_LOG4("---Dump sctp_ep_common(%#lx): base: %p BEGIN---\n",
        sizeof(*base), base);
#ifdef ATAYA_SUPPORT_VER_5_15_0_134
    ASCTP_LOG4("type: %d dead: %u\n", base->type, base->dead);
#else
    ASCTP_LOG4("hashent: %d type: %d dead: %u\n",
        base->hashent, base->type, base->dead);
#endif
    ASCTP_LOG4("refcnt: %u\n", refcount_read(&base->refcnt));
    ASCTP_LOG4("sk: %p net: %p\n", base->sk, base->net);
    
    dump_sctp_inq(&base->inqueue);

    dump_sctp_bind_addr(&base->bind_addr);

    ASCTP_LOG4("---Dump sctp_ep_common(%#lx): base: %p END---\n",
        sizeof(*base), base);
}

static void dump_sctp_ep(struct sctp_endpoint *ep)
{
    struct sctp_association *asoc, *tmp;
    int count = 0;

    ASCTP_LOG4("---Dump sctp_endpoint(%#lx) - ep: %p BEGIN---\n",
        sizeof(*ep), ep);
#ifdef ATAYA_SUPPORT_VER_5_15_0_134
    ASCTP_LOG4("hashent: %d\n", ep->hashent);
#endif

    dump_sctp_ep_common(&ep->base);
    
    // struct list_head asocs;
    /* This is really a list of struct sctp_association entries. */
    if (!list_empty(&ep->asocs)) {
        ASCTP_LOG4("asocs: %p list is not empty\n", &ep->asocs);
        list_for_each_entry_safe(asoc, tmp, &ep->asocs, asocs) {
            ASCTP_LOG4("ep->asocs: entry asoc: %p\n", asoc);
            count++;
        }
        ASCTP_LOG4("asocs: %p entry count: %d\n", &ep->asocs, count);
    } else {
        ASCTP_LOG4("asocs: %p list is empty\n", &ep->asocs);
    }
    
    // __u8 secret_key[SCTP_SECRET_SIZE];
    dump_data_bytes(ep->secret_key, sizeof(ep->secret_key), "secret_key");

    ASCTP_LOG4("digest: %p sndbuf_policy: %#x rcvbuf_policy: %#x\n", ep->digest,
        ep->sndbuf_policy, ep->rcvbuf_policy);

    if (ep->digest) {
       dump_data_bytes(ep->digest, SCTP_SIGNATURE_SIZE, "ep->digest");
    }

    ASCTP_LOG4("auth_hmacs: %p auth_hmacs_list: %p auth_chunk_list: %p endpoint_shared_keys: %d\n",
        ep->auth_hmacs, ep->auth_hmacs_list, ep->auth_chunk_list,
        list_empty(&ep->endpoint_shared_keys));
    ASCTP_LOG4("active_key_id: %#x ecn_enable: %#x auth_enable: %#x\n", ep->active_key_id,
        ep->ecn_enable, ep->auth_enable);
    ASCTP_LOG4("intl_enable: %#x prsctp_enable: %#x asconf_enable: %#x\n", ep->intl_enable,
        ep->prsctp_enable, ep->asconf_enable);
    ASCTP_LOG4("reconf_enable: %#x strreset_enable: %#x secid: %#x peer_secid: %#x\n",
        ep->reconf_enable, ep->strreset_enable, ep->secid, ep->peer_secid);

    // TODO: struct rcu_head rcu;

    ASCTP_LOG4("---Dump sctp_endpoint(%#lx) - ep: %p END---\n",
        sizeof(*ep), ep);
}

static void dump_sctp_transport(struct sctp_transport *t)
{
    ASCTP_LOG4("---Dump sctp_transport(%#lx) - t: %p BEGIN---\n", sizeof(*t),
        t);

    /* A list of transports or an entry, but i am not sure */
    // struct list_head transports;
    if (!list_empty(&t->transports)) {
        ASCTP_LOG4("transports: %p is not empty\n", &t->transports);
        // Don't iterate the transport without know about it
    } else {
        ASCTP_LOG4("transports: %p is empty\n", &t->transports);
    }

    ASCTP_LOG4("refcnt: %u\n", refcount_read(&t->refcnt));

    // struct rhlist_head node;

    ASCTP_LOG4("rto_pending: %#x hb_sent: %#x pmtu_pending: %#x dst_pending_confirm: %#x\n",
        t->rto_pending, t->hb_sent, t->pmtu_pending, t->dst_pending_confirm);
    ASCTP_LOG4("sack_generation: %#x dst_cookie: %#x\n",
        t->sack_generation, t->dst_cookie);

    // struct flowi fl;
    dump_data_bytes((u8 *) &t->fl, sizeof(t->fl), "fl");

    // union sctp_addr ipaddr
    dump_data_bytes((u8 *) &t->ipaddr, sizeof(t->ipaddr), "ipaddr");

    // TODO:
    // struct sctp_af *af_specific
    // struct sctp_association *asoc;

    ASCTP_LOG4("af_specific: %p asoc: %p\n", 
        t->af_specific, t->asoc);
    ASCTP_LOG4("rto: %#lx rtt: %#x rttvar: %#x srtt: %#x\n", 
        t->rto, t->rtt, t->rttvar, t->srtt);
    ASCTP_LOG4("cwnd: %#x ssthresh: %#x partial_bytes_acked: %#x flight_size: %#x\n", 
        t->cwnd, t->ssthresh, t->partial_bytes_acked, t->flight_size);
    ASCTP_LOG4("burst_limited: %#x hbinterval: %#lx probe_interval: %#lx sackdelay: %#lx\n", 
        t->burst_limited, t->hbinterval, t->probe_interval, t->sackdelay);
    
    // TODO:
    // struct dst_entry *dst;
    if (t->dst) {
        dump_data_bytes((u8 *) t->dst, sizeof(struct dst_entry), "dst");
    } else {
        ASCTP_LOG4("dst: is empty\n");
    }

    // union sctp_addr saddr
    dump_data_bytes((u8 *) &t->saddr, sizeof(t->saddr), "saddr");

    ASCTP_LOG4("sackfreq: %#x last_time_heard: %#llx last_time_sent: %#lx last_time_ecne_reduced: %#lx\n", 
        t->sackfreq, t->last_time_heard, t->last_time_sent, t->last_time_ecne_reduced);
    ASCTP_LOG4("encap_port: %#x pathmaxrxt: %#x flowlabel: %#x dscp: %#x\n", 
        t->encap_port, t->pathmaxrxt, t->flowlabel, t->dscp);
    // Note:  __be16 encap_port
    ASCTP_LOG4("pf_retrans: %#x ps_retrans: %#x pathmtu: %#x param_flags: %#x\n", 
        t->pf_retrans, t->ps_retrans, t->pathmtu, t->param_flags);
    ASCTP_LOG4("init_sent_count: %#x state: %#x error_count: %#x param_flags: %#x\n", 
        t->init_sent_count, t->state, t->error_count, t->param_flags);

    // TODO:  Timers
    // struct timer_list T3_rtx_timer
    // struct timer_list hb_timer
    // struct timer_list proto_unreach_timer
    // struct timer_list reconf_timer
    // struct timer_list probe_timer
    // struct list_head transmitted
    // struct sctp_packet packet
    // struct list_head send_ready;

    // cacc
    ASCTP_LOG4("next_tsn_at_change: %#x changeover_active: %#x cycling_changeover: %#x cacc_saw_newack: %#x\n", 
        t->cacc.next_tsn_at_change, t->cacc.changeover_active, 
        t->cacc.cycling_changeover, t->cacc.cacc_saw_newack);
    // pl
    ASCTP_LOG4("last_rtx_chunks: %#x pmtu: %#x probe_size: %#x probe_high: %#x\n", 
        t->pl.last_rtx_chunks, t->pl.pmtu, 
        t->pl.probe_size, t->pl.probe_high);
    ASCTP_LOG4("probe_count: %#x raise_count: %#x state: %#x\n", 
        t->pl.probe_count, t->pl.raise_count, 
        t->pl.state);

    ASCTP_LOG4("hb_nonce: %#llx\n", t->hb_nonce);

    // struct rcu_head rcu
    ASCTP_LOG4("---Dump sctp_transport(%#lx) - t: %p END---\n", sizeof(*t),
        t);
}

static void dump_sctp_cookie(struct sctp_cookie *c)
{
    ASCTP_LOG4("---Dump sctp_cookie (Bytes: %#lx) c: %p BEGIN---\n",
        sizeof(*c),  c);

    ASCTP_LOG4("my_vtag: %#x peer_vtag: %#x my_ttag: %#x peer_ttag: %#x\n",
        c->my_vtag, c->peer_vtag, c->my_ttag, c->peer_ttag);
    ASCTP_LOG4("expiration: %#llx sinit_num_ostreams: %#x sinit_max_instreams: %#x\n",
        c->expiration, c->sinit_num_ostreams, c->sinit_max_instreams);
    ASCTP_LOG4("initial_tsn: %#x my_port: %#x prsctp_capable: %#x padding: %#x\n",
        c->initial_tsn, c->my_port, c->prsctp_capable, c->padding);
    
    // union sctp_addr peer_addr;
    dump_data_bytes((u8 *) &c->peer_addr, sizeof(c->peer_addr), "peer_addr");

    ASCTP_LOG4("adaptation_ind: %#x raw_addr_list_len: %#x\n",
        c->adaptation_ind, c->raw_addr_list_len);

    // __u8 auth_random[sizeof(struct sctp_paramhdr) + SCTP_AUTH_RANDOM_LENGTH];
    dump_data_bytes((u8 *) &c->auth_random, sizeof(c->auth_random), "auth_random");

    // __u8 auth_hmacs[SCTP_AUTH_NUM_HMACS * sizeof(__u16) + 2];
    dump_data_bytes((u8 *) &c->auth_hmacs, sizeof(c->auth_hmacs), "auth_hmacs");

    // __u8 auth_chunks[sizeof(struct sctp_paramhdr) + SCTP_AUTH_MAX_CHUNKS];
    dump_data_bytes((u8 *) &c->auth_chunks, sizeof(c->auth_chunks), "auth_chunks");

    // struct sctp_init_chunk peer_init[];
    if (c->raw_addr_list_len) {
        dump_data_bytes((u8 *) &c->peer_init, sizeof(struct sctp_init_chunk), "peer_init[0]");
    } else {
        ASCTP_LOG4("No peer_init\n");
    }
    
    ASCTP_LOG4("---Dump sctp_cookie (Bytes: %#lx) c: %p END---\n",
        sizeof(*c),  c);
}

static void dump_sctp_tsnmap(struct sctp_tsnmap *tsn)
{
    ASCTP_LOG4("---Dump sctp_tsnmap BEGIN---\n");
    
    ASCTP_LOG4("tsn_map: %p cumulative_tsn_ack_point: %#x max_tsn_seen: %#x\n",
        tsn->tsn_map, tsn->cumulative_tsn_ack_point, tsn->max_tsn_seen);
    ASCTP_LOG4("len: %#x pending_data: %#x num_dup_tsns: %#x\n",
        tsn->len, tsn->pending_data, tsn->num_dup_tsns);
    if (tsn->num_dup_tsns) {
        //  __be32 dup_tsns[SCTP_MAX_DUP_TSNS];
        ASCTP_LOG4("TODO: dup_tsns[SCTP_MAX_DUP_TSNS]\n");
    }

    ASCTP_LOG4("---Dump sctp_tsnmap END---\n");
}

static void dump_sctp_inithdr_host(struct sctp_inithdr_host *i)
{
    ASCTP_LOG4("---Dump sctp_inithdr_host BEGIN---\n");
    
    ASCTP_LOG4("init_tag: %#x a_rwnd: %#x num_outbound_streams: %#x\n",
        i->init_tag, i->a_rwnd, i->num_outbound_streams);
    ASCTP_LOG4("num_inbound_streams: %#x initial_tsn: %#x\n",
        i->num_inbound_streams, i->initial_tsn);

    ASCTP_LOG4("---Dump sctp_inithdr_host END---\n");
}

static void dump_asoc_peer(struct sctp_association *asoc)
{
    struct sctp_transport *transport;
	struct list_head *pos, *temp;

    ASCTP_LOG4("---Dump sctp_association.peer BEGIN---\n");

    // struct list_head transport_addr_list;
    if (!list_empty(&asoc->peer.transport_addr_list)) { 
        list_for_each_safe(pos, temp, &asoc->peer.transport_addr_list) {
            transport = list_entry(pos, struct sctp_transport, transports);
            dump_sctp_transport(transport);
	    }
    } else {
        ASCTP_LOG4("transport_addr_list is empty\n");
    }

    ASCTP_LOG4("rwnd: %#x transport_count: %#x port: %#x\n", asoc->peer.rwnd,
        asoc->peer.transport_count, asoc->peer.port);
    ASCTP_LOG4("primary_path: %p\n", asoc->peer.primary_path);
    
    // TODO: union sctp_addr primary_addr;
    dump_data_bytes((u8 *) &asoc->peer.primary_addr,
        sizeof(asoc->peer.primary_addr), "primary_addr");

    ASCTP_LOG4("active_path: %p\n", asoc->peer.active_path);
    ASCTP_LOG4("retran_path: %p\n", asoc->peer.retran_path);
    ASCTP_LOG4("last_sent_to: %p\n", asoc->peer.last_sent_to);
    ASCTP_LOG4("last_data_from: %p\n", asoc->peer.last_data_from);
    
    // struct sctp_tsnmap tsn_map
    dump_sctp_tsnmap(&asoc->peer.tsn_map);

    ASCTP_LOG4("addip_disabled_mask: %d\n", asoc->peer.addip_disabled_mask);
   
    // Capabilities
    ASCTP_LOG4("ecn_capable: %u\n", asoc->peer.ecn_capable);
    ASCTP_LOG4("ipv4_address: %u\n", asoc->peer.ipv4_address);
    ASCTP_LOG4("ipv6_address: %u\n", asoc->peer.ipv6_address);
    ASCTP_LOG4("hostname_address: %u\n", asoc->peer.hostname_address);
    ASCTP_LOG4("asconf_capable: %u\n", asoc->peer.asconf_capable);
    ASCTP_LOG4("prsctp_capable: %u\n", asoc->peer.prsctp_capable);
    ASCTP_LOG4("reconf_capable: %u\n", asoc->peer.reconf_capable);
    ASCTP_LOG4("intl_capable: %u\n", asoc->peer.intl_capable);
    ASCTP_LOG4("auth_capable: %u\n", asoc->peer.auth_capable);
    ASCTP_LOG4("sack_needed: %u\n", asoc->peer.sack_needed);
    ASCTP_LOG4("sack_generation: %u\n", asoc->peer.sack_generation);
    ASCTP_LOG4("zero_window_announced: %u\n", asoc->peer.zero_window_announced);
    
    ASCTP_LOG4("sack_cnt: %#x adaptation_ind: %#x\n", asoc->peer.sack_cnt,
        asoc->peer.adaptation_ind);
    
    // struct sctp_inithdr_host i;
    dump_sctp_inithdr_host(&asoc->peer.i);

    ASCTP_LOG4("cookie: %p cookie_len: %d addip_serial: %#x\n", asoc->peer.cookie,
        asoc->peer.cookie_len, asoc->peer.addip_serial);

    // SCTP-AUTH:
    ASCTP_LOG4("peer_random: %p peer_chunks: %p peer_hmacs: %p\n",
        asoc->peer.peer_random, asoc->peer.peer_chunks, asoc->peer.peer_hmacs);
    // Note: The above SCTP-AUTH specific parameters is not set in my case

    ASCTP_LOG4("---Dump sctp_association.peer END---\n");
}

static void dump_sctp_stream(struct sctp_stream *st)
{
    ASCTP_LOG4("---Dump sctp_stream BEGIN---\n");

    ASCTP_LOG4("outcnt: %#x incnt: %#x out_curr: %p\n",
        st->outcnt, st->incnt, st->out_curr);
    ASCTP_LOG4("si: %p\n", st->si);

    // TODO: union of schedulers
    ASCTP_LOG4("TODO: union of schedulers\n");

    ASCTP_LOG4("---Dump sctp_stream END---\n");
}

static void dump_sctp_outq(struct sctp_outq *q)
{
    ASCTP_LOG4("---Dump sctp_outq BEGIN---\n");

    // TODO: struct list_head out_chunk_list;

    ASCTP_LOG4("asoc: %p sched: %p out_qlen: %#x error: %#x\n",
        q->asoc, q->sched, q->out_qlen, q->error);

    // TODO:
    // struct list_head control_chunk_list;
    // struct list_head sacked;
    // struct list_head retransmit
    // struct list_head abandoned;

    ASCTP_LOG4("outstanding_bytes: %#x fast_rtx: %u cork: %u\n",
        q->outstanding_bytes, q->fast_rtx, q->cork);

    ASCTP_LOG4("---Dump sctp_outq END---\n");
}

static void dump_sctp_ulpq(struct sctp_ulpq *q)
{
    ASCTP_LOG4("---Dump sctp_ulpq BEGIN---\n");

    ASCTP_LOG4("pd_mode: %u asoc: %p\n",
        q->pd_mode, q->asoc);

    // TODO:
    // struct sk_buff_head reasm;
    // struct sk_buff_head reasm_uo;
    // struct sk_buff_head lobby;

    ASCTP_LOG4("---Dump sctp_ulpq END---\n");
}

static void dump_sctp_asoc(struct sctp_association *asoc)
{
    // Reference: sctp_association_init()
    ASCTP_LOG4("---Dump sctp_association (Bytes: %#lx) asoc: %p BEGIN---\n",
        sizeof(*asoc),  asoc);

    dump_sctp_ep_common(&asoc->base);

    // struct list_head asocs;
    if (!list_empty(&asoc->asocs)) {
        ASCTP_LOG4("asocs is Non-Empty asocs: %p\n",
            &asoc->asocs);
    } else {
        ASCTP_LOG4("asocs is Empty\n");
    }

    // sctp_assoc_t assoc_id;
    ASCTP_LOG4("assoc_id: %d\n", asoc->assoc_id);

    // struct sctp_endpoint *ep;
    ASCTP_LOG4("ep: %p\n", asoc->ep);
    dump_sctp_ep(asoc->ep);

    // struct sctp_cookie c;
    dump_sctp_cookie(&asoc->c);

    /* This is all information about our peer.  */
    dump_asoc_peer(asoc);

    ASCTP_LOG4("state: %d overall_error_count: %d cookie_life: %#llx\n", asoc->state,
        asoc->overall_error_count, asoc->cookie_life);
    ASCTP_LOG4("rto_initial: %#lx rto_max: %#lx rto_min: %#lx\n", asoc->rto_initial,
        asoc->rto_max, asoc->rto_min);
    ASCTP_LOG4("max_burst: %#x max_retrans: %#x pf_retrans: %#x\n", asoc->max_burst,
        asoc->max_retrans, asoc->pf_retrans);
    ASCTP_LOG4("ps_retrans: %#x max_init_attempts: %#x init_retries: %#x\n", asoc->ps_retrans,
        asoc->max_init_attempts, asoc->init_retries);
    ASCTP_LOG4("max_init_timeo: %#lx hbinterval: %#lx probe_interval: %#lx\n",
        asoc->max_init_timeo, asoc->hbinterval, asoc->probe_interval);
    ASCTP_LOG4("encap_port: %#x pathmaxrxt: %#x flowlabel: %#x\n",
        asoc->encap_port, asoc->pathmaxrxt, asoc->flowlabel);
    ASCTP_LOG4("dscp: %#x pmtu_pending: %#x pathmtu: %#x\n",
        asoc->dscp, asoc->pmtu_pending, asoc->pathmtu);
    ASCTP_LOG4("param_flags: %#x sackfreq: %#x sackdelay: %#lx\n",
        asoc->param_flags, asoc->sackfreq, asoc->sackdelay);

    // TODO:
    //      unsigned long timeouts[SCTP_NUM_TIMEOUT_TYPES];
    //      struct timer_list timers[SCTP_NUM_TIMEOUT_TYPES];
    ASCTP_LOG4("TODO: timeouts[SCTP_NUM_TIMEOUT_TYPES]\n");

    ASCTP_LOG4("shutdown_last_sent_to: %p init_last_sent_to: %p\n",
        asoc->shutdown_last_sent_to, asoc->init_last_sent_to);
    ASCTP_LOG4("shutdown_retries: %#x next_tsn: %#x ctsn_ack_point: %#x\n",
        asoc->shutdown_retries, asoc->next_tsn, asoc->ctsn_ack_point);
    ASCTP_LOG4("adv_peer_ack_point: %#x highest_sacked: %#x fast_recovery_exit: %#x\n",
        asoc->adv_peer_ack_point, asoc->highest_sacked, asoc->fast_recovery_exit);
    ASCTP_LOG4("fast_recovery: %#x unack_data: %#x rtx_data_chunks: %#x\n",
        asoc->fast_recovery, asoc->unack_data, asoc->rtx_data_chunks);
    ASCTP_LOG4("rwnd: %#x a_rwnd: %#x rwnd_over: %#x rwnd_press: %#x\n",
        asoc->rwnd, asoc->a_rwnd, asoc->rwnd_over, asoc->rwnd_press);
    ASCTP_LOG4("sndbuf_used: %#x frag_point: %#x user_frag: %#x\n",
        asoc->sndbuf_used, asoc->frag_point, asoc->user_frag);
    ASCTP_LOG4("rmem_alloc: %#x \n", atomic_read(&asoc->rmem_alloc));

    // TODO: wait_queue_head_t wait

    ASCTP_LOG4("init_err_counter: %#x init_cycle: %#x\n",
        asoc->init_err_counter, asoc->init_cycle);
    ASCTP_LOG4("default_stream: %#x default_flags: %#x default_ppid: %#x\n",
        asoc->default_stream, asoc->default_flags, asoc->default_ppid);
    ASCTP_LOG4("default_context: %#x default_timetolive: %#x default_rcv_context: %#x\n",
        asoc->default_context, asoc->default_timetolive, asoc->default_rcv_context);
    
    // struct sctp_stream stream;
    dump_sctp_stream(&asoc->stream);

    // struct sctp_outq outqueue;
    dump_sctp_outq(&asoc->outqueue);

    // struct sctp_ulpq ulpq;
    dump_sctp_ulpq(&asoc->ulpq);

    ASCTP_LOG4("last_ecne_tsn: %#x last_cwr_tsn: %#x numduptsns: %#x\n",
        asoc->last_ecne_tsn, asoc->last_cwr_tsn, asoc->numduptsns);

    // Support
    ASCTP_LOG4("addip_last_asconf: %p addip_serial: %#x src_out_of_asoc_ok: %#x\n",
        asoc->addip_last_asconf, asoc->addip_serial, asoc->src_out_of_asoc_ok);

    // TODO:
    //       struct list_head asconf_ack_list;
    //       struct list_head addip_chunk_list;
    ASCTP_LOG4("asconf_ack_list: ?empty: %d\n", list_empty(&asoc->asconf_ack_list));
    ASCTP_LOG4("addip_chunk_list: ?empty: %d\n", list_empty(&asoc->addip_chunk_list));

    ASCTP_LOG4("asconf_addr_del_pending: %p new_transport: %p\n",
        asoc->asconf_addr_del_pending, asoc->new_transport);

    // TODO:
    //     struct list_head endpoint_shared_keys
    ASCTP_LOG4("endpoint_shared_keys: ?empty: %d\n", list_empty(&asoc->endpoint_shared_keys));

    ASCTP_LOG4("asoc_shared_key: %p shkey: %p\n",
        asoc->asoc_shared_key, asoc->shkey);
    ASCTP_LOG4("default_hmac_id: %#x active_key_id: %#x need_ecne: %#x\n",
        asoc->default_hmac_id, asoc->active_key_id, asoc->need_ecne);
    ASCTP_LOG4("temp: %#x pf_expose: %#x force_delay: %#x\n",
        asoc->temp, asoc->pf_expose, asoc->force_delay);
    ASCTP_LOG4("strreset_enable: %#x strreset_outstanding: %#x strreset_outseq: %#x\n",
        asoc->strreset_enable, asoc->strreset_outstanding, asoc->strreset_outseq);
    ASCTP_LOG4("strreset_inseq: %#x strreset_result[0]: %#x strreset_result[1]: %#x\n",
        asoc->strreset_inseq, asoc->strreset_result[0], asoc->strreset_result[1]);
    ASCTP_LOG4("strreset_chunk: %p sent_cnt_removable: %#x subscribe: %#x\n",
        asoc->strreset_chunk, asoc->sent_cnt_removable, asoc->subscribe);

    // struct sctp_priv_assoc_stats stats;
    // SCTP_GET_ASSOC_STATS
    ASCTP_LOG4("TODO: struct sctp_priv_assoc_stats stats by getsockopt SCTP_GET_ASSOC_STATS\n");

    // TODO:
    //  __u64 abandoned_unsent[SCTP_PR_INDEX(MAX) + 1];
    //  __u64 abandoned_sent[SCTP_PR_INDEX(MAX) + 1];
    //  struct rcu_head rcu;
    ASCTP_LOG4("TODO: abandoned_unsent & abandoned_sent by sctp_getsockopt_pr_assocstatus\n");

    ASCTP_LOG4("---Dump sctp_association (Bytes: %#lx) asoc: %p END---\n",
        sizeof(*asoc),  asoc);
}

static int sctp_dump_one(struct sctp_endpoint *ep, struct sctp_transport *t, void *p)
{
    struct sctp_association *asoc = t->asoc;
    struct sock *sk =  t->asoc->base.sk;
    struct inet_sock *inet = inet_sk(sk);
    struct seq_file *s = (struct seq_file *) p;
    struct sctp_sock *sp = NULL;

    seq_printf(s, "In sctp_dump_one():\n");

    lock_sock(sk);
    if (sk != asoc->base.sk) {
        release_sock(sk);
        sk = asoc->base.sk;
        inet = inet_sk(sk);
        lock_sock(sk);
    }
    seq_printf(s, "Family: %d Port-S: %d D: %d\n",
        sk->sk_family, inet->inet_sport, inet->inet_dport);
    seq_printf(s, "AsocID: %#x\n", asoc->assoc_id);
    seq_printf(s, "MyVtag: %#x PeerVTag: %#x\n", asoc->c.my_vtag, asoc->c.peer_vtag);

    sk = ep->base.sk;
	if (!sctp_sstate(sk, ESTABLISHED)) {
        seq_printf(s, "sk: %p state is not SCTP_SS_ESTABLISHED\n", sk);
        ASCTP_LOG0("sk: %p state is not SCTP_SS_ESTABLISHED\n", sk);
        goto out;
    } else {
        ASCTP_LOG0("sk: %p state is in SCTP_SS_ESTABLISHED\n", sk);
    }

    sp = sctp_sk(sk);
    ASCTP_LOG4("sk: %p ep: %p t: %p asoc: %p sp: %p\n",
        sk, ep, t, asoc, sp);
    ASCTP_LOG4("sctp_sock -> type: %#x sctp_hmac_alg: %s ep: %p\n",
        sp->type, sp->sctp_hmac_alg?sp->sctp_hmac_alg:"NULL", sp->ep);
    
    // 1) Dump the given arguments
    // 1.1) Endpoint
    dump_sctp_ep(ep);
    // 1.2) Transport
    dump_sctp_transport(t);

    // 2) Dump the Association
    // Association
    dump_sctp_asoc(asoc);

out:
    release_sock(sk);
    return 0;
}

static int dump_sk_rd(struct seq_file *s, void *v) 
{
    struct net *net = current->nsproxy->net_ns;
    union sctp_addr laddr, paddr;

    if (net)
        seq_printf(s, "Current: dump_sk_rd - net_ns: %p\n", net);
    if (net && net->sctp.proc_net_sctp)
        seq_printf(s, "Current: dump_sk_rd - proc_net_sctp %p\n",
            net->sctp.proc_net_sctp);

    memset(&laddr, 0, sizeof(laddr));
    laddr.v4.sin_addr.s_addr = htonl(dump_local_ip);
    laddr.v4.sin_port = htons(dump_local_port);
    laddr.v4.sin_family = AF_INET;
    seq_printf(s, "Laddr: %#x-%#x\n", laddr.v4.sin_addr.s_addr, laddr.v4.sin_port);

    memset(&paddr, 0, sizeof(paddr));
    paddr.v4.sin_addr.s_addr = htonl(dump_peer_ip);
    paddr.v4.sin_port = htons(dump_peer_port);
    paddr.v4.sin_family = AF_INET;
    seq_printf(s, "Paddr: %#x-%#x\n", paddr.v4.sin_addr.s_addr, paddr.v4.sin_port);

    if (!ioctl_sim) {
        sctp_transport_lookup_process(sctp_dump_one,
            net,
            &laddr,
            &paddr,
            (void *)s);
        goto out;
    }
    // Don't init ioctl_dump_sctp
    if (ioctl_dump_sctp) {
        ioctl_dump_sctp->local_ip = dump_local_ip;
        ioctl_dump_sctp->local_port = dump_local_port;
        ioctl_dump_sctp->peer_ip = dump_peer_ip;
        ioctl_dump_sctp->peer_port = dump_peer_port;
        ataya_ioctl_dump(ioctl_dump_sctp);
    }
out:
    return 0;
}

// echo <LocalIP> <LocalPort> <RemoteIP> <RemotePort> 
//  - Input should be in host byte-order
// Ex:
//  echo 0x0a2a00db 38412 0xc0a80216 44900 > /proc/ataya_sctp/dump
static ssize_t dump_sk_write(struct file *filp, const char __user *buffer,
    size_t len, loff_t *dptr)
{
    char dump_buf[128];
    unsigned long buf_len = min(len, sizeof(dump_buf) - 1);

    if (copy_from_user(dump_buf, buffer, buf_len)) {
        ASCTP_LOG0("Failed to read buffer: %s\n",
            buffer);
        goto err;
    }    
    dump_buf[buf_len] = 0;

   if (sscanf(dump_buf, "%x %hu %x %hu", &dump_local_ip,
        &dump_local_port, &dump_peer_ip, &dump_peer_port) != 4) {
        ASCTP_LOG0("proc write of dump: %s is not valid\n",
            dump_buf);
        goto err;
    }
    ASCTP_LOG4("Local %#x:%#x - Peer: %#x:%#x\n",
        dump_local_ip, dump_local_port, dump_peer_ip,
        dump_peer_port);

    return strnlen(dump_buf, buf_len);
err:
    return -1;
}

// cat /proc/ataya_sctp/dump
// O/P: The neccessary information about given sctp session
static int dump_sk_read(struct inode *inode, struct file *file)
{
    return single_open(file, dump_sk_rd, NULL);
}

/* ------------------------------------------------------------------
 *                      Proc Restore
 * ------------------------------------------------------------------
 * */
static int rest_sk_read(struct seq_file *s, void *v) 
{
    struct net *net = current->nsproxy->net_ns;
    sctp_lentry_t *sctp_l;

    if (net)
        seq_printf(s, "Current: rest_sk_read - net_ns: %p\n", net);
    if (net && net->sctp.proc_net_sctp)
        seq_printf(s, "Current: rest_sk_read - proc_net_sctp %p\n",
            net->sctp.proc_net_sctp);

    if (ioctl_sim) {    
        spin_lock(&ataya_sctpl_l);
        if (list_empty(&ataya_sctp_listeners)) {
            seq_printf(s, "There is no sctp listeners present\n");
            spin_unlock(&ataya_sctpl_l);
            goto out;
        }
        // Get the first entry, and assumed only one listeners
        sctp_l = list_entry(&ataya_sctp_listeners,
            struct sctp_listener_entry, list);
        seq_printf(s, "Listeners sock: %p\n", sctp_l->sock);
        spin_unlock(&ataya_sctpl_l);
        if (ioctl_dump_sctp) {
            ioctl_restore_sctp->local_ip = ioctl_dump_sctp->local_ip;
            ioctl_restore_sctp->local_port = ioctl_dump_sctp->local_port;
            memcpy(&ioctl_restore_sctp->asoc,
                &ioctl_dump_sctp->asoc, sizeof(ioctl_restore_sctp->asoc));
            ataya_ioctl_restore(sctp_l->sock,
                ioctl_restore_sctp);
        }
    }
out:
    return 0;
}

static ssize_t restore_sk_write(struct file *filp, const char __user *buffer,
    size_t len, loff_t *dptr)
{
    char rest_buf[128];
    unsigned long buf_len = min(len, sizeof(rest_buf) - 1);

    if (copy_from_user(rest_buf, buffer, buf_len)) {
        ASCTP_LOG0("Failed to read buffer: %s\n",
            buffer);
        goto err;
    }    
    rest_buf[buf_len] = 0;

    if (sscanf(rest_buf, "%x %hu %x %hu", &rest_local_ip,
        &rest_local_port, &rest_peer_ip, &rest_peer_port) != 4) {
        ASCTP_LOG0("proc write of dump: %s is not valid\n",
            rest_buf);
        goto err;
    }
    ASCTP_LOG4("Local %#x:%#x - Peer: %#x:%#x\n",
        rest_local_ip, rest_local_port, rest_peer_ip,
        rest_peer_port);

    return strnlen(rest_buf, buf_len);
err:
    return -1;
}

static int restore_sk_read(struct inode *inode, struct file *file)
{
    return single_open(file, rest_sk_read, NULL);
}

/* ------------------------------------------------------------------
 *                      Proc ioctl Simulation
 * ------------------------------------------------------------------
 * */
static int ioctl_sim_rd(struct seq_file *s, void *v) 
{
    seq_printf(s, "ioctl_sim: %#x\n", ioctl_sim);
    return 0;
}

//  echo 0|1 > /proc/ataya_sctp/ioctl_sim
static ssize_t ioctl_sim_write(struct file *filp, const char __user *buffer,
    size_t len, loff_t *dptr)
{
    char ibuf[128];
    unsigned long buf_len = min(len, sizeof(ibuf) - 1);

    if (copy_from_user(ibuf, buffer, buf_len)) {
        ASCTP_LOG0("Failed to read buffer: %s\n",
            buffer);
        goto err;
    }    
    ibuf[buf_len] = 0;

   if (sscanf(ibuf, "%hu", &ioctl_sim) != 1) {
        ASCTP_LOG0("proc write of ioctl_sim: %s is not valid\n",
            ibuf);
        goto err;
    }

    return strnlen(ibuf, buf_len);
err:
    return -1;
}

// cat /proc/ataya_sctp/ioctl_sim
static int ioctl_sim_read(struct inode *inode, struct file *file)
{
    return single_open(file, ioctl_sim_rd, NULL);
}

/* ------------------------------------------------------------------
 *                      Proc Release Dump Entries
 * ------------------------------------------------------------------
 * */
static int released_res_rd(struct seq_file *s, void *v) 
{
    seq_printf(s, "Total Dump entries: %d\n",
        asctp_dentry_count());
    return 0;
}

//  echo 0|1 > /proc/ataya_sctp/released
static ssize_t released_res_write(struct file *filp, const char __user *buffer,
    size_t len, loff_t *dptr)
{
    char ibuf[128];
    unsigned long buf_len = min(len, sizeof(ibuf) - 1);

    if (copy_from_user(ibuf, buffer, buf_len)) {
        ASCTP_LOG0("Failed to read buffer: %s\n",
            buffer);
        goto err;
    }    
    ibuf[buf_len] = 0;

    asctp_dentry_release_all();
    
    return strnlen(ibuf, buf_len);
err:
    return -1;
}

// cat /proc/ataya_sctp/released
static int released_res_read(struct inode *inode, struct file *file)
{
    return single_open(file, released_res_rd, NULL);
}


/* ------------------------------------------------------------------
 *                      Proc Debug Level
 * ------------------------------------------------------------------
 * */
static int dbglvl_rd(struct seq_file *s, void *v)
{
    seq_printf(s, "Current debug level: %d\n",
        get_adbg_lvl());
    return 0;
}

//  echo 1|2|3|4|5 > /proc/ataya_sctp/released
static ssize_t dbglvl_write(struct file *filp, const char __user *buffer,
    size_t len, loff_t *dptr)
{
    char ibuf[128];
    unsigned long buf_len = min(len, sizeof(ibuf) - 1);
    int lvl = 1;

    if (copy_from_user(ibuf, buffer, buf_len)) {
        ASCTP_LOG0("Failed to read buffer: %s\n",
            buffer);
        goto err;
    }
    ibuf[buf_len] = 0;

     if (sscanf(ibuf, "%i", &lvl) != 1) {
        ASCTP_LOG0("proc write of dbglvl: %s is not valid\n",
            ibuf);
        goto err;
    }

    set_adbg_lvl(lvl);

    return strnlen(ibuf, buf_len);
err:
    return -1;
}

// cat /proc/ataya_sctp/dbglvl
static int dbglvl_read(struct inode *inode, struct file *file)
{
    return single_open(file, dbglvl_rd, NULL);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops listeners_ops = {
    .proc_open = listeners_read,
    .proc_read = seq_read,
    // .proc_write = seq_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations listeners_ops = {
    .owner      = THIS_MODULE,
    .open       = listeners_read,
    .read       = seq_read,
    // .write      = seq_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif


#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops est_ops = {
    .proc_open = est_read,
    .proc_read = seq_read,
    // .proc_write = seq_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations est_ops = {
    .owner      = THIS_MODULE,
    .open       = est_read,
    .read       = seq_read,
    // .write      = seq_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops dump_sk_ops = {
    .proc_open = dump_sk_read,
    .proc_read = seq_read,
    .proc_write = dump_sk_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations dump_sk_ops = {
    .owner      = THIS_MODULE,
    .open       = dump_sk_read,
    .read       = seq_read,
    .write      = dump_sk_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops restore_sk_ops = {
    .proc_open = restore_sk_read,
    .proc_read = seq_read,
    .proc_write = restore_sk_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations restore_sk_ops = {
    .owner      = THIS_MODULE,
    .open       = restore_sk_read,
    .read       = seq_read,
    .write      = restore_sk_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops ioctl_sim_ops = {
    .proc_open = ioctl_sim_read,
    .proc_read = seq_read,
    .proc_write = ioctl_sim_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations ioctl_sim_ops = {
    .owner      = THIS_MODULE,
    .open       = ioctl_sim_read,
    .read       = seq_read,
    .write      = ioctl_sim_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops released_res_ops = {
    .proc_open = released_res_read,
    .proc_read = seq_read,
    .proc_write = released_res_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations released_res_ops = {
    .owner      = THIS_MODULE,
    .open       = released_res_read,
    .read       = seq_read,
    .write      = released_res_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops dbglvl_ops = {
    .proc_open = dbglvl_read,
    .proc_read = seq_read,
    .proc_write = dbglvl_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
#else
static const struct file_operations dbglvl_ops = {
    .owner      = THIS_MODULE,
    .open       = dbglvl_read,
    .read       = seq_read,
    .write      = dbglvl_write,
    .llseek     = seq_lseek,
    .release    = single_release,
};
#endif

static int aproc_init(void)
{
    proc_ataya_sctp = proc_mkdir("ataya_sctp", NULL);
    if (!proc_ataya_sctp) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp\n");
        goto err;
    }

    proc_listn = proc_create("listeners", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &listeners_ops);
    if (!proc_listn) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/listeners\n");
        goto remove_ataya;
    }    

    proc_est = proc_create("established", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &est_ops);
    if (!proc_est) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/established\n");
        goto remove_listn;
    } 

    proc_dump_sk = proc_create("dump", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &dump_sk_ops);
    if (!proc_dump_sk) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/dump\n");
        goto remove_est;
    } 

    proc_restore_sk = proc_create("restore", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &restore_sk_ops);
    if (!proc_restore_sk) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/restore\n");
        goto remove_dump;
    }
    
    proc_ioctl_sim = proc_create("ioctl_sim", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &ioctl_sim_ops);
    if (!proc_ioctl_sim) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/ioctl_sim\n");
        goto remove_restore;
    } 

    proc_released = proc_create("released", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &released_res_ops);
    if (!proc_released) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/released\n");
        goto remove_ioctl;
    }

    proc_dbglvl = proc_create("dbglvl", (S_IFREG | S_IRUGO | S_IWUGO),
        proc_ataya_sctp, &dbglvl_ops);
    if (!proc_dbglvl) {
        ASCTP_LOG0("Failed to create /proc/ataya_sctp/dbglvl\n");
        goto remove_released;
    } 
    
    ASCTP_LOG0("Initialized ataya's proc\n"); 
    return 0;
remove_released:
    remove_proc_entry("released", proc_ataya_sctp);
    proc_released = NULL;
remove_ioctl:
    remove_proc_entry("ioctl_sim", proc_ataya_sctp);
    proc_ioctl_sim = NULL;
remove_restore:
    remove_proc_entry("restore", proc_ataya_sctp);
    proc_restore_sk = NULL;
remove_dump:
    remove_proc_entry("dump", proc_ataya_sctp);
    proc_dump_sk = NULL;
remove_est:
    remove_proc_entry("established", proc_ataya_sctp);
    proc_est = NULL;
remove_listn:
    remove_proc_entry("listeners", proc_ataya_sctp);
    proc_listn = NULL;
remove_ataya:
    remove_proc_entry("ataya_sctp", NULL);
    proc_ataya_sctp = NULL;
err:
    return -1;
}

static void aproc_exit(void)
{
    if (!proc_ataya_sctp) {
        return;
    }

    remove_proc_entry("dbglvl", proc_ataya_sctp);
    remove_proc_entry("released", proc_ataya_sctp);
    remove_proc_entry("ioctl_sim", proc_ataya_sctp);
    remove_proc_entry("restore", proc_ataya_sctp);
    remove_proc_entry("dump", proc_ataya_sctp);  
    remove_proc_entry("established", proc_ataya_sctp);
    remove_proc_entry("listeners", proc_ataya_sctp);
    remove_proc_entry("ataya_sctp", NULL);
    proc_ataya_sctp = NULL;
    proc_listn = NULL;
    proc_est = NULL;    
    proc_dump_sk = NULL;
    proc_restore_sk = NULL;
    proc_ioctl_sim = NULL;
    proc_released = NULL;
    proc_dbglvl = NULL;
}

/* ------------------------------------------------------------------
 *                      SCTP Restore
 * ------------------------------------------------------------------
 * */
void ataya_sctp_listener_add(struct socket *sock)
{
    sctp_lentry_t *sle;
    sctp_lentry_t *sctp_l, *tmp;

    ASCTP_LOG0("Add socket: %p sk: %p in listener list\n",
        sock, sock->sk);

    sle = kzalloc(sizeof(*sle), GFP_KERNEL);
    if (!sle) {
        ASCTP_LOG0("Failed to allocate memory\n");
        return;
    }

    sle->sock = sock;
    INIT_LIST_HEAD(&sle->list);

    spin_lock(&ataya_sctpl_l);
    // G1-3088: AMF don't have a proper error-recovery mechanism for SCTP sockets
    // and assumed only one socket listener per AMF, if multiple times requested
    // then remove existing listener sockets
    list_for_each_entry_safe(sctp_l, tmp, &ataya_sctp_listeners, list) {
        // remove NULL socket and sk
        if (!sctp_l->sock || !sctp_l->sock->sk) {
            ASCTP_LOG0("Implicit removal of NULL socket from listener list\n");
            list_del_init(&sctp_l->list);
            kfree(sctp_l);
            continue;
        }
        // check local ip and port the same as the new one
        if (sctp_l->sock->sk->sk_rcv_saddr == sock->sk->sk_rcv_saddr &&
            sctp_l->sock->sk->sk_num == sock->sk->sk_num) {
            ASCTP_LOG0("Implicit removal of socket: %p sk: %p from listener list\n",
                sctp_l->sock, sctp_l->sock->sk);
            list_del_init(&sctp_l->list);
            kfree(sctp_l);
        }
    }
    list_add_tail(&sle->list, &ataya_sctp_listeners);
    spin_unlock(&ataya_sctpl_l);
}

// ataya_sctp_listener_remove:
//      - This function will be called from sk_common_release() while processing
//      the sctp_close(). This is procedure common for Listener and Accept sockets.
//      - Note: we rely on sk->sk_prot->destroy(), here sk_prot is SCTP.
void ataya_sctp_listener_remove(struct sock *sk)
{
    sctp_lentry_t *sctp_l, *tmp;

    ASCTP_LOG0("Remove sk: %p from list\n", sk);

    // First, take a look at dump list
    asctp_dentry_remove_by_sk(sk);

    spin_lock(&ataya_sctpl_l);
    list_for_each_entry_safe(sctp_l, tmp, &ataya_sctp_listeners, list) {
        if (sctp_l->sock->sk == sk) {
            ASCTP_LOG0("Removed socket: %p sk: %p from listener list\n",
                sctp_l->sock, sctp_l->sock->sk);
            list_del_init(&sctp_l->list);
            kfree(sctp_l);
            break;
        }
	}
    spin_unlock(&ataya_sctpl_l);
}

static void sctp_listener_release_all(void)
{
    sctp_lentry_t *sctp_l, *tmp;

    ASCTP_LOG0("Remove all listener socks entry from list\n");
    
    spin_lock(&ataya_sctpl_l);
    list_for_each_entry_safe(sctp_l, tmp, &ataya_sctp_listeners, list) {
		list_del_init(&sctp_l->list);
		kfree(sctp_l);
	}
    spin_unlock(&ataya_sctpl_l);
}

/* ------------------------------------------------------------------
 *                      SCTP Dump
 * ------------------------------------------------------------------
 * */


/* ------------------------------------------------------------------
 *                    SCTP Controller Character Device
 * ------------------------------------------------------------------
 * */
static int ctrl_dump_sctp_sess(unsigned long ptr)
{
    struct dump_sctp_sess *dsctp_sess = NULL;
    int ret;

    dsctp_sess = (struct dump_sctp_sess *) kzalloc(sizeof(*dsctp_sess), GFP_KERNEL);
    if (!dsctp_sess) {
        ASCTP_LOG1("Failed to allocate memory for dump\n");
		return -EFAULT;
    }

    ret = copy_from_user((void *) dsctp_sess, (void *) ptr, sizeof(*dsctp_sess));
	if (ret) {
        ASCTP_LOG1("Failed to read from user buffer for dump\n");
		ret = -EFAULT;
        goto err;
    }

    ASCTP_LOG4("Dump Local: %#x:%#x Peer: %#x:%#x\n", dsctp_sess->local_ip,
        dsctp_sess->local_port, dsctp_sess->peer_ip, dsctp_sess->peer_port);

    dsctp_sess->status = 0;
    ataya_ioctl_dump(dsctp_sess);
    if (dsctp_sess->status) {
        ASCTP_LOG1("Failed to dump the sctp session\n");
    }

    ret = copy_to_user((void *) ptr, (void *)dsctp_sess, sizeof(*dsctp_sess));
	if (ret)  {
        ASCTP_LOG1("Failed to write to user buffer for dump\n");
		ret = -EFAULT;
        goto err;
    }
    ret = 0;
err:
    kfree(dsctp_sess);
    return ret;

}

static int ctrl_restore_sctp_sess(unsigned long ptr)
{
    struct restore_sctp_sess *rsctp_sess = NULL;
    sctp_lentry_t *sctp_l, *tmp;
    int ret;

    rsctp_sess = (struct restore_sctp_sess *) kzalloc(sizeof(*rsctp_sess), GFP_KERNEL);
    if (!rsctp_sess) {
        ASCTP_LOG1("Failed to allocate memory for restore\n");
		return -EFAULT;
    }

    ret = copy_from_user((void *)rsctp_sess, (void *) ptr, sizeof(*rsctp_sess));
	if (ret) {
        ASCTP_LOG1("Failed to read from user buffer for restore\n");
		ret = -EFAULT;
        goto err;
    }

    ASCTP_LOG4("Restore Local: %#x:%#x\n", rsctp_sess->local_ip,
        rsctp_sess->local_port);

    spin_lock(&ataya_sctpl_l);
    if (list_empty(&ataya_sctp_listeners)) {
        ASCTP_LOG0("There is no sctp listeners present to restore\n");
        spin_unlock(&ataya_sctpl_l);
        ret = -EFAULT;
        goto err;
    }

    // Traverse the list of listeners and find the one
    // which matches the local_ip and local_port
    list_for_each_entry_safe(sctp_l, tmp, &ataya_sctp_listeners, list) {
        // check if the listener sock is NULL or sk is NULL
        if (!sctp_l->sock || !sctp_l->sock->sk) {
            ASCTP_LOG0("Implicit removal of NULL socket from listener list\n");
            list_del_init(&sctp_l->list);
            kfree(sctp_l);
            continue;
        }

        ASCTP_LOG4("Listener sock: %p sk: %p\n", sctp_l->sock, sctp_l->sock->sk);
        ASCTP_LOG4("Listener Local: %#x:%#x\n",
            sctp_l->sock->sk->sk_rcv_saddr, sctp_l->sock->sk->sk_num);
        ASCTP_LOG4("Restore Local: %#x:%#x\n",
            rsctp_sess->local_ip, rsctp_sess->local_port);
        if (sctp_l->sock->sk->sk_rcv_saddr == htonl(rsctp_sess->local_ip) &&
            sctp_l->sock->sk->sk_num == rsctp_sess->local_port) {
            ASCTP_LOG4("Found the listener sock: %p sk: %p for restore\n",
                sctp_l->sock, sctp_l->sock->sk);
            break;
        }
    }

    ASCTP_LOG4("Listeners sock: %p\n", sctp_l->sock);
    spin_unlock(&ataya_sctpl_l);

    rsctp_sess->status = 0;
    ret = ataya_ioctl_restore(sctp_l->sock, rsctp_sess);
    if (ret) {
        ASCTP_LOG1("Failed to restore the sctp session\n");
        rsctp_sess->status = 1;
    }

    ret = copy_to_user((void *) ptr, (void *)rsctp_sess, sizeof(*rsctp_sess));
	if (ret)  {
        ASCTP_LOG1("Failed to write to user buffer for restore\n");
		ret = -EFAULT;
        goto err;
    }
    ret = 0;
err:
    kfree(rsctp_sess);
    return ret;
}

static int ctrl_dump_sctp_sndrcv(unsigned long ptr)
{
    struct dump_sctp_sndrcv *dsctp_sndrcv = NULL;
    struct sctp_association *asoc = NULL;
    struct sctp_stream_in *in;
    struct sctp_stream_out *out;
    int i;
    asctp_dentry_t *sctp_d;
    int ret;

    dsctp_sndrcv = (struct dump_sctp_sndrcv *) kzalloc(sizeof(*dsctp_sndrcv),
        GFP_KERNEL);
    if (!dsctp_sndrcv) {
        ASCTP_LOG1("Failed to allocate memory for sndrcv\n");
		return -EFAULT;
    }

    // Let assume the calling user space application memset as 0
    ret = copy_from_user((void *)dsctp_sndrcv, (void *) ptr, sizeof(*dsctp_sndrcv));
	if (ret) {
        ASCTP_LOG1("Failed to read from user buffer for sndrcv\n");
        ret = -EFAULT;
		goto err;
    }

    ASCTP_LOG4("Dump sndrcv Local: %#x:%#x Peer: %#x:%#x\n",
        dsctp_sndrcv->local_ip, dsctp_sndrcv->local_port,
        dsctp_sndrcv->peer_ip, dsctp_sndrcv->peer_port);

    spin_lock(&ataya_sctpd_l);
    sctp_d = asctp_dentry_get_by_associd(dsctp_sndrcv->assoc_id);
    if (!sctp_d) {
        // TODO: Find the asoc of given local and peer input
        ASCTP_LOG1("Failed to find the sctp dump entry for asoc id: %d\n",
            dsctp_sndrcv->assoc_id);
        ret = -EFAULT;
        goto err;
    }

    asoc = sctp_d->asoc;

    if (asoc->base.dead) {
        ASCTP_LOG0("Asoc: %p is in dead state\n", asoc);
        ret = -EFAULT;
        goto err;
    }

    // Dump the stream in & out for identifiers of 0 and 1
    for (i = 0; i < 2; i++) {
        in = SCTP_SI(&asoc->stream, i);
        if (in) {
            dsctp_sndrcv->in[i].mid = in->mid;
            dsctp_sndrcv->in[i].mid_uo = in->mid_uo;
            dsctp_sndrcv->in[i].fsn = in->fsn;
            dsctp_sndrcv->in[i].fsn_uo = in->fsn_uo;
            dsctp_sndrcv->in[i].pd_mode = in->pd_mode;
            dsctp_sndrcv->in[i].pd_mode_uo = in->pd_mode_uo;
            ASCTP_LOG4("IN stream: %u ssn: %#x\n", i, dsctp_sndrcv->in[i].ssn);
        }
    }
    for (i = 0; i < 2; i++) {
        out = SCTP_SO(&asoc->stream, i);
        if (out) {
            dsctp_sndrcv->out[i].mid = out->mid;
            dsctp_sndrcv->out[i].mid_uo = out->mid_uo;
            ASCTP_LOG4("OUT stream: %u ssn: %#x\n", i, dsctp_sndrcv->out[i].ssn);
        }
    }
    // Local
    dsctp_sndrcv->local.next_tsn = asoc->next_tsn;
    ASCTP_LOG4("Dump sndrcv Local: next_tsn: %#x\n",
        dsctp_sndrcv->local.next_tsn);
    // Peer
    dsctp_sndrcv->peer.base_tsn = asoc->peer.tsn_map.base_tsn;
    dsctp_sndrcv->peer.cumulative_tsn_ack_point = asoc->peer.tsn_map.cumulative_tsn_ack_point;
    dsctp_sndrcv->peer.max_tsn_seen = asoc->peer.tsn_map.max_tsn_seen;
    ASCTP_LOG4("Dump sndrcv peer: tsn: %#x:%#x:%#x\n",
        dsctp_sndrcv->peer.base_tsn, dsctp_sndrcv->peer.cumulative_tsn_ack_point,
        dsctp_sndrcv->peer.max_tsn_seen);
    // Mark the return status
    dsctp_sndrcv->status = 0;

    ret = copy_to_user((void *) ptr, (void *)dsctp_sndrcv, sizeof(*dsctp_sndrcv));
	if (ret)  {
        ASCTP_LOG1("Failed to write to user buffer for sndrcv\n");
        ret = -EFAULT;
		goto err;
    }
    ret = 0;
err:
    spin_unlock(&ataya_sctpd_l);
    kfree(dsctp_sndrcv);
    return ret;
}

static long ctrl_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    ASCTP_LOG4("cmd: %u\n", cmd);

    switch (cmd) {
    case ATAYA_DUMP_SCTP_SESS:
        ctrl_dump_sctp_sess(arg);
        break;
    case ATAYA_RESTORE_SCTP_SESS:
        ctrl_restore_sctp_sess(arg);
        break;
    case ATAYA_DUMP_SCTP_SNDRCV:
        ctrl_dump_sctp_sndrcv(arg);
        break;
    default:
        ASCTP_LOG0("Unknown cmd: %u\n", cmd);
    }

    return 0;
}

static int ctrl_release(struct inode *i __attribute__((unused)),
    struct file *f __attribute__((unused))) 
{
    return 0;
}

static const struct file_operations ctrl_fops = {
    .owner          = THIS_MODULE,
    .unlocked_ioctl = ctrl_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl   = ctrl_ioctl,
#endif
    .release        = ctrl_release,
};

int actrl_init(void)
{
    ioctl_dump_sctp = (struct dump_sctp_sess *) kzalloc(sizeof(struct dump_sctp_sess),
        GFP_KERNEL);
    if (!ioctl_dump_sctp) {
        ASCTP_LOG0("Failed to allocate ioctl dump sctp memory\n");
        goto err;
    }
    ioctl_restore_sctp = (struct restore_sctp_sess *) kzalloc(sizeof(struct restore_sctp_sess),
        GFP_KERNEL);
    if (!ioctl_restore_sctp) {
        ASCTP_LOG0("Failed to allocate ioctl restore sctp memory\n");
        goto free_dump;
    }

    ASCTP_LOG0("DumpSz: %ld RestoreSz: %ld AsocSz: %ld DumpSndRcvSz: %ld\n",
        sizeof(struct dump_sctp_sess), sizeof(struct restore_sctp_sess),
        sizeof(struct ataya_association), sizeof(struct dump_sctp_sndrcv));

    ataya_major = register_chrdev(0, ataya_chr, &ctrl_fops);
    if (ataya_major < 0) {
        ASCTP_LOG0("Failed to register the ataya control device\n");
        goto free_rest;
    }
    ASCTP_LOG0("Ataya controller initialized & char MAJOR: %d\n", ataya_major);
    return 0;
free_rest:
    kfree(ioctl_restore_sctp);
free_dump:
    kfree(ioctl_dump_sctp);
err:
    return -1;
}

void actrl_exit(void)
{
    if (ataya_major < 0)
        return;

    if (ioctl_dump_sctp)
        kfree(ioctl_dump_sctp);
    if (ioctl_restore_sctp)
        kfree(ioctl_restore_sctp);
    unregister_chrdev(ataya_major, ataya_chr);
}

/* Ataya SCTP Initialization */
int __init ataya_sctp_init(void)
{
    int ret;

    INIT_LIST_HEAD(&ataya_sctp_listeners);
    spin_lock_init(&ataya_sctpl_l);

    INIT_LIST_HEAD(&ataya_sctp_dumps);
    spin_lock_init(&ataya_sctpd_l);

    ret = aproc_init();
    if (ret) {
        ASCTP_LOG0("Failed to init ataya's proc\n");
        goto out;
    }

    ret = actrl_init();
    if (ret) {
        ASCTP_LOG0("Failed to init ataya control\n");
        goto err_ctrl; 
    }

    ASCTP_LOG0("Initialized ataya's SCTP\n");
    return 0;
err_ctrl:
    aproc_exit();
out:
    return ret;
}

void __exit ataya_sctp_exit(void)
{
    asctp_dentry_release_all();
    sctp_listener_release_all();
    actrl_exit();
    aproc_exit();
}
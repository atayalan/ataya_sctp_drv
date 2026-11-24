// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef __ATAYA_MIGRATION_H__
#define __ATAYA_MIGRATION_H__


void ataya_sctp_listener_add(struct socket *sock);
void ataya_sctp_listener_remove(struct sock *sk);

struct sctp_transport *ataya_addrs_lookup_transport(struct net *net,
    const union sctp_addr *laddr, const union sctp_addr *paddr);
int ataya_transport_lookup_process(sctp_callback_t cb, struct net *net,
    const union sctp_addr *laddr, const union sctp_addr *paddr, void *p);

int __init ataya_sctp_init(void);
void __exit ataya_sctp_exit(void);

#endif // __ATAYA_MIGRATION_H__ 
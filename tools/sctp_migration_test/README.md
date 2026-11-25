# SCTP migration verification tool

Standalone userspace tool used to validate the `ATAYA_DUMP_SCTP_SESS` /
`ATAYA_RESTORE_SCTP_SESS` ioctls (`sctp/ataya_ioctl.h`): it drives an SCTP
server/client pair and confirms a restarted server can recover an
in-flight association without the client re-establishing it.

`ataya_ioctl_user.h` is a userspace-safe mirror of `sctp/ataya_ioctl.h`.
Keep it in sync by hand if the kernel header's structs change.

## Build

```sh
gcc -O2 -Wall -static -o sctp_test sctp_test.c
```

Static linking lets the same binary run on any test VM without matching
glibc versions.

## Usage

```
sctp_test server <bind_ip> <port>
sctp_test client <server_ip> <port> <local_bind_port>
sctp_test dump <local_ip> <local_port> <peer_ip> <peer_port> <outfile>
sctp_test restore <local_ip> <local_port> <infile>
```

`dump`/`restore` need root (they `mknod`/open `/dev/atayactl`) and only
work while the Ataya SCTP module is loaded on that host.

## Verified failover sequence

Run `server` on one host and `client` on another (the client doesn't
need the Ataya module - only the server side does). Once the
association is ESTABLISHED and steady, migrate it like this, as one
back-to-back sequence on the server host:

```sh
OLD_PID=$(pgrep -f "sctp_test server")
iptables -I INPUT -s <client_ip> -j DROP
iptables -I OUTPUT -d <client_ip> -j DROP
./sctp_test dump <local_ip> <port> <client_ip> <client_local_port> dump.bin
kill -9 $OLD_PID
./sctp_test server <local_ip> <port> &            # blocks in accept()
./sctp_test restore <local_ip> <port> dump.bin
iptables -D INPUT -s <client_ip> -j DROP
iptables -D OUTPUT -d <client_ip> -j DROP
```

Two things matter for this to work cleanly:

- **Block the peer before dumping, unblock only after restoring.**
  Killing the old server's accepted socket still runs the kernel's
  normal close path; without `SO_LINGER{1,0}` (which this tool sets on
  the accepted socket) that sends a *lingering, retried* SHUTDOWN
  rather than a one-shot ABORT, and a late retry reaching the client
  after you've unblocked will tear down the "migrated" connection
  minutes later even though the restore itself succeeded.
- **Keep the dump-to-restore gap as small as possible (ideally
  sub-second, under one send interval on the client).** If any new
  data is exchanged between the dump snapshot and the restore, the
  restored association's expected incoming stream sequence goes stale
  relative to what the client keeps sending, and the new server's
  `recv()` stalls forever (chunks keep arriving at the SCTP layer -
  visible as a growing `RX_QUEUE` in `/proc/net/sctp/assocs` - but are
  never delivered to the application). Blocking the peer before the
  dump freezes both sides of the gap, so nothing new is exchanged
  until after the restore completes.

Done correctly, `accept()` on the new server process returns
immediately with the pre-established association (no handshake), and
the client never sees an error or needs to reconnect.

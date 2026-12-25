# iotgt command-line usage

One binary, `iotgt-nvme`. Build with `cargo build --release`; it lands
in `target/release/`. The build needs Rust 1.91 or later. Two cargo
features are on by default: `rdma` (the RDMA transport; needs the
rdma-core headers and libclang) and `tls` (TLS on NVMe/TCP ports; needs
a C compiler, since s2n-tls and AWS-LC are built from source).
`--no-default-features` drops both. `--transport` picks the fabric;
examples use the default, TCP.

| `--transport` | Fabric | Default control socket |
|---------------|--------|------------------------|
| `tcp` (default) | NVMe/TCP | `$XDG_RUNTIME_DIR/iotgt.sock`, else `/tmp/iotgt.sock` |
| `rdma` | NVMe/RDMA | `$XDG_RUNTIME_DIR/iotgt-rdma.sock`, else `/tmp/iotgt-rdma.sock` |

The client subcommands (`ctl`/`list`/`stat`) default to the socket of the
`--transport` given (or pass `--socket`). With `--transport rdma`, the
TCP-only flags `--send-zc`, `--no-hdgst`, `--no-ddgst`, `--tls-keyring`
and a non-zero `--recv-buf-mb` are rejected (exit 2).

## Running the target

```sh
# Flags only: one subsystem, one namespace.
iotgt-nvme --listen 0.0.0.0:4420 --io-threads 4 \
    --backend memory --mem-size-mb 1024

# Target model from a kernel-nvmet JSON save; engine flags still apply.
iotgt-nvme --config /etc/nvmet/config.json --io-threads 4
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--config <path>` | — | nvmetcli JSON config. Replaces `--listen`, `--subsys-nqn`, `--backend`, `--mem-size-mb`; other flags still apply. |
| `--listen <ip:port>` | `0.0.0.0:4420` | listen address |
| `--io-threads <n>` | `2` | IO queue threads (admin thread is extra); also the max IO queue count a host gets |
| `--subsys-nqn <nqn>` | `nqn.2026-06.io.iotgt:test` | subsystem NQN |
| `--backend <kind>` | `memory` | `memory`, `null`, or a file / block device path (O_DIRECT, buffered fallback) |
| `--mem-size-mb <n>` | `64` | namespace size for `memory` / `null` |
| `--io-queue-size <n>` | `128` | IO queue depth ceiling (MAXCMD), 2..=256; host uses min(its size, this) |
| `--queue-buf-mb <n>` | `8` | data-buffer pool per IO queue (MiB); slots lease from it. Locked memory: without root it counts against `RLIMIT_MEMLOCK`. Kernels that limit one io_uring buffer to 1 GiB refuse every queue above 1024 |
| `--idle-teardown-secs <n>` | `30` | stop the queue-thread pool after n idle seconds, restart on next connect; `0` = never |
| `--connect-timeout-secs <n>` | `120` | close a connection whose Connect has not succeeded n seconds after the accept (at least 1). A Linux host sets up all its IO queues before it connects the first one: raise this if a slow host with many TLS queues is cut off (`handshake not finished within 120s` in the target's log) |
| `--no-pin` | pin on | do not pin IO threads (default: first online CPU of each `spread_cpus` group) |
| `--control-socket <path>` | see table above | control socket, mode 0600; refuses a path a live instance serves |
| `--no-hdgst` / `--no-ddgst` | allowed | TCP only: refuse header / data digest |
| `--send-zc` | off | TCP only, experimental: `SENDMSG_ZC`; fails at startup if unsupported; loopback always copies |
| `--tls-keyring <name>` | `.nvme` | TCP only: the kernel keyring a TLS port reads its PSKs from ([TLS](#tls-on-nvmetcp)). A plaintext port never looks at it |
| `--recv-buf-mb <n>` | `0` | TCP only: zero-copy recv ring per IO connection ([`nvme-tcp.md`](nvme-tcp.md)) |
| `--poll` | off | RDMA only: busy-poll while IO is in flight ([`nvme-rdma.md`](nvme-rdma.md)) |

Environment: `RUST_LOG` (tracing env-filter, default `info`; e.g.
`RUST_LOG=iotgt_nvme=debug,info`) and `IOTGT_ZC_MIN_BYTES`
(`--send-zc` size gate, default 12288).

The discovery subsystem is always served: `nvme discover -t tcp -a <ip>
-s <port>` lists every configured subsystem.

## Config file

The schema is kernel nvmet's (`nvmetcli save` / `restore`), so an
existing `/etc/nvmet/config.json` works unchanged.
`testing/example-config.json` is a working example:

```json
{
  "hosts": [],
  "ports": [
    { "addr": { "adrfam": "ipv4", "traddr": "0.0.0.0",
                "trsvcid": "4420", "trtype": "tcp" },
      "portid": 1,
      "subsystems": [ "nqn.2026-06.io.iotgt:test" ] }
  ],
  "subsystems": [
    { "attr": { "allow_any_host": "1", "serial": "IOTGT0001" },
      "allowed_hosts": [],
      "namespaces": [
        { "nsid": 1, "enable": 1,
          "device": { "path": "/var/lib/iotgt/ns1.img",
                      "uuid": "6c1f8f26-8d94-46a1-9e2f-7f5a1c2d3e4f" } } ],
      "nqn": "nqn.2026-06.io.iotgt:test" }
  ]
}
```

The file owns the target model; flags own engine tuning (like configfs
vs module parameters).

| Key | Meaning |
|-----|---------|
| `ports[].addr` | only ports whose `trtype` matches `--transport` (`tcp` / `rdma`) are served; `traddr` + `trsvcid` = listen address |
| `ports[].addr.treq`, `ports[].addr.tsas` | what the port accepts; see [Port security](#port-security) |
| `ports[].portid` | unique per fabric |
| `ports[].subsystems` | exported NQNs; each must be defined |
| `ports[].ana_groups` | the ANA state of each group on this port: a list of `{"grpid": N, "ana": {"state": "<state>"}}`, N from 1 to 32. States: `optimized`, `non-optimized`, `inaccessible`, `persistent-loss`, `change` (for less than 20 s: a Linux host then resets the controller). A group that is not listed is `inaccessible`, but group 1 is `optimized`. A file with another id or state is refused, also one that nvmet takes, which has 128 groups. See [Two targets, one subsystem](#two-targets-one-subsystem) |
| `subsystems[].attr.allow_any_host` | `"1"` = any host; otherwise only `allowed_hosts` (kernel default: deny) |
| `hosts[].dhchap` | DH-HMAC-CHAP settings for a host: `key`, `ctrl_key`, `hash`, `dhgroup`. See [Host authentication](#host-authentication). |
| `subsystems[].attr.serial` | default `IOTGT0001` |
| `subsystems[].attr.model` | parsed but not used: hosts always see `iotgt` |
| `subsystems[].attr.cntlid_min`, `cntlid_max` | controller IDs that iotgt may give out, 1 to 65535; default 1 and 65519, and a larger `cntlid_max` counts as 65519. See [Several ports](#several-ports) |
| `namespaces[].nsid` | 1..=1024. nvmet also takes a higher one; iotgt refuses a file that enables one |
| `namespaces[].device.path` | required: file or block device |
| `namespaces[].device.uuid` | fixes the host-visible UUID (else derived from NQN + nsid) |
| `namespaces[].ana_grpid` | the ANA group of the namespace, 1 to 32 (default `1`) |
| `namespaces[].enable` | `0` hides the namespace (default `1`) |

Ignored, like nvmetcli's error-skipping restore: `hosts` (except
DH-HMAC-CHAP settings), `param.*`, referrals, PI tuning, `nguid`.
Config namespaces are always device-backed (as in the kernel); for
`memory` / `null` use `--backend` or `ADD_NAMESPACE`.

### Port security

On a TCP port, `addr.tsas` and `addr.treq` choose one of three modes,
read as kernel nvmet reads them:

| `tsas` | `treq` | The port accepts |
|--------|--------|------------------|
| `none`, empty or absent | `not specified`, `not required`, empty or absent | plaintext only |
| `tls1.3` | `required`, `not specified`, empty or absent | TLS 1.3 only (nvmet turns `not specified` into `required` on such a port) |
| `tls1.3` | `not required` | TLS 1.3 or plaintext |

Anything else is refused at startup: `treq` = `required` without
`tls1.3`, and any value kernel nvmet would not write. A security
setting that cannot be read is not taken as "nothing asked". On RDMA
`tsas` is the QP type and is not checked; an RDMA port is always
plaintext, and `treq` = `required` is refused there.

A port in one of the two TLS modes is called a TLS port below. What it
needs, how to give it keys and what a host runs are in
[TLS on NVMe/TCP](#tls-on-nvmetcp). A target started from flags alone,
without `--config`, is always plaintext.

The file is checked before any thread starts. Errors name the item: no
port for the fabric, duplicate portid, bad address, a port that requires
a secure channel it cannot get or has an unrecognized `treq` / `tsas`,
a TLS port in a build without the `tls` feature, a DH-HMAC-CHAP
setting iotgt cannot honor (see below), undefined exported subsystem, NQN not
1..=223 chars, nsid 0, above 1024 or duplicate, missing device path,
bad UUID.

### Host authentication

A host entry may carry a DH-HMAC-CHAP key. That host must authenticate
on the admin queue before it can use the controller, as with kernel
nvmet. A stock Linux host does this with `nvme connect
--dhchap-secret=<key>`. With a `ctrl_key` too, the host may also ask
the controller to authenticate itself: `nvme connect
--dhchap-secret=<key> --dhchap-ctrl-secret=<ctrl_key>`.

```json
"hosts": [
  { "nqn": "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444440",
    "dhchap": { "key": "DHHC-1:01:<base64>:", "ctrl_key": "DHHC-1:01:<base64>:",
                "hash": "hmac(sha384)", "dhgroup": "ffdhe3072" } }
],
"subsystems": [
  { "attr": { "allow_any_host": "0" },
    "allowed_hosts": [ "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444440" ],
    ... }
]
```

| Field | Meaning |
|-------|---------|
| `key` | the host's secret, `DHHC-1:<00..03>:<base64>:`, as `nvme gen-dhchap-key` prints it. Surrounding whitespace is trimmed |
| `ctrl_key` | the controller's secret, same format. A host that passes `--dhchap-ctrl-secret` challenges the controller, which answers with this key; without a `ctrl_key` that host is refused. A host that does not ask is authenticated one-way |
| `hash` | `hmac(sha256)` (default), `hmac(sha384)` or `hmac(sha512)`. Used if the host offers it, else the first known hash it offers |
| `dhgroup` | `null` (default), `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144` or `ffdhe8192`. The group must also be offered by the host (the Linux host offers all six) |

- The key applies on subsystems with `allow_any_host` off, to a host
  listed in `allowed_hosts`. The discovery subsystem never asks for it.
- Until the host authenticates, its admin commands (other than Fabrics
  ones) and Property Set fail with AUTH_REQUIRED, and its IO-queue
  Connect is refused.
- A failed exchange ends the controller. So does a host that has not
  authenticated in time: one limit, the host's KATO or 120 s when it
  has none, runs from Connect, and restarting the exchange does not
  extend it. After the host has authenticated, a stalled
  re-authentication only rewinds the exchange, as in nvmet.
- A host that challenges the controller is authenticated only once it
  has accepted the controller's answer. If it rejects the answer
  (`controller authentication failed` in its log, for example when the
  two sides hold different controller keys), the controller ends, and
  iotgt logs `host rejected the controller's response` with the host's
  reason (`rescode_exp`).
- An FFDHE group costs milliseconds of modular arithmetic per exchange
  (a fresh key pair, then the shared secret), more for the larger
  groups. It runs on up to four helper threads (`iotgt-offload`), so one
  host's exchange does not hold up other controllers' admin commands.
  When more hosts authenticate at once than there are helper threads,
  their exchanges queue: none is refused, they are only answered later.
- Neither the keys nor anything derived from them are logged.
- A `ctrl_key` without `key` is refused at config load, but only for a
  host that this process would challenge: one in `allowed_hosts` of a
  subsystem it serves that has `allow_any_host` off. The error names the
  subsystem. Other hosts load, so one file can serve both transports. A
  bad key format, or an unknown `hash` or `dhgroup` name, is refused for
  every host entry, and so is a host NQN listed twice.
- Re-authentication (a write to the host's sysfs `dhchap_secret` or
  `dhchap_ctrl_secret`) uses the host's current settings; change them
  at run time with `SET_HOST_DHCHAP`.
- nvmetcli 0.8 does not save these fields: write them by hand.

### Several ports

Each port is served by its own process. The parent keeps the lowest
`portid` and the given socket path. It forks one child per extra port;
each child uses socket `<path>.port<id>` and dies with the parent.
Engine flags apply to all. A subsystem on two ports is two independent
instances, so a runtime `ctl` change (a namespace, `SET_ANA_STATE` or
`SET_HOST_DHCHAP`) affects one port only.

A multipath host refuses a second path to a subsystem if its controller
ID (cntlid) is already in use. So iotgt takes the cntlid range that all
exported subsystems have in common (`attr.cntlid_min` to
`attr.cntlid_max`), and cuts it into one slice for each `tcp` and `rdma`
port of the file, in `portid` order. A file with ports of both transports
is served by two starts, `--transport tcp` and `--transport rdma`, and
their slices are disjoint too. Restart both after a change of the ports or
of a cntlid range: each reads the file when it starts.

All controllers of a port share its slice, those of every subsystem and
of discovery. When no cntlid is free, the port refuses further
controllers, so give a range room for all hosts.

**Compatibility:** a file made for nvmet can be refused at startup. nvmet
allocates per subsystem; iotgt needs one common range with at least
one cntlid per port. A value that is not a number from 1 to 65535 is
refused too.

### Two targets, one subsystem

A Linux host makes one multipath device of the paths to two separate
iotgt targets, and moves its IO from one to the other when their ANA
states change.

**1. Give both targets the same storage.** iotgt does not copy data
between targets. Shared storage is yours to provide: each target opens the
same file or block device, on one machine or through storage that both
machines reach. If a target on one of two machines logs `O_DIRECT
unavailable; using buffered IO`, do not use that storage: writes can then
be in the page cache of that machine alone, and a failover could give old
data or lose them.

Both targets must also see the storage with the same block size and the same
size. iotgt takes the block size from what each machine reports, so a local
file can have 512-byte blocks and the same file over NFS 4096-byte ones.
The host keeps one block size for both paths: with two, IO on one of them
fails, or clears the wrong blocks. With two sizes it stops using one of the
paths, also if that path's `ana_state` is `optimized`.

**2. Write a file for each target.** This is the one of target 1:

```json
{
  "ports": [
    { "addr": { "adrfam": "ipv4", "traddr": "192.0.2.1",
                "trsvcid": "4420", "trtype": "tcp" },
      "portid": 1,
      "ana_groups": [ { "grpid": 1, "ana": { "state": "optimized" } } ],
      "subsystems": [ "nqn.2026-06.io.iotgt:test" ] }
  ],
  "subsystems": [
    { "attr": { "allow_any_host": "1", "cntlid_min": "1", "cntlid_max": "100" },
      "namespaces": [
        { "nsid": 1, "ana_grpid": 1,
          "device": { "path": "/dev/shared",
                      "uuid": "6c1f8f26-8d94-46a1-9e2f-7f5a1c2d3e4f" } } ],
      "nqn": "nqn.2026-06.io.iotgt:test" }
  ]
}
```

The targets do not know of each other, and nothing checks the two files
against each other:

| | Target 1 | Target 2 |
|---|---|---|
| Subsystem `nqn`, and `nsid`, `uuid` and `ana_grpid` of each namespace | as above | the same |
| `device.path` | the shared storage | the same storage; the path may differ |
| `attr.cntlid_min` | `"1"` | `"101"` |
| `attr.cntlid_max` | `"100"` | `"200"` |
| `addr` | `192.0.2.1` | its own, here `192.0.2.2` |
| `ana_groups` state of group 1 | `optimized` | `inaccessible` |

If the cntlid ranges overlap, the host can refuse the second path.

**3. Start both targets.** On one machine their control sockets must
differ:

```sh
iotgt-nvme --config t1.json --control-socket /run/iotgt-t1.sock   # target 1
iotgt-nvme --config t2.json --control-socket /run/iotgt-t2.sock   # target 2
```

Before a host connects, compare the namespaces of the two:

```sh
iotgt-nvme ctl --socket /run/iotgt-t1.sock '{"op":"LIST_NAMESPACE"}'
iotgt-nvme ctl --socket /run/iotgt-t2.sock '{"op":"LIST_NAMESPACE"}'
```

`blocks` and `block_shift` (9 is 512 bytes, 12 is 4096) of each `nsid` must be
equal. If they are not, do not connect a host to both targets.

A target reads both values only when it opens the storage, so a running one
shows the old size after a change. To grow the storage, stop all use of every
namespace of the two targets, such as mounted file systems, and disconnect
every host from both. Then grow it, restart both targets, and compare again
before a host connects: both must show the new size.

**4. Connect the host to both:**

```sh
nvme connect -t tcp -a 192.0.2.1 -s 4420 -n nqn.2026-06.io.iotgt:test
nvme connect -t tcp -a 192.0.2.2 -s 4420 -n nqn.2026-06.io.iotgt:test
grep -H . /sys/block/nvme*c*n*/ana_state    # soon one line for each path
```

`nvme0c1n1` is the path over the controller `nvme1`, and
`/sys/class/nvme/nvme1/address` has the address of its target.

**5. Fail over to target 2**, in this order:

```sh
# Open the new path.
iotgt-nvme ctl --socket /run/iotgt-t2.sock \
    '{"op":"SET_ANA_STATE","grpid":1,"state":"optimized"}'
# Wait until ana_state of the path to target 2 is "optimized" on every
# host, for every namespace of the group. Only then close the old one.
iotgt-nvme ctl --socket /run/iotgt-t1.sock \
    '{"op":"SET_ANA_STATE","grpid":1,"state":"inaccessible"}'
```

Without the wait, or in the other order, a host can be without a usable
path for a moment; from Linux 7.4 on its IO then fails at once. If a host
never shows the new state, leave the old path open. The switch is over when
every host shows the old path as `inaccessible`: only then start the next
one.

A target that starts again takes the states from its file. After a failover
that is to stay, change both files too.

**A TCP and an RDMA port** can be two such paths as well. They need one file
and no cntlid ranges: put both ports in it and start `iotgt-nvme` twice,
with `--transport tcp` and `--transport rdma`. Connect to the RDMA port
with `-t rdma`; the switch is that of step 5, each start having its own
control socket.

## TLS on NVMe/TCP

A TLS port serves TLS 1.3 with a pre-shared key (PSK): a secret that
the host and the target both hold before they connect. There are no
certificates. The host names the key it uses by a PSK identity, a
string that holds the host NQN and the subsystem NQN, and the target
looks the key up by that identity in a kernel keyring.

iotgt does the TLS handshake inside the target process and then hands
the connection's keys to the kernel, which encrypts and decrypts the
traffic (kernel TLS, kTLS). The target needs no `tlshd`. The Linux
host does: its kernel passes the handshake to `tlshd` (package
ktls-utils). What happens on the wire is in
[`nvme-tcp.md`](nvme-tcp.md#tls-control-thread-before-the-icreq).

### What a TLS port needs

| Need | Detail |
|------|--------|
| The `tls` cargo feature | on by default. It builds s2n-tls and AWS-LC from C, so the build needs a C compiler, and Rust 1.91 or later |
| The kernel's `tls` module | for kTLS. Run as root, the target's startup check loads it. An ordinary user cannot load it: root runs `modprobe tls` once |
| The kernel's `nvme-keyring` module | it provides the `psk` key type and the `.nvme` keyring. It is loaded with `nvme-tcp` or `nvmet-tcp`; otherwise root runs `modprobe nvme-keyring` once. The kernel does not load it on demand. The target's startup check asks the kernel for the key type and refuses to start without it |
| A keyring with the PSKs | `.nvme` by default, which only root can use; `--tls-keyring <name>` names another: one under the target user's user keyring, or else one that root or the target's user owns. A keyring of that name made by any other user is never taken. See [A target that is not root](#a-target-that-is-not-root) |
| nvme-cli | to make the keys and put them into the keyrings. The target itself never writes a key |

TLS is on NVMe/TCP only. An RDMA port is always plaintext.

### Set it up

**1. Give the port a TLS mode** in the config file ([Port
security](#port-security)). This port takes TLS only:

```json
"ports": [
  { "addr": { "adrfam": "ipv4", "traddr": "0.0.0.0", "trsvcid": "4420",
              "trtype": "tcp", "tsas": "tls1.3", "treq": "required" },
    "portid": 1,
    "subsystems": [ "nqn.2026-06.io.iotgt:test" ] }
]
```

With `"treq": "not required"` the port also takes hosts that do not use
TLS.

**2. Make a key on the target machine** and insert it into the
target's keyring, as root:

```sh
nvme gen-tls-key --keyring=.nvme --hostnqn=<host NQN> \
    --subsysnqn=<subsystem NQN> --hmac=1 --identity=1 --insert
```

- It prints the key in interchange format, `NVMeTLSkey-1:01:<base64>:`,
  and `Inserted TLS key <serial>`. The interchange key is the secret:
  carry it to the host over a safe channel and keep it out of logs.
- `--hmac=1` makes a SHA-256 key, used with TLS_AES_128_GCM_SHA256.
  `--hmac=2` makes a SHA-384 key, used with TLS_AES_256_GCM_SHA384.
- `--identity=1` gives an identity that ends with a digest of the key
  (`NVMe1R01 <host NQN> <subsystem NQN> <digest>`). With `--identity=0`
  the identity has no digest, so it does not tell two keys apart.
- One key is for one pair of host NQN and subsystem NQN. To use
  `nvme discover` over TLS as well, make a second key with
  `--subsysnqn=nqn.2014-08.org.nvmexpress.discovery`.

**3. Insert the same key on the host**, as root:

```sh
nvme check-tls-key --keyring=.nvme --hostnqn=<host NQN> \
    --subsysnqn=<subsystem NQN> --identity=1 \
    --keydata='NVMeTLSkey-1:01:<base64>:' --insert
```

The four values must be the ones of step 2, or the host offers an
identity the target has no key for. A key on a command line is visible
to other local users in `/proc/<pid>/cmdline` while the command runs,
and it stays in the shell's history.

**4. Start the target**, as root:

```sh
iotgt-nvme --config /etc/nvmet/config.json
```

The target searches the keyring at every handshake. A key inserted
while it runs is found without a restart, and no key has to exist at
startup. The keyring itself is fixed at startup: if it is deleted and
made again under the same name, restart the target.

**5. Connect from the host**, with `tlshd` running there:

```sh
modprobe nvme-tcp
nvme connect -t tcp -a <target-ip> -s 4420 -n <subsystem NQN> \
    --hostnqn=<host NQN> --tls
```

With `--tls` alone the host's kernel finds the key in its `.nvme`
keyring by the two NQNs. A key in another keyring is named by its
serial, in decimal: `--tls --tls-key=<serial>`; `tlshd` must be able
to read that key. `nvme discover -t tcp -a <target-ip> -s 4420
--hostnqn=<host NQN> --tls` works the same way, with the discovery key
of step 2 in `.nvme` on both sides.

### Rules the target applies

- **The key must be made for the host that connects.** The host NQN in
  the PSK identity must equal the host NQN of the Connect command, on
  every queue. A host that connects with a key made for another host
  NQN is refused (the Connect fails with "invalid host"), where kernel
  nvmet serves it. The subsystem NQN of the identity is not compared.
- **TLS does not replace the access list.** `allow_any_host` and
  `allowed_hosts` apply as on a plaintext port.
- **A host with a DH-HMAC-CHAP key is not asked to authenticate over
  TLS**, as with kernel nvmet: the PSK has authenticated it. On a port
  that also takes plaintext, the same host is asked when it connects
  without TLS. The host may still run the exchange over TLS (a write
  to its sysfs `dhchap_secret`, or the request for a new generated
  key); it gates nothing.
- **All queues of a controller are TLS, or none is.** On a port that
  takes both, an IO queue that differs from its admin queue is refused.
  The Linux host opens all queues the same way.
- **A failed handshake is closed at once**, without a TLS alert and
  without falling back to plaintext. That covers an identity the
  keyring has no key for, a key that differs from the host's, and a
  host that takes longer than 10 s from the TCP connect to the end of
  its ICReq. The Linux host reports error -110. A host without
  `--tls` on a TLS-only port is closed too (error -104 on the host).
  The target logs the reason as a warning, `connection setup failed:
  ...`, with the identity but never a key.
- **`--send-zc` does not apply to TLS connections.** Kernel TLS refuses
  zero-copy sends, so TLS connections use copying sends; plaintext
  connections of the same port keep zero-copy. Startup logs this once.

### Startup refusals

A TLS port that cannot be served securely does not start. Each message
says what to fix.

| Cause | Message |
|-------|---------|
| `treq` = `required` on a TCP port without `tsas` = `tls1.3` | `port <id>: treq 'required' asks for a secure channel, which a TCP port provides only with tsas 'tls1.3'` |
| `treq` = `required` on an RDMA port | `port <id>: treq 'required' asks for a secure channel, which iotgt does not support on this transport` |
| A `treq` or `tsas` value kernel nvmet would not write | `port <id>: unrecognized treq '<value>' (expected 'not specified', 'required' or 'not required')`, `port <id>: unrecognized tsas '<value>' (expected 'none' or 'tls1.3')` |
| A TLS port in a build without the `tls` feature | ``port <id>: tsas 'tls1.3' asks for TLS, but this binary was built without the `tls` feature; rebuild with it (it is on by default: drop --no-default-features, or add --features tls), or set the port's tsas to 'none'`` |
| No kernel TLS: the `tls` module is not loaded and the target may not load it | ``tsas 'tls1.3' asks for TLS, but kernel TLS (kTLS) is not available: switching a socket to the 'tls' protocol failed: <error>. Load the kernel's `tls` module (as root: modprobe tls), or set the port's tsas to 'none'`` |
| The kernel has no `psk` key type: the `nvme-keyring` module is not loaded | ``tsas 'tls1.3' asks for TLS, but the PSKs in the keyring '<name>' (--tls-keyring) cannot be read: the kernel has no `psk` key type, which the `nvme-keyring` module registers. Load the `nvme-keyring` module (as root: modprobe nvme-keyring), or set the port's tsas to 'none'`` |
| The keyring does not exist, or this user cannot use it | ``tsas 'tls1.3' asks for TLS, but the keyring '<name>' that holds the PSKs cannot be found or searched: <error>. The default keyring, '.nvme', exists once the `nvme-keyring` module is loaded and can be used by root only; run as root, or name a keyring of this user with --tls-keyring (one made with `keyctl newring <name> @u`; its `psk` keys also need `nvme-keyring` loaded)`` |

All of them are found when the config file is read, before any process
is forked or thread started and before any port binds its address. So
with several ports in the file ([one process per port](#config-file))
one TLS port that cannot be served stops them all: the target exits,
and no port, plaintext ones included, ever takes a connection. The last
three name the first TLS port of the file as `port <id>: `. Each TLS
port's own process checks them once more when it sets up its TLS state,
before it accepts a connection.

### A target that is not root

Root is needed for two things only: loading the `tls` and
`nvme-keyring` modules, once per boot, and using the `.nvme` keyring.
With the modules loaded, an ordinary user can run a TLS target with a
keyring of its own.

**1. Make the keyring under the user keyring** (`@u`), as that user:

```sh
keyctl newring <name> @u
```

There it outlives the shell that made it. A keyring made in a session
keyring is gone when the session ends.

**2. Fill it with nvme-cli as that user**, in a session keyring that
holds `@u`:

```sh
nvme gen-tls-key --keyring=<name> --hostnqn=<host NQN> \
    --subsysnqn=<subsystem NQN> --hmac=1 --identity=1 --insert
```

A login session has such a session keyring (`pam_keyinit` sets it up).
Elsewhere, for example in a script run by a service, make one for the
command; without it nvme-cli fails with `Failed to insert key, error
13`:

```sh
keyctl session - sh -c 'keyctl link @u @s && exec "$@"' sh \
    nvme gen-tls-key --keyring=<name> --hostnqn=<host NQN> \
    --subsysnqn=<subsystem NQN> --hmac=1 --identity=1 --insert
```

A key made elsewhere is inserted the same way with `nvme check-tls-key
... --keydata=... --insert`, as in step 3 above.

**3. Start the target as that user** and name the keyring:

```sh
iotgt-nvme --config <file> --tls-keyring <name> \
    --control-socket <a path the user may create>
```

The target finds the keyring under the user keyring, whatever session
keyring it is started in, and logs `TLS PSK keyring linked into the
process keyring` with `found=UserKeyring`.

What else differs for a target that is not root:

| Thing | Without root | What to do |
|-------|--------------|------------|
| `.nvme`, the default keyring | cannot be used: the target refuses to start | `--tls-keyring <name>` |
| The user's keyring, seen by root | root cannot read it from outside | give a root-run target its keys in `.nvme` |
| The `tls` and `nvme-keyring` modules | cannot be loaded | root loads them once per boot |
| The port | 4420 binds: it is not a privileged port | nothing |
| The control socket | the default is in `$XDG_RUNTIME_DIR`, else `/tmp`; it must be a place the user may write | `--control-socket <path>` if the default is not the user's |
| A block device as backend | usually owned by root | give the user access to it; a file the user owns needs nothing |
| `RLIMIT_MEMLOCK` | io_uring charges the data buffers of every connection to it, and the limit counts all processes of the user. A queue whose buffers do not fit is refused: the host's connect fails and the target logs a warning that ends in `raise RLIMIT_MEMLOCK (ulimit -l)`. The usual 8 MiB is too small for one IO queue with the default `--queue-buf-mb 8` | raise the limit (`ulimit -l`, or `LimitMEMLOCK=` in a systemd unit) |
| How many keys | a user's keys are limited by `/proc/sys/kernel/keys/maxkeys` and `maxbytes` (200 and 20000 by default) | raise them for more hosts |

Keys in a keyring do not survive a reboot, for root or a user: insert
them again at boot.

### Known limits

- **No KeyUpdate.** One set of TLS keys protects a connection for its
  whole life. The target never asks for new keys, and a KeyUpdate from
  the host closes the connection. Kernel nvmet and the Linux host
  cannot follow one either: the Linux host sends none and fails its
  receive when it gets one. RFC 8446 §5.5 advises new AES-GCM keys
  after about 2^24.5 full-size records (roughly 380 GB in one
  direction); nothing here enforces that.
- **A TLS alert from the host closes the connection.** The target
  sends none itself, not even close_notify when it closes.
- **An identity that starts another key's identity, in a keyring of
  more than 1024 keys.** The kernel finds a `psk` key by the start of
  its description, so when the key it returns is a longer one (the
  identity `... nqn.x:vol1` beside a key for `... nqn.x:vol10`) the
  target looks through the keyring for the exact one, and stops after
  1024 keys. If the exact key is not among them the handshake is
  refused, with `the keyring holds <n> keys, another key's identity
  starts with this one, ...` in the warning; it is never served with
  the longer key. Identities that are not the start of another, which
  is every version 1 identity, are found in a keyring of any size.
- **A generated key lasts one hour and does not outlive the target.**
  See [A TLS key from the DH-HMAC-CHAP
  exchange](#a-tls-key-from-the-dh-hmac-chap-exchange).
- **TLS 1.3 with a PSK only.** No certificates, no TLS 1.2, and no
  cipher suite other than TLS_AES_128_GCM_SHA256 and
  TLS_AES_256_GCM_SHA384.
- **kTLS only.** There is no user-space record layer to fall back to
  when the kernel has no TLS.
- **NVMe/TCP only.** There is no TLS on RDMA.

### A TLS key from the DH-HMAC-CHAP exchange

Secure channel concatenation gives a host a TLS connection without a
PSK set up beforehand: the host and the target hold only the host's
DH-HMAC-CHAP key, and derive the TLS key from the authentication
exchange. Nothing is put into a keyring by hand.

```sh
nvme connect -t tcp -a <addr> -s <port> -n <subsysnqn> \
    --dhchap-secret "DHHC-1:00:<base64>:" --concat
cat /sys/class/nvme/nvmeX/tls_mode        # concat
```

The host connects in plaintext, authenticates, and derives the key;
so does the target. The host then closes that connection and opens
every queue over TLS with the new key. The Linux host needs kernel
6.18 or later, nvme-cli with `--concat`, and `tlshd`. Kernels 6.15 to
6.17 have `--concat` but compute the host's response without the
request for a key, which this target and kernel nvmet both refuse
(fixed by `nvme-auth: update sc_c in host response`).

What the target needs:

- A **TLS-or-plaintext port** (`treq` = `not required`, `tsas` =
  `tls1.3`): the exchange runs in plaintext and the queues are TLS. On
  a TLS-only port the host's first connection is closed, and on a
  plain port the exchange succeeds but the TLS handshake fails (error
  -110 on the host). Kernel nvmet does the same in both cases.
- The host's entry with a `dhchap` key and an **FFDHE group**
  (`dhgroup` other than `null`): the key is derived from the DH shared
  secret. With `null` the host is refused (`failed to connect queue: 0
  ret=-129` in its log).
- `hash` = `hmac(sha256)` or `hmac(sha384)`. With `hmac(sha512)` the
  exchange succeeds but no TLS key exists for that hash, so the host's
  connect fails.
- A subsystem with `allow_any_host` off that lists the host, as for
  every DH-HMAC-CHAP key.
- The `--tls-keyring` keyring must exist, as for every TLS port, but
  it need not hold a key for this host.

Rules:

- The target keeps the generated key in its own memory, by the
  identity `NVMe1G<hh> <hostnqn> <subsysnqn> <digest>`, for **one
  hour**, as kernel nvmet does. Within the hour the host may open any
  number of connections with it. A host has at most 64 such keys for
  one subsystem; past that its oldest one goes. It is never written to a kernel
  keyring and never read from one: a `G` identity is served only if
  this target generated its key.
- After the hour, or after a restart of the target, the key is gone
  and a reconnect with it fails at the handshake. The Linux host
  drops its own copy at every reset and runs the exchange again, so
  `nvme reset /dev/nvmeX` recovers. Its automatic reconnect after a
  lost connection does the same.
- When `SET_HOST_DHCHAP` changes or clears the host's `key`, the target
  withdraws every key generated with the old one, and refuses a new
  connection with one of them. Controllers that are connected stay, and
  generate a key with the host's new secret at their next reset. A Linux
  host that was just connecting keeps offering the withdrawn key: there,
  `nvme disconnect` and connect again. After a
  key has leaked, set a new one: a host whose `key` is cleared is not
  asked to authenticate at all.
- A write of `0` to the host's sysfs `tls_configured_key` runs the
  exchange again, over the TLS connection, and then resets the
  controller. On the target the new key replaces the one that
  connection was made with. The Linux host's reset then generates one
  more key in plaintext, as every reset does, and connects with that.
- A write to the host's sysfs `dhchap_secret` also runs the exchange
  over the TLS connection, but does not reset the controller. The new
  key replaces the last one on the target, and the connections stay.
- The rules of [Host authentication](#host-authentication) apply to
  the exchange, and those of a TLS port to the connection: the Connect
  on the TLS queue must name the host NQN of the key's identity.
- The target logs `secure concatenation: TLS PSK generated` with the
  identity, never the key.
- A build without the `tls` feature refuses the request (the host
  sees an authentication failure).

## Runtime control: `ctl`, `list`, `stat`

All three take `--socket <path>`; otherwise they use `--control-socket`,
then the default path.

### `ctl`

Sends one JSON request and prints the reply. Exit code 0 only if
`"ok": true`. The protocol is newline-delimited JSON (`nc -U` works);
unknown fields are rejected.

```sh
iotgt-nvme ctl \
    '{"op":"ADD_NAMESPACE","nsid":4,"backend":{"type":"memory","size_mb":32}}'
iotgt-nvme ctl '{"op":"REMOVE_NAMESPACE","nsid":4}'
iotgt-nvme ctl '{"op":"LIST_NAMESPACE"}'
```

| Op | Fields (`?` = optional) |
|----|-------------------------|
| `ADD_NAMESPACE` | `nsid`, `backend`, `subsysnqn?`, `ana_grpid?` |
| `REMOVE_NAMESPACE` | `nsid`, `subsysnqn?` |
| `LIST_NAMESPACE` | `subsysnqn?` |
| `GET_STATS` | `clear?` |
| `LIST_CONTROLLER` | — |
| `SET_ANA_STATE` | `grpid`, `state` |
| `SET_HOST_DHCHAP` | `hostnqn`, `key?`, `ctrl_key?`, `hash?`, `dhgroup?` |

- `subsysnqn` is needed only with more than one subsystem.
- `nsid` of `ADD_NAMESPACE` is 1..=1024, as in the config file. A host
  sees that limit as `nn` and `mnan` in `nvme id-ctrl`.
- `backend`: `{"type":"memory","size_mb":N}`, `{"type":"null","size_mb":N}`,
  or `{"type":"file","path":"…"}`. Runtime namespaces get the derived UUID.
- `SET_ANA_STATE` changes the state of an ANA group on the port whose
  socket it reaches, and tells the hosts of that port. `grpid` and `state`
  are those of `ana_groups` in the [config file](#config-file). To move IO
  to another port, see [Two targets, one
  subsystem](#two-targets-one-subsystem).
- `SET_HOST_DHCHAP` changes the DH-HMAC-CHAP settings of a host that is
  in the config's `hosts[]` (an unknown `hostnqn` is refused), with
  all-or-nothing validation. All fields are strings: an absent one stays,
  an empty one clears a secret or resets `hash` / `dhgroup` to the default
  (`hmac(sha256)`, `null`); values are trimmed as the config loader does.
  Unknown fields are refused, and a request that does not parse gets a
  fixed error text that never quotes it. New Connects and every new
  Negotiate use the settings; a running exchange finishes with the ones
  it started with, and a controller whose key was cleared keeps its
  current settings. With a `key` that is no longer the host's, neither
  gets a [generated TLS key](#a-tls-key-from-the-dh-hmac-chap-exchange).
  The reply reports `key` / `ctrl_key` as booleans, never the secrets. Each port process has its own host table, and a
  request changes only the table of the port whose socket it reaches;
  its reply is about that port alone. With several ports in the file,
  send one `SET_HOST_DHCHAP` to each port's socket: `<socket>` for the
  lowest `portid`, `<socket>.port<id>` for each other port.

  ```sh
  iotgt-nvme ctl '{"op":"SET_HOST_DHCHAP","hostnqn":"nqn.2014-08.org.nvmexpress:uuid:<uuid>","key":"DHHC-1:01:<base64>:","dhgroup":"ffdhe4096"}'
  ```

  The request is one line (the protocol is newline-delimited). On the
  command line, as here, it is visible to other local users in
  `/proc/<pid>/cmdline` while `ctl` runs, and it stays in the shell's
  history; `ctl` takes no other input. To keep a key out of both, write
  the request line to the control socket directly, from a file only you
  can read. The reply for a host that also has a `ctrl_key` and
  `hmac(sha384)`:

  ```json
  {"ok":true,"data":{"ctrl_key":true,"dhgroup":"ffdhe4096","hash":"hmac(sha384)","hostnqn":"nqn.2014-08.org.nvmexpress:uuid:<uuid>","key":true}}
  ```

  Then rotate the host side the same way (`echo <key> >
  /sys/class/nvme/nvmeN/dhchap_secret`), which starts a
  re-authentication with the new settings.
- Namespace changes reach hosts via the NS_ATTR_CHANGED async event;
  hosts rescan without reconnecting.

`LIST_CONTROLLER` returns the pid, the port inventory (address,
subsystems, namespaces — shown even with no host connected), and per
controller: cntlid, subsystem and host NQN, KATO, namespaces, and per
queue: qid, depth, serving thread tid (for `top -H` / `perf -t`), peer,
live CPU affinity (`*` = all CPUs), and the IO thread's CPU group.

### `list` (alias `list-ctrl`)

Prints `LIST_CONTROLLER` for humans. Queues show as
`qid:depth@tid cpus <group>`, with the pinned CPU in brackets, e.g.
`0,[1],32,33`.

### `stat`

```sh
iotgt-nvme stat           # lifetime totals
iotgt-nvme stat -i 2      # per-second rates every 2 s
iotgt-nvme stat --clear   # print final totals, then zero all counters
```

```text
controller 1: nqn.2026-06.io.iotgt:test  host nqn.2014-08.org.nvmexpress:uuid:abc…
iotgt-io0  tid 12345  parks/s 8011  sqes/s 282600  sqes/park 35.3  send/s 16010  recv/s 16080  read/s 250300  write/s 0  cqes/s 282700
  cntlid 1 qid 1   read 250310/s (977.8 MiB/s)  write 0/s (0.0 MiB/s)  flush 0/s  other 0/s  err 0/s
```

| Field | Meaning |
|-------|---------|
| `parks` | idle `io_uring_enter` waits |
| `sqes/park` | SQEs per syscall (batching); same meaning in totals and rates |
| `send` / `recv` | network SQEs; gather send keeps `send` far below the response count |
| `read` / `write` | backend storage SQEs: one per command on `file`, `0` on memory / null |
| other SQEs | `sqes − send − recv − read − write` = keep-alive timers + mailbox doorbell |
| queue rows | per cntlid + qid: read / write / flush / other commands, bytes, errors (IO path only; admin and fabrics rejects not counted). RDMA adds a WR row. |

- Disconnected queues fold into the thread's `retired` totals.
- Counters are per-thread `Cell`s read through a mailbox round trip; the
  IO path pays no atomics or locks. A thread silent for 500 ms shows
  `thread unresponsive`.
- Rates are computed by the client; a target restart between samples
  shows zeros, not garbage. `-i` cannot be combined with `--clear`.
- `{"op":"GET_STATS","clear":true}` replies with totals, then zeros
  everything.

## Connecting a Linux host

```sh
modprobe nvme-tcp
nvme discover -t tcp -a <target-ip> -s 4420
nvme connect  -t tcp -a <target-ip> -s 4420 -n nqn.2026-06.io.iotgt:test \
              --nr-io-queues 4 [--hdr-digest] [--data-digest]
nvme disconnect -n nqn.2026-06.io.iotgt:test
```

For RDMA: `modprobe nvme-rdma`, `-t rdma`, no digest options. For a
TLS port: add `--tls`, after the key setup in
[TLS on NVMe/TCP](#tls-on-nvmetcp).

## Load generator (development tool)

```sh
cargo run --release --example loadgen -- \
    --addr 127.0.0.1:14420 --conns 4 --qd 32 --bs 4096 --secs 10 --rw randread
```

A raw NVMe/TCP client on the project's codec. It opens `--conns` IO
queues (default 4), keeps `--qd` commands in flight on each (32), and
reports IOPS, bandwidth, and p50/p99/p999 latency. Other flags:
`--addr` (`127.0.0.1:4420`), `--bs` (4096), `--secs` (10), `--rw
randread|randwrite`, `--sqsize` (0 = qd; must be ≤ the target's
`--io-queue-size`). Writes ≤ 16 KiB go in-capsule, larger ones use one
R2T. It always connects to `nqn.2026-06.io.iotgt:test`. Use it for
loopback A/B work; [`perf-notes.md`](perf-notes.md) explains why fio through the
test VM is not a useful target benchmark.

## Test harnesses

```sh
cargo test                              # unit + in-process tests (incl. io_verify)
testing/run_cargo_test.sh               # VM: the same as root, no `ulimit -l` to raise
testing/run_interop.sh                  # VM: discover/connect, fio --verify, fsck
testing/run_interop.sh iotgt_fio        # only the fio data-integrity stage
testing/run_dhchap.sh                   # VM: DH-HMAC-CHAP, nvmet against iotgt
testing/run_tls.sh                      # VM: TLS 1.3 PSK, nvmet against iotgt
sudo testing/capture-nvmet-fixtures.sh  # optional: kernel-nvmet pcap fixtures
```

`run_interop.sh` builds on the host and runs the target and the
initiator in one virtme-ng guest, over loopback, on port **14420**. The
target is root there, so the `RLIMIT_MEMLOCK` of the user does not
matter. `IOTGT_TARGET=host` runs the target on the host instead (4420 is
often taken on a dev box, hence the port): the traffic then crosses the
guest's network card, and a user who is not root needs `ulimit -l`
raised. Knobs: `IOTGT_BACKEND=memory|null|file`, `IOTGT_ENABLE_KILL=1`
(kill/recovery), `IOTGT_SOAK_ONLY=N` (N reconnects, then check RSS is
flat), `IOTGT_SEND_ZC=1`, `IOTGT_IO_QUEUE_SIZE=N`,
`IOTGT_RECV_BUF_MB=N`, `IOTGT_IO_THREADS=N`, `IOTGT_PORT=N`.

Env vars do not reach the guest. The port goes through the 9p marker
directory `testing/vmtest/data/tmp/`, where guest results also land
(`iotgt_result`). Guest-side knobs such as `IOTGT_SOAK_CYCLES`
(connect-matrix soak length, default 100) need
`VMTEST_GUEST_ENV="IOTGT_SOAK_CYCLES=N"`.

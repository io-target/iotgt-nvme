# iotgt command-line usage

One binary, `iotgt-nvme`. Build with `cargo build --release`
(`--no-default-features` drops the RDMA transport and its rdma-core /
libclang build requirement, and the `tls` feature with its C build of
s2n and AWS-LC); it lands in
`target/release/`. The build needs Rust 1.91 or later. `--transport` picks the fabric; examples use the default,
TCP.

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
| `--queue-buf-mb <n>` | `8` | data-buffer pool per IO queue (MiB); slots lease from it |
| `--idle-teardown-secs <n>` | `30` | stop the queue-thread pool after n idle seconds, restart on next connect; `0` = never |
| `--no-pin` | pin on | do not pin IO threads (default: first online CPU of each `spread_cpus` group) |
| `--control-socket <path>` | see table above | control socket, mode 0600; refuses a path a live instance serves |
| `--no-hdgst` / `--no-ddgst` | allowed | TCP only: refuse header / data digest |
| `--send-zc` | off | TCP only, experimental: `SENDMSG_ZC`; fails at startup if unsupported; loopback always copies |
| `--tls-keyring <name>` | `.nvme` | TCP only: the keyring a TLS port reads its PSKs from. Nothing reads it yet (issue #6) |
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
| `ports[].addr` | only ports whose `trtype` matches the binary (`tcp` / `rdma`) are used; `traddr` + `trsvcid` = listen address |
| `ports[].addr.treq`, `ports[].addr.tsas` | what the port accepts; see [Port security](#port-security) |
| `ports[].portid` | unique per fabric |
| `ports[].subsystems` | exported NQNs; each must be defined |
| `subsystems[].attr.allow_any_host` | `"1"` = any host; otherwise only `allowed_hosts` (kernel default: deny) |
| `hosts[].dhchap` | DH-HMAC-CHAP settings for a host: `key`, `ctrl_key`, `hash`, `dhgroup`. See [Host authentication](#host-authentication). |
| `subsystems[].attr.serial` | default `IOTGT0001` |
| `subsystems[].attr.model` | parsed but not used: hosts always see `iotgt` |
| `namespaces[].device.path` | required: file or block device |
| `namespaces[].device.uuid` | fixes the host-visible UUID (else derived from NQN + nsid) |
| `namespaces[].enable` | `0` hides the namespace (default `1`) |

Ignored, like nvmetcli's error-skipping restore: `hosts` (except
DH-HMAC-CHAP settings), `param.*`, ANA groups, referrals, PI / cntlid
tuning, `nguid`. Config namespaces are always device-backed (as in the
kernel); for `memory` / `null` use `--backend` or `ADD_NAMESPACE`.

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

A TLS port needs a build with the `tls` cargo feature (on by default).
A build without it refuses to start on such a port and says so.

TLS itself is not served yet (issue #6). Until it is, a TLS port
starts and closes every connection without answering: it never falls
back to plaintext, also in the "TLS 1.3 or plaintext" mode.

The file is checked before any thread starts. Errors name the item: no
port for the fabric, duplicate portid, bad address, a port that requires
a secure channel it cannot get or has an unrecognized `treq` / `tsas`,
a TLS port in a build without the `tls` feature, a DH-HMAC-CHAP
setting iotgt cannot honor (see below), undefined exported subsystem, NQN not
1..=223 chars, nsid 0 / 0xFFFFFFFF / duplicate, missing device path,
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

**Several ports = one process per port.** The parent keeps the lowest
`portid` and the given socket path. It forks one child per extra port;
each child uses socket `<path>.port<id>` and dies with the parent.
Engine flags apply to all. A subsystem on two ports is two independent
instances, so a runtime `ctl` change (a namespace, or
`SET_HOST_DHCHAP`) affects one port only.
Each process gets a disjoint cntlid range, so a multipath host never
sees a duplicate cntlid.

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
| `ADD_NAMESPACE` | `nsid`, `backend`, `subsysnqn?` |
| `REMOVE_NAMESPACE` | `nsid`, `subsysnqn?` |
| `LIST_NAMESPACE` | `subsysnqn?` |
| `GET_STATS` | `clear?` |
| `LIST_CONTROLLER` | — |
| `SET_HOST_DHCHAP` | `hostnqn`, `key?`, `ctrl_key?`, `hash?`, `dhgroup?` |

- `subsysnqn` is needed only with more than one subsystem.
- `backend`: `{"type":"memory","size_mb":N}`, `{"type":"null","size_mb":N}`,
  or `{"type":"file","path":"…"}`. Runtime namespaces get the derived UUID.
- `SET_HOST_DHCHAP` changes the DH-HMAC-CHAP settings of a host that is
  in the config's `hosts[]` (an unknown `hostnqn` is refused), with
  all-or-nothing validation. All fields are strings: an absent one stays,
  an empty one clears a secret or resets `hash` / `dhgroup` to the default
  (`hmac(sha256)`, `null`); values are trimmed as the config loader does.
  Unknown fields are refused, and a request that does not parse gets a
  fixed error text that never quotes it. New Connects and every new
  Negotiate use the settings; a running exchange finishes with the ones
  it started with, and a controller whose key was cleared keeps its
  current settings. The reply reports `key` / `ctrl_key` as booleans,
  never the secrets. Each port process has its own host table, and a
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

For RDMA: `modprobe nvme-rdma`, `-t rdma`, no digest options.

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
testing/run_interop.sh                  # VM: discover/connect, fio --verify, fsck
testing/run_interop.sh iotgt_fio        # only the fio data-integrity stage
sudo testing/capture-nvmet-fixtures.sh  # optional: kernel-nvmet pcap fixtures
```

`run_interop.sh` runs the target on the host and the initiator in a
virtme-ng guest, on port **14420** (4420 is often taken on a dev box).
Host knobs: `IOTGT_BACKEND=memory|null|file`, `IOTGT_ENABLE_KILL=1`
(kill/recovery), `IOTGT_SOAK_ONLY=N` (N reconnects, then check RSS is
flat), `IOTGT_SEND_ZC=1`, `IOTGT_IO_QUEUE_SIZE=N`,
`IOTGT_RECV_BUF_MB=N`, `IOTGT_IO_THREADS=N`, `IOTGT_PORT=N`.

Env vars do not reach the guest. The port goes through the 9p marker
directory `testing/vmtest/data/tmp/`, where guest results also land
(`iotgt_result`). Guest-side knobs such as `IOTGT_SOAK_CYCLES`
(connect-matrix soak length, default 100) need
`VMTEST_GUEST_ENV="IOTGT_SOAK_CYCLES=N"`.

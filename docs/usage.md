# iotgt command-line usage

One binary, `iotgt-nvme`. Build with `cargo build --release`
(`--no-default-features` drops the RDMA transport and its rdma-core /
libclang build requirement); it lands in
`target/release/`. `--transport` picks the fabric; examples use the default,
TCP.

| `--transport` | Fabric | Default control socket |
|---------------|--------|------------------------|
| `tcp` (default) | NVMe/TCP | `$XDG_RUNTIME_DIR/iotgt.sock`, else `/tmp/iotgt.sock` |
| `rdma` | NVMe/RDMA | `$XDG_RUNTIME_DIR/iotgt-rdma.sock`, else `/tmp/iotgt-rdma.sock` |

The client subcommands (`ctl`/`list`/`stat`) default to the socket of the
`--transport` given (or pass `--socket`). With `--transport rdma`, the
TCP-only flags `--send-zc`, `--no-hdgst`, `--no-ddgst` and a non-zero
`--recv-buf-mb` are rejected (exit 2).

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
| `ports[].addr.treq`, `ports[].addr.tsas` | a port that asks for a secure channel (`treq` = `required`, or `tsas` = `tls1.3` on TCP) is refused: iotgt has no TLS or in-band authentication yet, and serving the port in plaintext would be a silent downgrade. Unrecognized values are refused too. On RDMA `tsas` is the QP type and is not checked. |
| `ports[].portid` | unique per fabric |
| `ports[].subsystems` | exported NQNs; each must be defined |
| `subsystems[].attr.allow_any_host` | `"1"` = any host; otherwise only `allowed_hosts` (kernel default: deny) |
| `hosts[].dhchap.key`, `hosts[].dhchap.ctrl_key` | a subsystem that would make a host authenticate (not `allow_any_host`, and the host in `allowed_hosts` has either key set) is refused, as with a secure-channel port: iotgt has no in-band authentication yet. Only subsystems a served port exports are checked. nvmetcli 0.8 does not save these keys. |
| `subsystems[].attr.serial` | default `IOTGT0001` |
| `subsystems[].attr.model` | parsed but not used: hosts always see `iotgt` |
| `namespaces[].device.path` | required: file or block device |
| `namespaces[].device.uuid` | fixes the host-visible UUID (else derived from NQN + nsid) |
| `namespaces[].enable` | `0` hides the namespace (default `1`) |

Ignored, like nvmetcli's error-skipping restore: `hosts` (except
DH-HMAC-CHAP keys), `param.*`, ANA groups, referrals, PI / cntlid
tuning, `nguid`. Config namespaces are always device-backed (as in the
kernel); for `memory` / `null` use `--backend` or `ADD_NAMESPACE`.

The file is checked before any thread starts. Errors name the item: no
port for the fabric, duplicate portid, bad address, a port that requires
a secure channel or has an unrecognized `treq` / `tsas`, a subsystem that
would make a host authenticate, undefined exported subsystem, NQN not
1..=223 chars, nsid 0 / 0xFFFFFFFF / duplicate, missing device path,
bad UUID.

**Several ports = one process per port.** The parent keeps the lowest
`portid` and the given socket path. It forks one child per extra port;
each child uses socket `<path>.port<id>` and dies with the parent.
Engine flags apply to all. A subsystem on two ports is two independent
instances, so a runtime `ctl` namespace change affects one port only.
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

- `subsysnqn` is needed only with more than one subsystem.
- `backend`: `{"type":"memory","size_mb":N}`, `{"type":"null","size_mb":N}`,
  or `{"type":"file","path":"…"}`. Runtime namespaces get the derived UUID.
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

# ANA (Asymmetric Namespace Access): research and plan

Issue #36, gap 2 of [`nvmet-gap-analysis.md`](../nvmet-gap-analysis.md).
This file changes no code. It says what ANA support needs, how to build
it, and how to test it.

- **Trees read:** iotgt-nvme `c2d5485`; library `iotgt` `231ebc1` (the
  `rev` in `Cargo.toml`); Linux `v7.4-17106-g204d9a62039b`; nvmetcli
  0.8 (`/usr/lib/python3.14/site-packages/nvmet/nvme.py`); nvme-cli
  `v2.11-58-g79b201f6`.
- **Path shorthand:** N = `src`, K = `drivers/nvme/target`,
  H = `drivers/nvme/host`, P = nvmetcli's `nvme.py`.
- **How the facts were found:** from reading source. A line marked
  *(inferred)* is a conclusion, not a quoted line. Issue #57 then ran
  the cases of §9 against kernel nvmet with `testing/run_ana.sh`: S1-S4
  and R1-R6 on Linux 7.3.7-200.fc44, S1-S3 and R1-R5 also on
  7.1.10-100.fc43 and on the tree above, with nvme-cli 2.16. What that
  corrected or added is marked *(run, <kernel>)*; the Get Log Page
  commands were read once by hand, from the `nvme_setup_cmd` trace event. The run confirmed the values of
  Identify Controller and NUSE of an `inaccessible` group (§3.2), the
  layout, order, RGO and change counts of §3.3, and from §4 that the host
  finds ANA, picks a path (policy `numa`), moves IO and resets a
  controller that stays in `change`. Statements about iotgt itself were
  not run.
- **Decided 2026-12-25:** the maintainer accepted every recommendation
  of §6.3 and §7. Two defects found on the way are fixed on `main`
  since the trees were read (issue #39, issue #40), and step 1 of §8 is
  done (issue #58); the rows that named them say so. Step 2 is done too
  (issue #60): section 5 shows the state before it. There, the rows
  "Log pages" and "Namespace model" give the line numbers of `main` at
  `c56a335`; all others are those of `c2d5485`. Step 3 is issue #61; what
  it had to settle beyond this plan is at the end of §6.3.

## 1. The question

What does ANA support in iotgt-nvme need, and how should it be built and
tested, in steps that are each one PR?

## 2. The answer

ANA is small on the wire: five Identify fields, one log page, one
notification, and one check per IO command. Five PRs build it (§8).

1. Follow nvmet's model: the state belongs to a **(port, group)** pair,
   and a namespace belongs to one group. iotgt runs one process per
   port, so the state table is one small array per process.
2. IO threads read the state with **one plain atomic load per command**,
   next to the generation load they do today. No lock, no atomic
   read-modify-write, no library change.
3. A control op `SET_ANA_STATE` changes a state at run time. It stores
   the state and the change count first and sends the event to the
   admin thread second, so a host that reads the log because of the
   notification always sees the new state.
4. Two things must be fixed first, or the Linux host refuses the
   controller: **MNAN was 0**, and **NN moved** when a namespace was
   added. Both are the constant 1024 since issue #58, as in nvmet.
5. Smallest scope: static groups from the nvmetcli file, run-time state
   changes, all five states, at most 32 groups. Coordinated failover
   between processes or machines stays with the operator (§11).

## 3. Facts: kernel nvmet (the oracle)

### 3.1 Configuration and limits

| Item | Fact | Evidence |
|---|---|---|
| Group ids | 1..128. Group 1 always exists; 2..128 are made by `mkdir` | K/nvmet.h:737-738, K/configfs.c:2125 |
| State of a group, per port | default: group 1 `optimized`, all others `inaccessible` | K/configfs.c:2222-2226 |
| State names | `optimized`, `non-optimized`, `inaccessible`, `persistent-loss`, `change` (wire 1, 2, 3, 4, 0xF) | K/configfs.c:2032-2038, include/linux/nvme.h:792-796 |
| Group of a namespace | `ana_grpid`, 1..128, default 1; subsystem-wide, not per port | K/configfs.c:751, K/core.c:904 |
| Which groups are in the log | group 1 always, and every group that any port or any namespace refers to (one global counter array) | K/core.c:54, 2188, K/admin-cmd.c:588-590 |
| nvmetcli file, port side | `ports[].ana_groups[] = {"grpid": N, "ana": {"state": "<name>"}}` | P:733, 830, 866-869, 210-219 *(shape read from the dump and restore code, no real dump was read)* |
| nvmetcli file, namespace side | `namespaces[].ana_grpid = N` (an integer); the dump also writes `"ana": {"grpid": "N"}` | P:570, 623-624, 629 *(the restore reads both, P:619-624)* |
| nvmetcli's own limit | 1..1024, more than the kernel takes | P:803, 827 |
| cntlid range | `subsystems[].attr.cntlid_min` / `cntlid_max` | K/configfs.c:1526-1584, K/core.c:1915 |

### 3.2 Identify

| Field | nvmet value | Evidence |
|---|---|---|
| CMIC | MULTI_PORT \| MULTI_CTRL \| ANA (bit 3), on every NVM controller | K/admin-cmd.c:727-728 |
| OAES | NS_ATTR \| ANA_CHANGE (bit 11); both enabled until the host sets AEC | K/nvmet.h:47-48, K/admin-cmd.c:736, K/core.c:1879 |
| NN, MNAN | both 1024 | K/admin-cmd.c:770-771 |
| ANACAP | 0x1F: all five states. Bits 6 and 7 clear | K/admin-cmd.c:816 |
| ANATT | 10 seconds ("random value") | K/admin-cmd.c:817 |
| ANAGRPMAX, NANAGRPID | both 128 | K/admin-cmd.c:818-819 |
| Identify Namespace ANAGRPID | the namespace's group | K/admin-cmd.c:898 (and 1122 for CNS 08h) |
| Identify Namespace NUSE | 0 when the group is inaccessible or persistent-loss on this port, else NSZE | K/admin-cmd.c:874-881 |

### 3.3 ANA log page (LID 0x0C)

```
header, 16 bytes:  chgcnt u64 | ngrps u16 | reserved 6
per group, 32 bytes + 4 per NSID:
                   grpid u32 | nnsids u32 | chgcnt u64 | state u8 | reserved 15 | nsids u32[]
```
(include/linux/nvme.h:799-815)

| Point | Fact | Evidence |
|---|---|---|
| Order | groups by ascending id; NSIDs of the controller's subsystem only | K/admin-cmd.c:588-596, 503-507 |
| RGO (LSP bit 0) | set: `nnsids` = 0 and no NSIDs | K/admin-cmd.c:503 |
| Change count | one global u64. Every state store and every `ana_grpid` store adds 1. The header and every descriptor carry the same value | K/core.c:55, K/configfs.c:760, 2073, K/admin-cmd.c:512, 603 |
| Length check | the SGL length must equal NUMD, else SGL Data Invalid with DNR. This holds for every log page | K/admin-cmd.c:650, K/core.c:1469-1483 |
| Length | the whole transfer (NUMD) is zeroed first, then filled (since 7.4, Linux commit 29b8758b4700; before, the tail may hold old memory). A buffer that is too short gets a cut log whose `ngrps` still counts all groups | K/admin-cmd.c:578, 592-601, 611 |
| LPO | not read: the log always starts at byte 0 | no `lpo` in K/admin-cmd.c:563-615. *(run, 7.3.7)*: a read of 8208 bytes in 4 KiB pieces, the default of `nvme get-log`, gets the header again at bytes 4096 and 8192 |
| RAE | without RAE the read clears the "notice sent" mask | K/admin-cmd.c:605, K/nvmet.h:572-578 |

### 3.4 Notification and state change

| Point | Fact | Evidence |
|---|---|---|
| AEN | type Notice (2), info 0x03, log 0x0C: result `0x000C0302` | K/core.c:137-140, 268-269, include/linux/nvme.h:867 |
| Who gets it | state change: controllers of that port, all its subsystems. `ana_grpid` change: all controllers of the subsystem. Making or removing a group also sends it, without a new change count | K/core.c:257-281, K/configfs.c:763, 2093-2098, 2136-2140 |
| Masking | not sent when AEC bit 11 is clear, or when one was sent and the log was not read since | K/nvmet.h:580-585 |
| Order | under the write lock: store the state, `chgcnt++`. After the lock: queue the AEN | K/configfs.c:2071-2075 |

### 3.5 Which commands are refused

| Queue | Rule | Evidence |
|---|---|---|
| IO | every NVM command, after the namespace lookup: inaccessible → `0x302`, persistent-loss → `0x301`, change → `0x303`. Path-related status (SCT 3), **no DNR**. Commands already past the check finish | K/core.c:1245-1257, 1319-1327, include/linux/nvme.h:2236-2238 |
| IO, fabrics | not checked (Connect and the like) | K/core.c:1309-1310 |
| Admin | never refused. Identify, Get Log Page and the rest work in every state | *(inferred: `nvmet_check_ana_state` has one caller, K/core.c:1323)* |

## 4. Facts: the Linux host (the consumer)

| Step | What the host does | Evidence |
|---|---|---|
| Finds ANA | needs `nvme_core.multipath=Y` and CMIC bit 3; else ANA is not used at all | H/multipath.c:1595-1597 |
| Checks MNAN | **MNAN = 0 or MNAN > NN → "Invalid MNAN value", controller setup fails** | H/multipath.c:1602-1607, H/core.c:3790 |
| Sizes its buffer | 16 + NANAGRPID × 32 + MNAN × 4 bytes, once per Identify Controller | H/multipath.c:1614-1616 |
| Log larger than MDTS | "ANA log page size larger than MDTS", "disabling ANA support", and it goes on without ANA | H/multipath.c:1617-1622 |
| Reads the log | one Get Log Page of the whole buffer, offset 0, LSP 0 (no RGO), no RAE. A failure fails controller setup. *(run, 7.3.7)*: 8208 bytes from nvmet, read twice per connect: at setup and after the namespace scan | H/multipath.c:1011-1012, 1632-1634, H/core.c:3500-3505 |
| Parses it | refuses (WARN, `-EINVAL`): group id 0 or > ANAGRPMAX, state 0 or > 0xF, a descriptor past the buffer | H/multipath.c:892-915 |
| NSID order | expects ascending NSIDs in a descriptor | *(inferred from the merge loop, H/multipath.c:986-1001)* |
| Re-reads it | on the ANA notice; on any ANA status of an IO; after every namespace scan; when a new namespace's group is not in its copy | H/core.c:5038-5041, H/multipath.c:162-165, H/core.c:4792-4794, H/multipath.c:1521-1524 |
| Group not in the log | the path stays "ana-pending" and is not used | H/multipath.c:328-329, 1519-1525 |
| Picks a path | optimized first; non-optimized only when no optimized path is left (all three IO policies); the other states never | H/multipath.c:357-372, 416-432, 456-470 |
| On `0x301`/`0x302`/`0x303` | fails the request over to another path and re-reads the log. Not readahead and other fail-fast requests: they end with an "I/O Error (sct 0x3 / sc 0x3)" in the log *(run, 7.3.7: udev probing the disk during `change`)* | H/core.c:413-416, 421-424, H/nvme.h:860-876, H/multipath.c:147-176 |
| No usable path | IO waits if a path is in `change`, resetting or reconnecting, or if `delayed_removal_secs` is set (default 0). Otherwise, as with all paths `inaccessible`, it **fails at once** from Linux 7.4 on *(run, 7.4)*: "no available path - failing I/O". **Up to 7.3 it waits** *(run, 7.1.10 and 7.3.7)*: a live controller counts as a path in any ANA state, so with all paths `inaccessible` or `persistent-loss` IO stays queued ("no usable path - requeuing I/O") until a path is usable again, without an error and without a time limit | H/multipath.c:517-564, 596-607; changed by Linux commit 0374b39b72fe |
| Short log transfer | not noticed on TCP: the check for short data covers only `REQ_OP_READ`. The tail of the buffer stays old | H/tcp.c:693-702 |
| CMIC | kept from the first controller of the subsystem. ANA is not picked up until all its controllers are gone | H/core.c:3408, H/multipath.c:1596 |
| `change` lasts too long | one timer per controller, 2 × ANATT seconds, then "ANATT timeout, resetting controller" | H/multipath.c:1034-1037, 1065-1071 |
| Change count | not used | `grep chgcnt H/*.c H/*.h`: no match |
| Second controller of a subsystem | refused on a duplicate cntlid; shared namespaces must have equal UUID/NGUID/EUI64 | H/core.c:3356-3375, 4284-4290 |

**iotgt's MDTS of 128 KiB is not the limit.** With the numbers in §7 the
host asks for 5136 bytes. The limit in iotgt is `ADMIN_DATA_MAX` = 8 KiB
(N/lib.rs:90, N/admin.rs:72): 16 + 32 × G + 4 × 1024 ≤ 8192 gives at
most 127 groups.

## 5. iotgt today

| Area | Today | Where |
|---|---|---|
| Identify Controller | CMIC = MULTI_CTRL only; OAES = NS_ATTR; NN = MNAN = 1024 (issue #58; before, MNAN was 0 and NN the highest NSID); ANACAP, ANATT, ANAGRPMAX, NANAGRPID 0 | N/admin.rs:176, 185, 224; N/identify.rs:23, 30, 70 |
| Identify Namespace | `anagrpid` 0, NUSE = NSZE | N/admin.rs:295, 305 |
| Log pages | no 0x0C. Every page is as long as NUMD asks, zero-filled, or refused (issue #39) | `main`: N/admin.rs:386-434, 72; N/spec.rs:47-53 |
| AEN | one kind (NS_ATTR), a queue of result words, no mask, RAE ignored | N/dispatch.rs:343-365, N/admin.rs:44-61, 405-419 |
| Events | `CtrlEvent::NsChanged` only; the library hands events to the admin thread only | N/event.rs:9-17, iotgt `src/harness/mod.rs:880-884` |
| Namespace model | `nsid`, `backend`, `uuid`; table = `Arc` snapshot + generation, one Acquire load per command (the `Arc` clone per command went with issue #40) | `main`: N/subsystem.rs:32-37, 147-149, 203-213 |
| Port model | `PortConfig`, shared read-only by all threads; no ANA state | N/subsystem.rs:292-330, N/target.rs:91-104 |
| IO path | namespace lookup, then the command; no state check | N/io.rs:60-63 |
| Config file | `ana_groups`, `ana_grpid`, `cntlid_min/max` accepted and dropped | N/nvmet.rs:12-14, 110-117, 209-216 |
| Control ops | five ops; none for ANA. `list`/`LIST_NAMESPACE` show nsid and size | N/ctl.rs:101-107, 157-163; N/client.rs:371-400 |
| Status codes | no `0x301`-`0x303` | N/status.rs |
| Transports | TCP and RDMA both call `dispatch::execute`; nothing ANA-specific is needed in either | N/tcp/connection.rs:169, N/rdma/target.rs:1502 |
| Tests | `tests/multipath_caps.rs` asserts the ANA bit is clear; `tests/namespaces.rs` and `tests/control.rs` assert NN = MNAN = 1024 (issue #58); `tests/layering.rs:18-19` lists the codec modules | — |

**One subsystem on two ports today** (docs/usage.md:200-208):

| Identity | State | Good for failover? |
|---|---|---|
| Namespace UUID | from the file's `device.uuid`, else a hash of (NQN, nsid): equal in every process and on every machine (N/subsystem.rs:50-62, N/target.rs:69-71) | yes |
| NGUID, EUI64 | not served (zero everywhere) | yes |
| cntlid, one config file, ports of one transport | each port process gets its own slice (N/config.rs:186-198) | yes |
| cntlid, one config file, a TCP and an RDMA port | the slices count only the ports of the process's own transport (N/nvmet.rs:247-251): both start at 1 | **no: step 5** |
| cntlid, two separate iotgt targets | both start at 1 → the host refuses the second path | **no: step 5** |
| Data | config-file namespaces are files or block devices, opened by each process (N/nvmet.rs:327-331). `--backend memory` is private to a process | files yes, memory no |
| Run-time `ADD_NAMESPACE` | reaches one port only | operator's job |

## 6. Design choices

### 6.1 How the state reaches the IO threads

| Choice | IO-path cost | Other cost | |
|---|---|---|---|
| **A. `[AtomicU8; 33]` in `PortConfig`, indexed by group; `Namespace` gets an immutable `anagrpid`** | one relaxed load per command | the array needs a cache line of its own: every log read locks the mutex, and that must not touch the line | **recommended** |
| B. Put the state into the namespace snapshot and bump the generation | zero extra loads | the state is per port, the table per subsystem: every state change rebuilds every table | no |
| C. Send the event to every IO thread | zero loads | the library has no event path to IO threads; a window where IO threads disagree | no |

A load is what the namespace table already does for its generation
(N/subsystem.rs:146-148), so ANA adds no lock and no atomic
read-modify-write to the IO path.

### 6.2 Order: log and change count first, then the notice

```
control thread (SET_ANA_STATE)            admin thread                 IO threads
  lock the port's ANA mutex
  state[grp].store(new)   ---------------------------------------->   seen soon, no fixed point
  chgcnt += 1
  unlock
  notify(CtrlEvent::AnaChanged) --mailbox-->  each NVM controller:
                                              queue 0x000C0302 unless
                                              AEC bit 11 clear or masked
  host: Get Log Page 0x0C  ---------------->  lock, build from state +
                                              chgcnt, unlock; clear the
                                              mask unless RAE
```

The notice is made only after the admin thread takes the event from its
mailbox, and the event is sent after the stores. So a log read caused by
the notice sees the new state. An IO thread may answer `0x302` before
the notice arrives; the host then re-reads the log (§4), which is
already new. The mutex is taken on the control and admin threads only,
never on an IO thread. The admin thread sees the stores although they are
relaxed: the log is built under the same mutex as the stores. That also
holds for a log read that no event caused, such as the one after a
`0x302`.

**The reply to `SET_ANA_STATE` is not a fence.** Commands that passed the
check before still run to their end, as in nvmet. An operator who needs
the old path quiet must wait for its IO, or stop the port.

**Nor does it say that the host knows the new state.** The host learns
that port B is open only from its own log read on B, which B's notice
starts (H/core.c:5038-5041), so some time after the reply. An
ANA error on port A makes it read A's log only (H/multipath.c:162-165).
If A is closed right after B was opened, A's read can end first: the
host then sees both paths `inaccessible` and, from Linux 7.4 on, fails IO
(H/multipath.c:535-539, 604-606; older hosts keep it, §4). nvmet has the
same race. `change` on A does not remove it, only moves it to the step from `change` to
`inaccessible`. So the switch waits for the host (decision 7).

`ADD_NAMESPACE` and `REMOVE_NAMESPACE` change the log, so they raise the
change count too. The namespace table is in `Subsystem`, under a lock of
its own, so both ops hold the port's ANA mutex over the table change and
the count, and the log takes its namespace snapshot and the count under
that mutex. Else a log could have the new namespaces with the old count.
The ANA mutex is always taken before the table's lock. This is for tools
only, the Linux host does not use the count (§4): nvme-cli asks for an
atomic read with 10 retries (nvme-cli `nvme.c:639`), which can only work
if the count moves *(inferred)*. For a log with one group,
`nvme ana-log` sent one read of 4 KiB with RAE set *(run, 7.3.7)*.

### 6.3 Other choices

All recommendations here are accepted.

| Topic | Choices | Recommendation |
|---|---|---|
| Group limit | 32 (log request 5136 B) / 127 (8176 B, the most 8 KiB holds) / 128 like nvmet (needs a larger admin buffer for every admin queue) | 32 |
| NN and MNAN | constant 1024, like nvmet, and refuse NSID > 1024, which nvmet accepts (it limits only the count, K/core.c:881, K/configfs.c:930) / keep NN moving | constant: a moving NN lets the log outgrow the host's buffer, and the host then refuses it (§4 "Parses it") |
| Get Log Page length | return exactly NUMD bytes, zero-filled (a short one leaves old bytes at the host, §4); refuse a request above 8 KiB with Invalid Field, and one whose SGL length differs from NUMD as nvmet does | yes. `get_log_page` does this for every page since issue #39, so this log needs no code of its own for the length, only for LPO |
| LPO | honour it, as the discovery log does / ignore it like nvmet | honour: a tool that reads in pieces would otherwise get byte 0 again. An offset past the end is refused with Invalid Field, as the discovery log does since issue #39 |
| `change` state | set by the operator, as in nvmet / set by iotgt during a switch | operator; ANATT = 10 |
| Group of a namespace not listed on a port | `inaccessible`, as in nvmet / refuse the file | as nvmet, with a warning in the log that names the namespace and the group. `SET_ANA_STATE` takes any id 1..32, so such a group can be opened later |
| Groups in the log | group 1, the groups this port lists, and those its subsystem's namespaces use / also the groups of other ports, like nvmet | the first: a port process does not know the others. An extra group without namespaces means nothing to the host |
| CMIC.ANA | always on for NVM controllers, as in nvmet / only when the file has groups | always on: one code path |
| MULTI_PORT bit | add / leave | leave: the host does not read it *(inferred: no use in H)* |

Settled with step 3 (issue #61):

| Topic | What iotgt does |
|---|---|
| Both forms of a namespace's group in one file, with different values | `ana_grpid` wins, as in a restore, which writes it after the `ana` group (P:619-624); both must be valid |
| A group that a port lists twice, or an entry of `ana_groups` without `grpid` | the file is refused. nvmetcli takes the last one, or skips it with an error; a path could then be open that was meant closed |
| Group 1 not listed by a port | it exists and is `optimized`, as in nvmet |
| A listed group without a state | `inaccessible`, but group 1 `optimized`, as in nvmet |
| Counters of a refused command | `errors` only, as for an unknown namespace |
| Where the warning about an unlisted group is logged | in the process of each port, at start and at `ADD_NAMESPACE` |

Settled with step 4 (issue #62):

| Topic | What iotgt does |
|---|---|
| `SET_ANA_STATE` to the state the group already has | a change like any other, as in nvmet, which does not compare |
| `SET_ANA_STATE` on a group the port does not list | the group is listed from then on: it is in the log also without a namespace, as after nvmet's `mkdir` of the group |
| A notice that waits for an AER when the host clears AEC bit 11 or reads the log | it stays and answers the next AER, as in nvmet, which checks the bit and the mask only when it queues. There is never a second one beside it |

## 7. Decisions (requirements)

These were open questions with a recommendation each. The maintainer
accepted all of them on 2026-12-25.

| # | Topic | Decision | Not chosen |
|---|---|---|---|
| 1 | Scope of the first version | static groups from the file, run-time state change, all five states | static only; creating or deleting groups and moving namespaces at run time |
| 2 | Highest group id | 32. A file with a higher id is refused with a message | 127; 128 as in nvmet |
| 3 | NN and NSIDs | NN = MNAN = 1024, as in nvmet. An NSID above 1024 is refused; nvmet accepts it | any NSID, only the count limited |
| 4 | Config schema | nvmetcli's as it is (§3.1). `ana_groups` and `ana_grpid`, ignored until now, take effect | an own schema |
| 5 | Targets built from flags, without a file | group 1 `optimized`, ANA advertised | no ANA |
| 6 | Run-time interface | `ctl '{"op":"SET_ANA_STATE","grpid":1,"state":"inaccessible"}'` on the port's socket; `list` shows the states | a new subcommand |
| 7 | Switching two ports | the operator sends one `ctl` to each socket. The order matters: **open the new path, wait until every host shows it as `optimized` for every namespace of the group (`ana_state` in sysfs), then close the old one**. If a host never shows it, the old path stays open. Without the wait, or in the reverse order, a host can see no usable path for a moment, and from Linux 7.4 on IO fails at once (§4, §6.2). If both must not be open together, set the old path to `change` first, so that new IO waits, and let its running IO end (§6.2) before the new path opens. The wait before `inaccessible` stays; the old path may be in `change` for at most 2 × ANATT (§4). A switch is over when every host shows the old path as `inaccessible`: only then start the next one, or its wait can pass on an old `optimized` | a coordinator in the parent |
| 8 | A changed state over a restart | not kept: the file decides at start. A port that was closed and then restarts comes back as the file says, so whoever drives the failover changes the file or sends the op again | a state file |
| 9 | Failover between two iotgt targets | honour `attr.cntlid_min/max` and document the recipe (step 5); shared storage is the user's. Step 5 may land before steps 2-4 if a TCP + RDMA user needs it first | leave out |
| 10 | ANATT and the `change` state | 10 s; only the operator sets `change` | iotgt sets `change` during a switch |
| 11 | `run_ana.sh` in the team's test table | when a PR touches ANA or multipath, exclusive, 30 min. The table is outside this repository: a maintainer adds the row | on every PR |

## 8. Steps

Each step is one PR and leaves `cargo test` and `run_interop.sh` green.
A stock Linux host accepts the target after each of them. Each also
updates `docs/architecture.md`, and `docs/usage.md` and
`docs/nvmet-comparison.md` where it changes what they say.

```
1 NN/MNAN --> 2 log, one group --> 3 groups and IO check --> 4 run-time change --> 5 cntlid
```

| # | PR | Files | Done when |
|---|---|---|---|
| 1 | **Fix: NN = MNAN = 1024; refuse NSID > 1024.** Identify Namespace of an unused NSID up to 1024 stays all-zero | N/admin.rs, N/identify.rs, N/ctl.rs, N/config.rs (`validate_subsystems`), tests/namespaces.rs | Identify shows 1024 for both before and after `ADD_NAMESPACE`; NSID 1025 is refused in the file and by `ctl`; guest: `nvme id-ctrl` agrees |
| 2 | **Advertise ANA; every namespace in group 1, `optimized`.** New codec module `N/ana.rs` (states, log builder, RGO). Identify fields of §3.2 with ANAGRPMAX = NANAGRPID = 32, log page 0x0C with the length rules of §6.3. CMIC.ANA and the log must come together, or the host refuses the controller. The port's ANA mutex with the change count, which `ADD_NAMESPACE` and `REMOVE_NAMESPACE` raise (§6.2). OAES bit 11 waits for step 4 | N/ana.rs, N/admin.rs, N/identify.rs (fields now inside `rsvd322`), N/spec.rs, N/lib.rs, N/subsystem.rs, N/ctl.rs, the `PortConfig` literals, tests/layering.rs, tests/ana.rs (new), tests/multipath_caps.rs, testing/common/iotgt_connect.sh, CLAUDE.md (codec list) | the builder passes the host's parser rules; guest: `run_interop.sh` passes; the multipath check in `iotgt_connect.sh`, which it runs, now also requires `ana_state` = `optimized` on every path |
| 3 | **Groups and states from the file, and the IO check.** `Namespace.anagrpid`, the port's state array, `ana_groups` and `ana_grpid` in the parser, `ana_grpid` in `ADD_NAMESPACE`, statuses `0x301`-`0x303`, NUSE, the state in `list` and `LIST_NAMESPACE`. Parsing and enforcing come together, so `list` never shows a state that is not served | N/subsystem.rs, N/config.rs, N/nvmet.rs, N/target.rs, N/io.rs, N/status.rs, N/admin.rs, N/ctl.rs, N/client.rs, struct literals in N/testutil.rs, N/tcp/connection.rs, N/rdma/target.rs and tests/namespaces.rs; testing/run_ana.sh and testing/vmtest/iotgt_ana.sh (they run nvmet since issue #57; add iotgt), testing/README.md | parser tests; tests/ana.rs static cases; guest cases S1-S4; no allocation on the IO path (a count as in N/dispatch.rs:465-476) |
| 4 | **Change a state at run time.** `SET_ANA_STATE`, `CtrlEvent::AnaChanged`, OAES bit 11 (NVM controllers only: OAES is set for discovery controllers too, N/admin.rs:176) and in the AEC default (N/dispatch.rs:201, as nvmet: else a change before the host's Set Features sends no notice), the notice with mask and RAE, §6.2's order, a log line per change. Keep one pending notice at most, as `fire_ns_changed` does | N/ctl.rs, N/event.rs, N/dispatch.rs, N/admin.rs, tests/ana.rs, tests/control.rs, testing/vmtest/iotgt_ana.sh, docs/usage.md (switch recipe of decision 7), gap analysis and roadmap (close gap 2) | the run-time cases of tests/ana.rs; guest cases R1-R6 and K1 on both transports |
| 5 | **cntlids for failover across targets.** Honour `attr.cntlid_min/max`: take **one** overlap of the ranges of all subsystems the file exports, refuse one with fewer cntlids than the file has ports (an empty one too; `Registry::new` would panic on an empty slice), then cut it over **all** TCP and RDMA ports of the file. An overlap per port would not do: two ports with different overlaps can hand out the same cntlid. Recipe "two targets, one subsystem" | N/nvmet.rs, N/config.rs, tests/multi_port.rs, testing/vmtest/iotgt_ana.sh, docs/usage.md | unit: the slices of all ports are disjoint for mixed transports and mixed ranges, and an overlap that is empty or smaller than the port count is refused; guest cases T1, T2 |

Only the guest cases make step 5 wait for step 4; its code does not. If
it lands earlier (decision 9), its unit tests check it, and T1 and T2
come with step 4.

## 9. Test plan

**Unit and fuzz** (`cargo test`, free):

| Test | Step |
|---|---|
| Log builder against a Rust copy of the host's parser checks and size formula (§4), random group and namespace sets | 2 |
| Log builder against a log captured from kernel nvmet in the VM, by `testing/capture-ana-fixtures.sh`, kept in `tests/fixtures/ana/` (both exist since issue #57). Compare only the header and the descriptors, without the change count | 2 |
| `tests/layering.rs`: `ana` is sans-IO | 2 |
| Get Log Page, a table over edge values: LPO at the end (zeros) and past it (Invalid Field), NUMD 0, NUMD above 8 KiB, SGL length other than NUMD. No decoder is added, so `tests/decoder_fuzz.rs` stays as it is | 2 |
| nvmetcli parser: defaults of §3.1, both namespace forms, id 0 and > 32 refused, unknown state name refused | 3 |

**Integration** (`tests/ana.rs`, raw `Client`, TCP; in the VM by `run_cargo_test.sh`):

| Case | Expect |
|---|---|
| Identify Controller / Namespace | fields of §3.2; discovery controller: none of them, log 0x0C refused |
| Log, LSP 0 and RGO; LPO windows; NUMD larger than the log | layout of §3.3, zero tail |
| Read, Write, Flush, DSM, Write Zeroes in each of the five states | `0x302` / `0x301` / `0x303` without DNR, or success; Identify and Get Log still answer |
| State change with a parked AER | notice `0x000C0302`; the log read after it has the new state and chgcnt + 1 |
| Mask | second change before a log read: no second notice; read with RAE: still masked; read without: next change notifies |
| AEC bit 11 cleared by Set Features | no notice; the log still changes |
| State change before any Set Features | notice: bit 11 is on by default |
| `SET_ANA_STATE`: group 0, 33, unknown state | refused with a message, nothing changes |
| `SET_ANA_STATE` on a group the port did not list, used by a namespace | IO works afterwards |
| Namespace in a group the port does not list | `inaccessible`, and the group is in the log |
| `ADD_NAMESPACE` with `ana_grpid` | Identify and the log show it; chgcnt went up |
| `REMOVE_NAMESPACE` | the NSID is gone from the log; chgcnt went up |

**Guest** (`testing/run_ana.sh` → `testing/vmtest/iotgt_ana.sh`, exclusive, the
shape of `run_dhchap.sh`): a stock Linux host and nvme-cli. Every case
runs on **TCP and rxe**, and against **kernel nvmet and iotgt** except
where it says iotgt only; the script compares what the host shows, for
the groups that have namespaces. Two ports, one subsystem, a
file-backed namespace. The script runs R1-R6 against nvmet alone until
step 4 of §8 adds iotgt to them.

| # | Case | Expect |
|---|---|---|
| S1 | port A optimized, port B non-optimized | `/sys/block/nvme*c*n*/ana_state` and `nvme ana-log` agree; IO counters grow on A only |
| S2 | two namespaces in groups 1 and 2, states crossed on A and B | each namespace uses its own port |
| S3 | A inaccessible from the start | host uses B; no error |
| S4 | `nvme_core.multipath=N`: read-only at run time, so a module reload; run only when named | connect works, two block devices, no ANA use |
| R1 | **failover under `fio --verify`**: start A optimized, B inaccessible; during the run B → optimized, **wait until the host's `ana_state` of B is `optimized`**, then A → inaccessible | fio ends with 0 errors; counters move to B; dmesg has no IO error and no ANATT line |
| R2 | fail back during IO, once the host shows A as `inaccessible`: A → optimized, the same wait for A, then B → inaccessible. Then to B again, with A → `change` first (decision 7) | the same |
| R3 | preferred path: IO on A, both optimized; A → non-optimized | IO moves to B without any error status |
| R4 | A → `change` for 5 s with B live, then back; then both `change` for 5 s, then back. A goes back in between so that it stays well below 2 × ANATT, where the host resets the controller | IO goes on; in the second part it waits and resumes, no error |
| R5 | both ports `inaccessible`; then both `persistent-loss` | depends on the host (§4). From Linux 7.4 on: fio fails with IO errors, "no available path" in dmesg. Up to 7.3: IO waits, "no usable path" in dmesg, and fio ends with 0 errors once A is `optimized` again. The script accepts either, checks it to the end and prints which it saw |
| R6 | `change` kept for > 2 × ANATT | "ANATT timeout, resetting controller"; slow, run only when named |
| K1 | iotgt only: kill one iotgt port process during fio (no ANA signal) | IO continues on the other path, as before ANA |
| T1 | iotgt only: two separate targets, cntlid ranges 1-100 and 101-200 (step 5) | one multipath device, R1 passes across them |
| T2 | iotgt only: one file, a TCP and an RDMA port (step 5) | one multipath device with two paths |

**Not testable here:** two machines with shared storage; a real link
loss on real NICs; RDMA on real hardware (rxe only); hosts other than
Linux (ESXi, Windows, the SPDK initiator); dm-multipath.

## 10. Compatibility

| Change | Who notices |
|---|---|
| Every NVM controller advertises ANA; a Linux host reads the log at connect | all hosts. With one path and group 1 optimized nothing else changes. A host that stays connected over an upgrade uses ANA only after it has disconnected all controllers of the subsystem (§4) |
| The way back: a Linux host keeps CMIC from the first controller of the subsystem (§4), so it still asks a build without ANA for the log, gets Invalid Log Page with DNR, and removes the controller *(inferred)* | whoever restarts a target with an older build, or serves one NQN from an old and a new build. Disconnect all controllers of the subsystem first |
| VS stays 1.3.0, while ANA came with NVMe 1.4 *(from memory, the spec was not read)* | Linux does not check; a strict host may. Raising VS is gap 4 |
| `ana_groups` and `ana_grpid` in a file take effect | a file saved from nvmet with a group left `inaccessible` now refuses IO on that port, as on nvmet |
| NN is 1024; NSID > 1024 refused | a file or script that uses a higher NSID, also a file that nvmet accepts |
| A group id above 32 is refused | a file made for nvmet with ids 33..128 |
| Group id 0 is refused | a file saved on a kernel whose nvmet has no ANA: nvmetcli then writes `"ana_grpid": 0` for every namespace (P:582-589). Remove the key, or set it to 1 |
| `LIST_NAMESPACE` and `list` gain fields | nothing breaks: additions only |
| `cntlid_min/max` take effect (step 5) | a file that sets them: the range narrows as asked |
| A file is refused if the overlap of its subsystems' cntlid ranges has fewer cntlids than the file has ports (step 5) | such a file made for nvmet, which keeps one range per subsystem and accepts it (K/configfs.c:1532-1579, K/core.c:1915) |

## 11. Out of scope

- Deciding when to fail over, and switching several ports or machines
  as one action: a cluster manager's job.
- Creating or deleting groups, or moving a namespace to another group,
  at run time.
- A timer per group, or an automatic `change` around a switch.
- Keeping a changed state over a restart.
- More than 32 groups; the MULTI_PORT bit; Identify CNS 08h.
- The other rows of gap 4 and 5 that sit near this work: RAE for the
  changed-namespace log, the AER limit, live port and subsystem config.
- Found on the way and fixed since: Get Log Page returned fewer bytes
  than asked without an error (issue #39), and `NsCache::get` cloned an
  `Arc` for every IO command, an atomic read-modify-write on the IO
  path (issue #40).

## 12. Not checked

- No iotgt run was made for this file; the guest cases of §9 are the
  check. nvmet and the Linux host were run (issue #57), but only for what
  those cases look at: not the AEN mask, RAE, the length check or
  `ana_grpid` changes at run time.
- The nvmetcli JSON shapes come from its dump code, not from a saved
  file of a live nvmet.
- Two processes writing one file with O_DIRECT (the library's file
  backend) under failover: expected to be safe because the host sends a
  block to one path at a time, but only case R1 will show it.
- Hosts other than Linux, and Linux older than 7.1.

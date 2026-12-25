# nvmet_failure1.sh — kernel nvmet's lost Failure1, for the guest tests that
# compare a refused DH-HMAC-CHAP exchange on nvmet with one on iotgt-nvme.
# Sourced, not executed.
#
# When nvmet refuses an exchange, the AUTH_RECEIVE that carries its Failure1
# also declares a fatal error (nvmet_ctrl_fatal_error), and the work that
# queues shuts the controller's sockets without waiting for the answer to be
# sent: nvmet-tcp only queues the answer when the command completes. Since
# Linux 6.6 the work is even queued first ("nvmet-auth: complete a request
# only after freeing the dhchap pointers"); 7.4 is the same. When the work
# runs before the last send, the host gets nothing, or the start of the
# answer. It is still connecting, so the closed socket starts no error
# recovery: the command waits for the admin timeout, and the connect ends
# with a path error (status 880, EIO) in place of the rejected key. About 1
# connect in 100 on a machine under load (issue #54).

# nvmet_lost_failure1 KMSG: is the kernel log section KMSG of one connect
# that case? nvmet says it wrote the Failure1, and nvme-tcp says the command
# that asked for it timed out. Only kernel nvmet prints the first line, and
# only a connect that got no answer the other two. A kernel with
# CONFIG_NVME_VERBOSE_ERRORS names the command.
nvmet_lost_failure1() {
    grep -qE '^nvmet: ctrl [0-9]+ qid 0 failure1 \([0-9a-f]+\)$' "$1" &&
        grep -qE '^nvme nvme[0-9]+: I/O tag [0-9]+ \([0-9a-f]+\) type 4 opcode 0x7f \((Fabrics Cmd|Authentication Receive)\) QID 0 timeout$' "$1" &&
        grep -qE '^nvme nvme[0-9]+: qid 0 failed to receive (challenge|success1), nvme status 880$' "$1"
}

# nvmet_lost_failure1_selftest FILE: nvmet_lost_failure1 on kernel log
# sections shortened from logs of Linux 7.3.7, written to FILE; status 1
# when it is wrong about one. The race itself cannot be forced without a
# kernel module.
nvmet_lost_failure1_selftest() {
    local lost answered
    # Host 4 of iotgt_tls.sh with --concat, the null DH group on nvmet.
    lost='nvmet: Created nvm controller 1 for subsystem nqn.2026-12.io.iotgt:tls-accept for NQN nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-555555555554 with DH-HMAC-CHAP.
nvmet: ctrl 1 qid 0 failure1 (3)
nvmet: ctrl 1 fatal error occurred!
nvme nvme0: I/O tag 11 (000b) type 4 opcode 0x7f (Fabrics Cmd) QID 0 timeout
nvme nvme0: failed to send request -32
nvme nvme0: qid 0 auth_send failed with status 880
nvme nvme0: qid 0 failed to receive challenge, nvme status 880
nvme nvme0: qid 0: authentication failed, error 880
nvme nvme0: failed to connect queue: 0 ret=880'
    answered='nvmet: Created nvm controller 1 for subsystem nqn.2026-12.io.iotgt:tls-accept for NQN nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-555555555554 with DH-HMAC-CHAP.
nvmet: ctrl 1 qid 0 failure1 (3)
nvmet: ctrl 1 fatal error occurred!
nvme nvme0: qid 0: authentication failed, error -129
nvme nvme0: failed to connect queue: 0 ret=-129'
    printf '%s\n' "$lost" > "$1"
    nvmet_lost_failure1 "$1" || return 1
    # A wrong secret (iotgt_dhchap.sh): the Failure1 stands for the Success1.
    sed 's/receive challenge/receive success1/; s/failure1 (3)/failure1 (1)/' <<<"$lost" > "$1"
    nvmet_lost_failure1 "$1" || return 1
    # The host's line with CONFIG_NVME_VERBOSE_ERRORS (not recorded).
    printf '%s\n' "${lost/(Fabrics Cmd)/(Authentication Receive)}" > "$1"
    nvmet_lost_failure1 "$1" || return 1
    # The Failure1 arrived.
    printf '%s\n' "$answered" > "$1"
    ! nvmet_lost_failure1 "$1" || return 1
    # A target that wrote no Failure1 and did not answer: not this race, and
    # what iotgt-nvme would show if it were slow.
    grep -v failure1 <<<"$lost" > "$1"
    ! nvmet_lost_failure1 "$1"
}

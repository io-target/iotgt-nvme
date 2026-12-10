#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# vmtest-desc: iotgt NVMe/TCP fio data-integrity verify (target on host)
# vmtest-requires: root nvme-cli fio
#
#   iotgt-nvme/testing/run_interop.sh "$PWD/iotgt-nvme/testing/vmtest/iotgt_fio.sh"
set -eu

. "$(dirname "$0")/../common/vt.sh"
vt_require_root
vt_install_trap

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../common/iotgt_connect.sh"

iotgt_run_m5
iotgt_mark "PASS fio-verify"

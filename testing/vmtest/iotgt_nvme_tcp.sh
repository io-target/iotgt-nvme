#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# vmtest-desc: iotgt NVMe/TCP M4-M8 matrix (target on host)
# vmtest-requires: root nvme-cli fio
#
#   iotgt-nvme/testing/run_interop.sh                 # the default test
#   iotgt-nvme/testing/run_interop.sh iotgt_nvme_tcp
#
# or straight into the VM, against a target you started yourself:
#
#   iotgt-nvme/testing/common/runner.sh iotgt-nvme/testing/vmtest/iotgt_nvme_tcp.sh
set -eu

. "$(dirname "$0")/../common/vt.sh"
vt_require_root
vt_install_trap

# The test logic is a sourced library under iotgt-nvme/testing/common/. Living in
# the iotgt tree means we can find it relative to ourselves -- no 9p
# marker lookup for the checkout path, which a stub in tests/ needs.
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../common/iotgt_connect.sh"

# IOTGT_MILESTONE picks the stage set (m4/m5/m7/m8/fs/all), as the
# tests/ stub did.
iotgt_run_"${IOTGT_MILESTONE:-all}"

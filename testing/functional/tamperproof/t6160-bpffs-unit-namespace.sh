#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6160 -- a systemd unit with PrivateTmp=yes gets a mount namespace of
# its own, copies /run and the private bpffs below it into it, and
# unmounts parts of the copy. The unmount guard goes by the mount the
# bootstrap recorded, not by a device number, so the copy is the unit's
# to drop: the unit exits 0, an unshare -m --propagation private shell
# unmounts its copy of /run, and neither moves BpffsUmountAbove or
# enforcement.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v systemd-run >/dev/null 2>&1 || test_skip_all "no systemd-run"
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
C=helper/test-bpf-cmd
[ -x "$C" ] || test_skip_all "test-bpf-cmd helper not built"
B=/run/shirudo/bpffs
mountpoint -q "$B" || test_skip_all "no private bpffs"

counter() {
	"$SHIRUDO_BIN" status --json 2>/dev/null |
		python3 -c "import json,sys; print(json.load(sys.stdin)[\"tamper_attempts\"][\"counters\"][\"$1\"])"
}

enforcing() {
	mountpoint -q "$B" && [ "$(./$C LINK_CREATE)" = "errno=13" ]
}

# The unit's namespace copies /run, so the unmount of the old tree
# cannot reach the mount the record names, and the guard leaves it.
test_expect_success 'a unit with a private mount namespace starts' '
	before=$(counter BpffsUmountAbove) &&
	systemd-run --wait --pipe --collect \
		-p DefaultDependencies=no -p PrivateTmp=yes true &&
	[ "$(counter BpffsUmountAbove)" = "$before" ] &&
	enforcing
'

# The same from a shell, the issue's reproduction: the copy goes and the
# host's mount stays.
test_expect_success 'a private namespace unmounts its copy of /run' '
	before=$(counter BpffsUmountAbove) &&
	unshare --mount --propagation private sh -c "umount -l /run" &&
	[ "$(counter BpffsUmountAbove)" = "$before" ] &&
	enforcing
'

test_done

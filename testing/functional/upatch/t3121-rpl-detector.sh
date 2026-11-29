#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- the CVE-2026-63984 RPL detector of upatches/kernel-cve. The
# detector attaches an fentry program to ipv6_rpl_srh_decompress() and
# counts every call in activity, and every call whose n + 1 exceeds 127
# in hits. RPL headers over a veth pair drive the call: a header of 127
# addresses reaches the function once the receiving interface enables
# RPL, while the fixed kernel drops a header of 128 addresses before the
# call, so on this kernel hits stays quiet.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v ip >/dev/null 2>&1 || test_skip_all "no ip"
# ipv6_rpl_srh_rcv() is built with CONFIG_IPV6 and reads a sysctl, so the
# path only exists in a kernel that has both IPv6 and sysctl.
[ -e /proc/sys/net/ipv6/conf/all/rpl_seg_enabled ] ||
	test_skip_all "kernel has no RPL segment routing sysctl"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=cve-2026-63984-rpl-detector
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
WORK=$(mktemp -d)
NS_SEND="rpl-send.$$"
NS_RECV="rpl-recv.$$"
IF_SEND="rpl0$$"
IF_RECV="rpl1$$"
SRC=fd00:1::1
DST=fd00:2::2

cleanup() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck \
			>/dev/null 2>&1 || true
	fi
	ip netns del "$NS_SEND" >/dev/null 2>&1 || true
	ip netns del "$NS_RECV" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD"; do
	[ -s "$fixture" ] || test_skip_all "missing rpl-detector fixture: $fixture"
done

# n is derived from the wire header as
# ((hdrlen << 3) - pad - (16 - cmpre)) / (16 - cmpri). A compressed
# header carries 128 one-byte segments in 16 eight-byte units, which is
# short enough for the wire and makes n = 126 with cmpre = 14 or n = 127
# with cmpre = 15.
cat >"$WORK/send.py" <<'PY'
import ipaddress
import socket
import struct
import sys

n = int(sys.argv[1])
src = ipaddress.IPv6Address(sys.argv[2]).packed
dst = ipaddress.IPv6Address(sys.argv[3]).packed
cmpri = 15
cmpre = 15 if n == 127 else 14

assert (16 << 3) - (16 - cmpre) == n, n
assert n + 1 == 127 or n + 1 == 128, n

# struct ipv6_rpl_sr_hdr: nexthdr, hdrlen, type, segments_left, then
# cmpre, cmpri, reserved and pad in one host-order word.
rh = struct.pack("!BBBB", 59, 16, 3, n + 1) + \
    struct.pack("<I", cmpre | (cmpri << 4))
data = bytearray(dst[-1:] * 128)
data[n * (16 - cmpri):] = dst[-(16 - cmpre):]

ip6 = struct.pack("!BBHHBB", 0x60, 0, 0, len(rh) + len(data), 43, 64) + \
    src + dst
sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
# The buffer carries the IPv6 header; Linux's IPV6_HDRINCL is 36.
sock.setsockopt(socket.IPPROTO_IPV6, 36, 1)
sock.sendto(ip6 + rh + data, (str(ipaddress.IPv6Address(dst)), 0, 0, 0))
PY

# The per-cpu counters are summed across CPUs under "sum" in the map JSON.
read_count() {
	"$SHIRUDO_BIN" upatch get "$NAME" --json |
		python3 -c 'import json, sys
doc = json.load(sys.stdin)
m = next(x for x in doc["upatch"]["maps"] if x["name"] == sys.argv[1])
print(int(m["entries"][0]["sum"], 0))' "$1"
}

wait_count_above() {
	local i=0 value

	while [ "$i" -lt 50 ]; do
		value=$(read_count "$1") || return 1
		[ "$value" -gt "$2" ] || { i=$((i + 1)); sleep 0.1; continue; }
		printf '%s\n' "$value"
		return 0
	done
	return 1
}

setup_veth() {
	local peer_mac

	ip netns add "$NS_SEND" &&
	ip netns add "$NS_RECV" &&
	ip link add "$IF_SEND" type veth peer name "$IF_RECV" &&
	ip link set "$IF_SEND" netns "$NS_SEND" &&
	ip link set "$IF_RECV" netns "$NS_RECV" &&
	ip -n "$NS_SEND" link set "$IF_SEND" up &&
	ip -n "$NS_RECV" link set "$IF_RECV" up &&
	ip -n "$NS_SEND" -6 addr add "$SRC/64" nodad dev "$IF_SEND" &&
	ip -n "$NS_RECV" -6 addr add "$DST/64" nodad dev "$IF_RECV" &&
	ip -n "$NS_SEND" -6 route add "$DST/128" dev "$IF_SEND" &&
	peer_mac=$(ip -n "$NS_RECV" -o link show dev "$IF_RECV" |
		sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p') &&
	[ -n "$peer_mac" ] &&
	ip -n "$NS_SEND" neigh add "$DST" lladdr "$peer_mac" \
		dev "$IF_SEND"
}

enable_rpl() {
	ip netns exec "$NS_RECV" sh -c '
		printf 1 >/proc/sys/net/ipv6/conf/all/rpl_seg_enabled &&
		printf 1 >/proc/sys/net/ipv6/conf/'"$IF_RECV"'/rpl_seg_enabled'
}

# The source address and the route to the destination live in the sender
# namespace, so the socket has to be created in it.
send_header() {
	ip netns exec "$NS_SEND" python3 "$WORK/send.py" "$@"
}

test_expect_success 'the detector loads and pins an fentry program' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck >"$WORK/load.log" 2>&1 &&
	[ -e "$PIN" ] &&
	grep -q "program 0 (fentry) pinned at $PIN" "$WORK/load.log" &&
	"$SHIRUDO_BIN" upatch get "$NAME" --json >"$WORK/get.json" &&
	python3 - "$WORK/get.json" <<'"'"'PY'"'"'
import json
import sys
upatch = json.load(open(sys.argv[1], encoding="utf-8"))["upatch"]
program = upatch["programs"][0]
assert program["location"] == "fentry/ipv6_rpl_srh_decompress", program
PY
'

test_expect_success 'a veth pair reaches the receiving namespace' '
	setup_veth
'

test_expect_success 'a header whose segment routing is off moves nothing' '
	activity_before=$(read_count activity) &&
	send_header 126 "$SRC" "$DST" &&
	sleep 1 &&
	[ "$(read_count activity)" = "$activity_before" ]
'

test_expect_success 'a 127-address header moves activity with hits quiet' '
	enable_rpl &&
	hits_before=$(read_count hits) &&
	activity_before=$(read_count activity) &&
	send_header 126 "$SRC" "$DST" &&
	activity_after=$(wait_count_above activity "$activity_before") &&
	[ "$(read_count hits)" = "$hits_before" ] &&
	[ "$activity_after" -gt "$activity_before" ]
'

# ipv6_rpl_srh_rcv() drops a header whose n + 1 exceeds 127 before it
# calls the function the detector watches. A kernel without the fix does
# call it, and the detector's hits counter is what reports that.
test_expect_success 'a 128-address header is dropped before the call' '
	activity_before=$(read_count activity) &&
	send_header 127 "$SRC" "$DST" &&
	sleep 1 &&
	[ "$(read_count activity)" = "$activity_before" ]
'

test_expect_success 'the detector unloads' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 &&
	[ ! -e "$PIN" ]
'

test_done

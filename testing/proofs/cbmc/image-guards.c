// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * guard_name_matches() and guard_map_check() of util/identity.c: a name is
 * the one an object keeps when its first BPF_OBJ_NAME_LEN - 1 bytes are
 * equal; a map behind a descriptor is accepted exactly when the kernel
 * reports an id, the expected type, sizes, entries and flags, and that
 * name, a failed read is its -errno, and the id is written only on a
 * match. bpf_map_get_info_by_fd() is modelled, not proven.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/identity.c"

static struct bpf_map_info *kernel_info;
static int read_err;

int bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info, __u32 *len)
{
	if (read_err) {
		errno = read_err;
		return -1;
	}
	*info = *kernel_info;
	return 0;
}

/* The name contract of guard_name_matches(), by its definition. */
static bool name_is(const char *name, const char *full)
{
	size_t n = strnlen(name, BPF_OBJ_NAME_LEN);

	return n < BPF_OBJ_NAME_LEN &&
	       n == strnlen(full, BPF_OBJ_NAME_LEN - 1) &&
	       !memcmp(name, full, n);
}

static void name_match(void)
{
	char name[BPF_OBJ_NAME_LEN], full[BPF_OBJ_NAME_LEN];

	__CPROVER_assert(guard_name_matches(name, full) == name_is(name, full),
			 "the name, by its definition");
}

static void map_check(void)
{
	struct bpf_map_info info;
	struct guard_map expected;
	char name[BPF_OBJ_NAME_LEN];
	__u32 id = 0x5a5a5a5a;
	bool bad;
	int ret;

	int err;

	__CPROVER_assume(err >= 0);
	read_err = err;
	expected.name = name;
	kernel_info = &info;
	ret = guard_map_check(0, &expected, &id);
	if (read_err) {
		__CPROVER_assert(ret == -read_err, "the read error");
		__CPROVER_assert(id == 0x5a5a5a5a, "the id is written only on a match");
		return;
	}
	bad = !info.id || info.type != expected.type ||
	      info.key_size != expected.key_size ||
	      info.value_size != expected.value_size ||
	      info.max_entries != expected.max_entries ||
	      info.map_flags != expected.flags ||
	      !name_is(info.name, name);
	if (bad) {
		__CPROVER_assert(ret == -EPROTO, "a map that differs");
		__CPROVER_assert(id == 0x5a5a5a5a, "the id is written only on a match");
		return;
	}
	__CPROVER_assert(ret == 0, "the map is the expected one");
	__CPROVER_assert(id == info.id, "the map's id");
	__CPROVER_assert(guard_map_check(0, &expected, NULL) == 0,
			 "no id out-parameter");
}

void harness(void)
{
	name_match();
	map_check();
}

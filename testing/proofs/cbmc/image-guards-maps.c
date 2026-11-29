// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * guard_map_ids() of util/image_guards.c: it reads every guard map of the
 * table in order and returns their ids, the -errno of a pin that does not
 * open or of a map that cannot be read, or -EPROTO of a map that differs,
 * and leaves the ids from the first failure on alone.
 * bpf_obj_get(), bpf_map_get_info_by_fd() and close() are modelled, not
 * proven.
 */

#include <errno.h>
#include <stdbool.h>
#include <unistd.h>

#include "proof.h"
#include "../../../util/identity.c"
#include "../../../util/image_guards.c"

/* The failure paths only log; the harness needs no journal. */
void pr_err(const char *fmt, ...)
{
	(void)fmt;
}

static struct bpf_map_info fake_info[GUARD_MAP_COUNT];
static int open_fail_at, info_fail_at;
static int opens;

int bpf_obj_get(const char *path)
{
	int at = opens++;

	if (at == open_fail_at) {
		errno = EIO;
		return -1;
	}
	return at + 1;
}

int close(int fd)
{
	(void)fd;
	return 0;
}

int bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info, __u32 *len)
{
	int at = fd - 1;

	if (at == info_fail_at) {
		errno = EIO;
		return -1;
	}
	*info = fake_info[at];
	return 0;
}

static void map_ids(void)
{
	struct bpf_map_info *in;
	const struct guard_map *g;
	__u32 got[GUARD_MAP_COUNT];
	size_t i, n;
	int bad, kind, ret, want;

	__CPROVER_assume(bad >= 0 && bad <= GUARD_MAP_COUNT);
	__CPROVER_assume(kind >= 0 && kind <= 3);
	for (i = 0; i < GUARD_MAP_COUNT; i++) {
		in = &fake_info[i];
		g = &shirudo_guard_maps[i];
		memset(in, 0, sizeof(*in));
		in->id = (__u32)i + 1;
		in->type = g->type;
		in->key_size = g->key_size;
		in->value_size = g->value_size;
		in->max_entries = g->max_entries;
		in->map_flags = g->flags;
		n = strlen(g->name);
		if (n > BPF_OBJ_NAME_LEN - 1)
			n = BPF_OBJ_NAME_LEN - 1;
		memcpy(in->name, g->name, n);
		in->name[n] = '\0';
		got[i] = 0x5a5a5a5a;
	}
	if (kind == 2 && bad < GUARD_MAP_COUNT)
		fake_info[bad].type++;

	open_fail_at = kind == 0 && bad < GUARD_MAP_COUNT ? bad : GUARD_MAP_COUNT;
	info_fail_at = kind == 1 && bad < GUARD_MAP_COUNT ? bad : GUARD_MAP_COUNT;
	opens = 0;
	ret = guard_map_ids(got);
	if (bad < GUARD_MAP_COUNT && kind < 3) {
		want = kind == 2 ? -EPROTO : -EIO;
		__CPROVER_assert(ret == want, "the first failing map");
		for (i = 0; i < GUARD_MAP_COUNT; i++) {
			if (i < (size_t)bad)
				__CPROVER_assert(got[i] == (__u32)i + 1,
						 "an id before the failure");
			else
				__CPROVER_assert(got[i] == 0x5a5a5a5a,
						 "an id from the failure on");
		}
		return;
	}
	__CPROVER_assert(ret == 0, "every map read");
	for (i = 0; i < GUARD_MAP_COUNT; i++)
		__CPROVER_assert(got[i] == (__u32)i + 1, "every id");
}

void harness(void)
{
	map_ids();
}

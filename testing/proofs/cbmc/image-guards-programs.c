// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * guard_program_maps() of util/image_guards.c: every map a program
 * references whose name is one of the guard table's must carry the id
 * the table recorded for it, and a map that cannot be opened or read is
 * its -errno. bpf_map_get_fd_by_id(), bpf_map_get_info_by_fd() and
 * close() are modelled, not proven.
 */

#include <errno.h>
#include <stdbool.h>
#include <unistd.h>

#include "proof.h"
#include "../../../util/identity.c"
#include "../../../util/image_guards.c"

static struct bpf_map_info fake_info;
static int open_fail_at, info_fail_at;
static int opens;

int bpf_map_get_fd_by_id(__u32 id)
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
	return 0;
}

int bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info, __u32 *len)
{
	int at = fd - 1;

	if (at == info_fail_at) {
		errno = EIO;
		return -1;
	}
	*info = fake_info;
	return 0;
}

/* One program of nr maps with fake_info, expected and the fail points. */
static int run_case(__u32 nr, int guard, __u32 id, __u32 exp,
		    int bad_open, int bad_info)
{
	struct bpf_prog_info program = { .nr_map_ids = nr };
	struct bpf_map_info info = {};
	__u32 map_ids[16] = {}, expected[GUARD_MAP_COUNT] = {};
	size_t n;

	__CPROVER_assume(guard >= -1 && guard < GUARD_MAP_COUNT);
	if (guard >= 0) {
		expected[guard] = exp;
		n = strlen(shirudo_guard_maps[guard].name);
		if (n > BPF_OBJ_NAME_LEN - 1)
			n = BPF_OBJ_NAME_LEN - 1;
		memcpy(info.name, shirudo_guard_maps[guard].name, n);
		info.name[n] = '\0';
	} else {
		memset(info.name, 'x', BPF_OBJ_NAME_LEN - 1);
		info.name[BPF_OBJ_NAME_LEN - 1] = '\0';
	}
	info.id = id;
	fake_info = info;
	open_fail_at = bad_open;
	info_fail_at = bad_info;
	opens = 0;
	return guard_program_maps(&program, map_ids, expected);
}

static void program_maps(void)
{
	__CPROVER_assert(run_case(1, GUARD_IDENTITY, 7, 7, 16, 16) == 0,
			 "a guard map with its id");
	__CPROVER_assert(run_case(1, GUARD_IDENTITY, 7, 8, 16, 16) == -EPROTO,
			 "a guard map with another id");
	__CPROVER_assert(run_case(3, GUARD_UNLINK_GRANT, 9, 8, 16, 16) == -EPROTO,
			 "a guard map with a name past BPF_OBJ_NAME_LEN");
	__CPROVER_assert(run_case(1, -1, 7, 8, 16, 16) == 0,
			 "a name that is no guard's");
	__CPROVER_assert(run_case(0, GUARD_IDENTITY, 7, 8, 16, 16) == 0,
			 "a program without a map");
	__CPROVER_assert(run_case(1, GUARD_IDENTITY, 7, 7, 0, 16) == -EIO,
			 "a map that cannot be opened");
	__CPROVER_assert(run_case(3, GUARD_IDENTITY, 7, 7, 16, 1) == -EIO,
			 "a map that cannot be read");
}

void harness(void)
{
	program_maps();
}

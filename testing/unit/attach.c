// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>

#include "unit.h"
#include "../../builtin-upatch.c"

#define MESSAGE_CAP	sizeof(((struct op_report *)0)->message)

static void e2big_names_the_hook(void)
{
	struct prog_spec spec = {};
	char msg[MESSAGE_CAP];

	memcpy(spec.target, "file_open", sizeof("file_open"));
	EXPECT_STREQ(cat_from_attach_err(-E2BIG), "hook_full");
	attach_fail_message(msg, sizeof(msg), -E2BIG, &spec);
	EXPECT_STREQ(msg, "hook full: file_open has no free slots");
}

static void other_attach_errors_keep_their_category(void)
{
	struct prog_spec spec = {};
	char msg[MESSAGE_CAP];

	memcpy(spec.target, "file_open", sizeof("file_open"));
	EXPECT_STREQ(cat_from_attach_err(-ENOENT), "attach_target_missing");
	EXPECT_STREQ(cat_from_attach_err(-ESTALE), "binary_mismatch");
	EXPECT_STREQ(cat_from_attach_err(-EACCES), "lsm_denied");
	EXPECT_STREQ(cat_from_attach_err(-EINVAL), "unknown");
	attach_fail_message(msg, sizeof(msg), -ENOENT, &spec);
	EXPECT_STREQ(msg, "attach or pin failed");
	attach_fail_message(msg, sizeof(msg), -E2BIG, NULL);
	EXPECT_STREQ(msg, "attach or pin failed");
}

static const struct unit_case cases[] = {
	UNIT_CASE(e2big_names_the_hook),
	UNIT_CASE(other_attach_errors_keep_their_category),
	{}
};

UNIT_SUITE(attach, cases);

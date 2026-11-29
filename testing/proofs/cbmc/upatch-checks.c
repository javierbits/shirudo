// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * upatch_name_signed(), upatch_member_valid() and prog_specs_xdp_classes()
 * of util/upatch.c: a name is signed exactly when the signed copy equals
 * the header's, an archive member is valid exactly when its name is and
 * its payload is 32 bytes of hex, and the XDP class mask is the OR of the
 * XDP programs' masks. The name and hex parsers are upatch-name's and
 * hex's.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/upatch.c"

static const char hex64[] =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const char hex63[] =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e";
static const char hex65[] =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0";
static const char hex_bad[] =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1g";

static void member(void)
{
	__CPROVER_assert(upatch_member_valid("name", hex64),
			 "a valid name and digest");
	__CPROVER_assert(upatch_member_valid("a.b-c_d", hex64),
			 "every allowed name character");
	__CPROVER_assert(!upatch_member_valid(NULL, hex64), "no name");
	__CPROVER_assert(!upatch_member_valid("", hex64), "an empty name");
	__CPROVER_assert(!upatch_member_valid(".x", hex64), "a leading dot");
	__CPROVER_assert(!upatch_member_valid("a/b", hex64), "a separator");
	__CPROVER_assert(!upatch_member_valid("name", NULL), "no digest");
	__CPROVER_assert(!upatch_member_valid("name", hex63),
			 "a short digest");
	__CPROVER_assert(!upatch_member_valid("name", hex65),
			 "a long digest");
	__CPROVER_assert(!upatch_member_valid("name", hex_bad),
			 "a non-hex digest");
}

static void signed_name(void)
{
	static char header[UPATCH_NAME_MAX], signed_copy[UPATCH_NAME_MAX];
	static const __u8 map[1];
	struct upatch u = {};

	memcpy(header, "cve-2026-31431", sizeof("cve-2026-31431"));
	memcpy(signed_copy, header, UPATCH_NAME_MAX);
	memcpy(u.hdr.name, header, UPATCH_NAME_MAX);
	u.map = map;
	u.signed_name = signed_copy;
	__CPROVER_assert(upatch_name_signed(&u), "the signed name");

	signed_copy[sizeof("cve-2026-31431") - 2] = 'X';
	__CPROVER_assert(!upatch_name_signed(&u), "another signed name");
	signed_copy[sizeof("cve-2026-31431") - 2] = header[sizeof("cve-2026-31431") - 2];

	u.signed_name = NULL;
	__CPROVER_assert(!upatch_name_signed(&u), "no signed name");
	u.signed_name = signed_copy;
	u.map = NULL;
	__CPROVER_assert(!upatch_name_signed(&u), "no map");
}

static void xdp_classes(void)
{
	struct prog_spec specs[4];
	__u32 nr, want = 0, i;

	__CPROVER_assume(nr <= 4);
	for (i = 0; i < nr; i++)
		if (specs[i].kind == UPATCH_ATTACH_XDP)
			want |= specs[i].device_classes;
	__CPROVER_assert(prog_specs_xdp_classes(specs, nr) == want,
			 "the OR of the XDP programs' masks");
}

void harness(void)
{
	member();
	signed_name();
	xdp_classes();
}

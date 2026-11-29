// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * seal_same(), seal_inherit() and seal_fsealed() of util/seal.c, against
 * an in-memory xattr: a parent's 64-byte label authorizes a child with
 * the same one, a missing or other-sized label none, inherit copies the
 * parent's label or reports the read or write error, and sealed is true
 * for a label of any size. The kernel's fgetxattr()/fsetxattr() are
 * modelled, not proven.
 */

#include <errno.h>
#include <stdbool.h>
#include <sys/xattr.h>

#define PROOF_MEMCPY_BYTEWISE
#include "proof.h"
#include "seal.h"

#define SEAL_LABEL_LEN	(sizeof(SEAL_LABEL) - 1)

struct fake_xattr {
	ssize_t	len;		/* -1 for an error, else the stored size */
	int	err;
	bool	write_fails;
	char	bytes[SEAL_LABEL_LEN + 2];
};

#define FAKE_FDS	4
static struct fake_xattr fake[FAKE_FDS];

static struct fake_xattr *entry(int fd)
{
	if (fd < 0 || fd >= FAKE_FDS) {
		errno = EBADF;
		return NULL;
	}
	return &fake[fd];
}

ssize_t fgetxattr(int fd, const char *name, void *value, size_t size)
{
	struct fake_xattr *x = entry(fd);

	if (!x)
		return -1;
	if (x->len < 0) {
		errno = x->err;
		return -1;
	}
	if (!value && !size)
		return x->len;
	if (size < (size_t)x->len) {
		errno = ERANGE;
		return -1;
	}
	if (x->len)
		memcpy(value, x->bytes, (size_t)x->len);
	return x->len;
}

int fsetxattr(int fd, const char *name, const void *value, size_t size,
	      int flags)
{
	struct fake_xattr *x = entry(fd);

	if (!x)
		return -1;
	if (x->write_fails) {
		errno = x->err;
		return -1;
	}
	memcpy(x->bytes, value, size);
	x->len = (ssize_t)size;
	return 0;
}

#include "../../../util/seal.c"

/* seal_label_len(), as the seal reads it: a label of exactly this size. */
static ssize_t effective_len(ssize_t raw, int err)
{
	if (raw >= 0)
		return raw == (ssize_t)SEAL_LABEL_LEN ? raw : 0;
	if (err == ENODATA || err == ENOTSUP || err == ERANGE)
		return 0;
	return -(ssize_t)err;
}

/* A parent and child label of any stored size, error or set failure. */
static void any_table(void)
{
	size_t i;

	for (i = 0; i < 2; i++) {
		char *bytes = any_bytes(SEAL_LABEL_LEN);
		ssize_t len;
		int err;
		bool fails;

		__CPROVER_assume(len >= -1 && len <= (ssize_t)(SEAL_LABEL_LEN + 2));
		__CPROVER_assume(err > 0 && err <= 4095);
		fake[i].len = len;
		fake[i].err = err;
		fake[i].write_fails = fails;
		if (len > 0)
			memcpy(fake[i].bytes, bytes, SEAL_LABEL_LEN);
	}
}

static void same(void)
{
	ssize_t p, o, want;
	int ret;

	any_table();
	p = effective_len(fake[0].len, fake[0].err);
	ret = seal_same(0, 1);
	if (p <= 0) {
		__CPROVER_assert(ret == (int)p, "the parent's error or no label");
		return;
	}
	o = effective_len(fake[1].len, fake[1].err);
	if (o < 0)
		want = o;
	else if (o == p &&
		 !memcmp(fake[0].bytes, fake[1].bytes, (size_t)p))
		want = 0;
	else
		want = -EPERM;
	__CPROVER_assert(ret == (int)want, "the label comparison");
}

static void inherit(void)
{
	ssize_t p, o;
	int ret;

	any_table();
	p = effective_len(fake[0].len, fake[0].err);
	ret = seal_inherit(0, 1);
	if (p <= 0) {
		__CPROVER_assert(ret == (int)p, "the parent's error or no label");
		return;
	}
	o = effective_len(fake[1].len, fake[1].err);
	if (o < 0) {
		__CPROVER_assert(ret == (int)o, "the child's error");
		return;
	}
	if (o == p && !memcmp(fake[0].bytes, fake[1].bytes, (size_t)p)) {
		__CPROVER_assert(ret == 0, "nothing to copy");
		return;
	}
	if (fake[1].write_fails) {
		__CPROVER_assert(ret == -fake[1].err, "the write error");
		return;
	}
	__CPROVER_assert(ret == 0, "the label is written");
	__CPROVER_assert(fake[1].len == p, "the parent's length");
	__CPROVER_assert(!memcmp(fake[0].bytes, fake[1].bytes, (size_t)p),
			 "the parent's label");
}

static void sealed(void)
{
	int ret;

	any_table();
	ret = seal_fsealed(0);
	if (fake[0].len >= 0)
		__CPROVER_assert(ret == 1, "a label, whatever its size");
	else if (fake[0].err == ENODATA || fake[0].err == ENOTSUP)
		__CPROVER_assert(ret == 0, "no label");
	else
		__CPROVER_assert(ret == -fake[0].err, "the read error");
}

void harness(void)
{
	same();
	inherit();
	sealed();
}

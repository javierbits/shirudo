// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * key_paths() and keys_dir_resolve() of util/paths.c, for a directory of
 * up to LEN_MAX bytes or none and every key and certificate buffer size:
 * the two paths are the signing key and the certificate under the
 * directory, with one slash, terminated, exactly when both fit, and a
 * refusal is -EINVAL or -ENAMETOOLONG. A directory argument wins over
 * the environment, which wins over the default.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>

#include "proof.h"
#include "../../../util/paths.h"
#include "../../../util/string.c"

/* CBMC has no body for getenv(); the harness answers with its own. */
static const char *env_value;

char *getenv(const char *name)
{
	__CPROVER_assert(!strcmp(name, KEYS_DIR_ENV),
			 "the environment variable the harness answers");
	return (char *)env_value;
}

#include "../../../util/paths.c"

#define LEN_MAX	2
#define CAP_MAX	(sizeof(KEYS_DIR) + sizeof(SIGNING_KEY_FILE))

static char *any_string(size_t *len)
{
	char *s;

	__CPROVER_assume(*len <= LEN_MAX);
	s = any_bytes(*len + 1);
	__CPROVER_assume(!s[*len] && strnlen(s, *len) == *len);
	return s;
}

/* The length of dir, a slash if dir does not end in one, and file. */
static size_t path_len(const char *dir, const char *file)
{
	size_t dl = strlen(dir);
	size_t sep = dl && dir[dl - 1] != '/';

	return dl + sep + strlen(file);
}

/* Whether out holds dir, a slash if sep, file, and then the terminator. */
static void holds_path(const char *out, const char *dir, bool sep,
		       const char *file)
{
	size_t dl = strlen(dir);
	size_t fl = strlen(file);
	size_t off = dl;

	__CPROVER_assert(!memcmp(out, dir, dl), "the directory");
	if (sep)
		__CPROVER_assert(out[off++] == '/', "one slash, not two");
	__CPROVER_assert(!memcmp(out + off, file, fl), "the file");
	__CPROVER_assert(!out[off + fl], "terminated");
}

static void keys(void)
{
	bool has_dir, sep;
	size_t ld, c1, c2, dl;
	char *dir = NULL, *pkey, *cert;
	const char *d;
	int ret;

	if (has_dir)
		dir = any_string(&ld);
	__CPROVER_assume(c1 <= CAP_MAX);
	__CPROVER_assume(c2 <= CAP_MAX);
	pkey = any_bytes(c1);
	cert = any_bytes(c2);
	ret = key_paths(dir, pkey, c1, cert, c2);

	__CPROVER_assert(ret == 0 || ret == -EINVAL || ret == -ENAMETOOLONG,
			 "0, -EINVAL or -ENAMETOOLONG");
	d = dir ? dir : KEYS_DIR;
	dl = strlen(d);
	if (!dl) {
		__CPROVER_assert(ret == -EINVAL, "a directory, or -EINVAL");
		return;
	}
	sep = d[dl - 1] != '/';
	__CPROVER_assert((ret == 0) ==
			 (path_len(d, SIGNING_KEY_FILE) < c1 &&
			  path_len(d, CERT_FILE) < c2),
			 "exactly when both paths fit");
	if (ret)
		return;
	holds_path(pkey, d, sep, SIGNING_KEY_FILE);
	holds_path(cert, d, sep, CERT_FILE);
}

static void resolve(void)
{
	bool has_arg, has_env;
	size_t la, le;
	char *arg = NULL, *env = NULL;
	const char *res;

	if (has_arg)
		arg = any_string(&la);
	if (has_env)
		env = any_string(&le);
	env_value = env;
	res = keys_dir_resolve(arg);
	if (arg)
		__CPROVER_assert(res == arg, "the argument");
	else if (env)
		__CPROVER_assert(res == env, "the environment");
	else
		__CPROVER_assert(!strcmp(res, KEYS_DIR), "the default");
}

void harness(void)
{
	keys();
	resolve();
}

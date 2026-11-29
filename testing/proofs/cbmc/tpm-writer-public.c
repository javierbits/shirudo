// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm_writer_public() and the refusals of tpm_public_marshal() of
 * util/tpm_wire.c: the writer area is the fixed RSA-3072 template around
 * the given modulus, and a marshal that refuses writes neither the
 * output nor the length. The marshal's bytes on success are the
 * tpm-wire fuzz target's.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/tpm_wire.c"

#define CAP_MAX	320

static void writer_public(void)
{
	__u8 modulus[TPM_NV_RSA_BYTES];
	__u8 out[TPM_NV_RSA_PUBLIC_AREA_LEN];

	tpm_writer_public(modulus, out);
	__CPROVER_assert(get_be16(out) == TPM_ALG_RSA, "type");
	__CPROVER_assert(get_be16(out + 2) == TPM_ALG_SHA256, "nameAlg");
	__CPROVER_assert(get_be32(out + 4) == TPM_WRITER_ATTRS, "attrs");
	__CPROVER_assert(get_be16(out + 8) == 0, "empty authPolicy");
	__CPROVER_assert(get_be16(out + 10) == TPM_ALG_NULL, "symmetric");
	__CPROVER_assert(get_be16(out + 12) == TPM_ALG_RSASSA, "scheme");
	__CPROVER_assert(get_be16(out + 14) == TPM_ALG_SHA256, "scheme hash");
	__CPROVER_assert(get_be16(out + 16) == 3072, "the key size");
	__CPROVER_assert(get_be32(out + 18) == 65537, "the exponent");
	__CPROVER_assert(get_be16(out + 22) == TPM_NV_RSA_BYTES,
			 "the modulus size");
	__CPROVER_assert(!memcmp(out + 24, modulus, TPM_NV_RSA_BYTES),
			 "the modulus");
}

static void marshal_refusals(void)
{
	struct tpm_public pub;
	__u8 out[CAP_MAX], snap[CAP_MAX];
	size_t cap, len = 0x5a5a5a5a5a5a5a5aULL, len0;
	size_t need;
	bool bad;
	int ret;

	__CPROVER_assume(cap <= CAP_MAX);
	memcpy(snap, out, CAP_MAX);
	len0 = len;
	ret = tpm_public_marshal(&pub, out, cap, &len);
	__CPROVER_assert(ret == 0 || ret == -EINVAL || ret == -E2BIG,
			 "0, -EINVAL or -E2BIG");

	bad = (pub.policy_len != 0 && pub.policy_len != 32) ||
	      !((pub.type == TPM_ALG_ECC) ||
		(pub.type == TPM_ALG_RSA && pub.n_len <= sizeof(pub.n)));
	if (bad) {
		__CPROVER_assert(ret == -EINVAL, "a valid policy and key type");
	} else {
		need = 2 + 2 + 4 + 2 + pub.policy_len + 2 + 2;
		if (pub.sym_alg != TPM_ALG_NULL)
			need += 4;
		if (pub.scheme != TPM_ALG_NULL)
			need += 2;
		if (pub.type == TPM_ALG_ECC)
			need += 2 + 2 + 2 + 32 + 2 + 32;
		else
			need += 2 + 4 + 2 + pub.n_len;
		if (cap < need)
			__CPROVER_assert(ret == -E2BIG, "the buffer");
		else
			__CPROVER_assert(ret == 0 && len == need,
					 "the marshalled length");
	}
	if (ret) {
		__CPROVER_assert(len == len0, "nothing written to the length");
		__CPROVER_assert(!memcmp(out, snap, CAP_MAX),
				 "nothing written to the buffer");
	}
}

void harness(void)
{
	writer_public();
	marshal_refusals();
}

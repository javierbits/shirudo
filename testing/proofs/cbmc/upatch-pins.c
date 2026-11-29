// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * pin_index() and the pin set of util/upatch_pins.c: a pin is "link", or
 * "link_<n>" or "xdp_prog_<n>" with a canonical decimal n that fits
 * __u32 and nothing else; a note counts it and keeps the lowest and
 * highest index, two notes keep the bounds, and loaded and complete read
 * the counts back. The number and prefix parsers the index uses are
 * string-number's and string-prefix's.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/upatch_pins.c"

static void index_of(const char *entry, const char *prefix, bool want,
		     __u32 want_idx)
{
	__u32 idx = 0x5a5a5a5a;
	bool ok;

	ok = pin_index(entry, prefix, &idx);
	__CPROVER_assert(ok == want, "the index form");
	__CPROVER_assert(!ok || idx == want_idx, "the index it names");
}

/* The forms pin_index() accepts and refuses. */
static void index_forms(void)
{
	index_of("link_0", LINK_PIN_PREFIX, true, 0);
	index_of("link_1", LINK_PIN_PREFIX, true, 1);
	index_of("link_10", LINK_PIN_PREFIX, true, 10);
	index_of("link_4294967295", LINK_PIN_PREFIX, true, UINT32_MAX);
	index_of("xdp_prog_0", XDP_PROG_PIN_PREFIX, true, 0);
	index_of("xdp_prog_9", XDP_PROG_PIN_PREFIX, true, 9);
	index_of("xdp_prog_4294967295", XDP_PROG_PIN_PREFIX, true,
		 UINT32_MAX);

	index_of("", LINK_PIN_PREFIX, false, 0);
	index_of("link", LINK_PIN_PREFIX, false, 0);
	index_of("link_", LINK_PIN_PREFIX, false, 0);
	index_of("link_00", LINK_PIN_PREFIX, false, 0);
	index_of("link_01", LINK_PIN_PREFIX, false, 0);
	index_of("link_-1", LINK_PIN_PREFIX, false, 0);
	index_of("link_+1", LINK_PIN_PREFIX, false, 0);
	index_of("link_x", LINK_PIN_PREFIX, false, 0);
	index_of("link_4294967296", LINK_PIN_PREFIX, false, 0);
	index_of("xdp_prog_", XDP_PROG_PIN_PREFIX, false, 0);
	index_of("xdp_prog_00", XDP_PROG_PIN_PREFIX, false, 0);
	index_of("Link_1", LINK_PIN_PREFIX, false, 0);
}

/* One note changes the pin set as the form says. */
static void note_one(const char *entry, bool has_link, __u32 nr_links,
		     __u32 first_link, __u32 last_link, __u32 nr_xdp,
		     __u32 first_xdp)
{
	struct upatch_pins pins = {};

	upatch_pins_note(&pins, entry);
	__CPROVER_assert(pins.has_link == has_link, "link");
	__CPROVER_assert(pins.nr_links == nr_links, "the link count");
	__CPROVER_assert(pins.first_link == first_link, "the first link");
	__CPROVER_assert(pins.last_link == last_link, "the last link");
	__CPROVER_assert(pins.nr_xdp_progs == nr_xdp, "the XDP count");
	__CPROVER_assert(pins.first_xdp_prog == first_xdp, "the first XDP");
}

static void note(void)
{
	note_one("link", true, 0, 0, 0, 0, 0);
	note_one("link_0", false, 1, 0, 0, 0, 0);
	note_one("link_7", false, 1, 7, 7, 0, 0);
	note_one("link_4294967295", false, 1, UINT32_MAX, UINT32_MAX, 0, 0);
	note_one("xdp_prog_4", false, 0, 0, 0, 1, 4);
	note_one("link_", false, 0, 0, 0, 0, 0);
	note_one("link_00", false, 0, 0, 0, 0, 0);
	note_one("xdp_prog_4294967296", false, 0, 0, 0, 0, 0);
}

/* Two notes keep the lowest and highest index of each kind. */
static void note_twice(void)
{
	const char *links[][2] = {
		{ "link_2", "link_1" },
		{ "link_9", "link_10" },
	};
	const char *xdps[][2] = {
		{ "xdp_prog_2", "xdp_prog_1" },
		{ "xdp_prog_9", "xdp_prog_10" },
	};
	struct upatch_pins pins;
	size_t i;

	for (i = 0; i < 2; i++) {
		pins = (struct upatch_pins){};
		upatch_pins_note(&pins, links[i][0]);
		upatch_pins_note(&pins, links[i][1]);
		__CPROVER_assert(pins.nr_links == 2, "two links");
		__CPROVER_assert(pins.first_link == (i ? 9 : 1),
				 "the lowest index");
		__CPROVER_assert(pins.last_link == (i ? 10 : 2),
				 "the highest index");
	}
	for (i = 0; i < 2; i++) {
		pins = (struct upatch_pins){};
		upatch_pins_note(&pins, xdps[i][0]);
		upatch_pins_note(&pins, xdps[i][1]);
		__CPROVER_assert(pins.nr_xdp_progs == 2, "two XDP programs");
		__CPROVER_assert(pins.first_xdp_prog == (i ? 9 : 1),
				 "the lowest index");
	}
}

/* The predicates, for any pin set and attach count. */
static void predicates(void)
{
	struct upatch_pins pins;
	__u32 nr_attach;

	__CPROVER_assert(upatch_pins_loaded(&pins) ==
			 (pins.has_link ||
			  (pins.nr_links && !pins.first_link) ||
			  pins.nr_xdp_progs), "loaded from the pins");
	__CPROVER_assert(upatch_pins_complete(&pins, 0),
			 "an upatch of no attach program needs no pin");
	__CPROVER_assert(upatch_pins_complete(&pins, 1) == pins.has_link,
			 "one attach program is its link");
	if (nr_attach > 1)
		__CPROVER_assert(upatch_pins_complete(&pins, nr_attach) ==
				 (pins.nr_links == nr_attach &&
				  !pins.first_link &&
				  pins.last_link == nr_attach - 1),
				 "every link index");
}

void harness(void)
{
	index_forms();
	note();
	note_twice();
	predicates();
}

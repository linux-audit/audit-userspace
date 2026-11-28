/* test-ids-config.c - IDS configuration parser regression tests
 * Copyright (c) 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any
 * later version.
 */

#include "config.h"
#include <assert.h>
#include "ids_config.c"

/* main - check known and unknown IDS keyword lookups
 *
 * Return: 0 when all assertions pass.
 */
int main(void)
{
	const struct kw_pair *kw;

	kw = kw_lookup("OPTION_SESSION_BADNESS1_REACTION");
	assert(kw != NULL);
	assert(kw->parser == option_session_badness1_reaction_parser);
	assert(kw_lookup("unknown_ids_keyword") == NULL);
	assert(kw_lookup("option_session_badness1_reaction_extra") == NULL);
	return 0;
}

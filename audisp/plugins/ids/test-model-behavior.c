/*
 * test-model-behavior.c - Test IDS session reaction accounting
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
#include <stdio.h>
#include <auparse.h>
#include "account.h"
#include "address.h"
#include "ids.h"
#include "model_behavior.h"
#include "origin.h"
#include "reactions.h"
#include "session.h"

int debug;
static unsigned int reactions;

/* Count session reactions without taking any system action. */
void do_reaction(unsigned int answer, const char *reason,
	const session_data_t *session)
{
	assert(answer == REACTION_TERMINATE_SESSION);
	assert(reason && session && session->session == 42);
	reactions++;
}

/* Ignore diagnostics from the IDS model under test. */
void my_printf(const char *fmt __attribute__((unused)), ...)
{
}

/* Ignore unrelated audit logging from origin helpers. */
int log_audit_event(int type __attribute__((unused)),
	const char *text __attribute__((unused)),
	int res __attribute__((unused)))
{
	return 0;
}

/* Feed a complete record with the given session to the behavior model. */
static void process_event(const char *type, unsigned int session,
	unsigned int serial, struct ids_conf *config)
{
	char event[512];
	auparse_state_t *au;

	snprintf(event, sizeof(event),
		"type=%s msg=audit(1.001:%u): arch=c000003e syscall=2 "
		"success=yes exit=0 auid=1000 uid=1000 ses=%u "
		"key=\"ids-recon\" res=success\n",
		type, serial, session);
	au = auparse_init(AUSOURCE_BUFFER, event);
	assert(au != NULL);
	assert(auparse_next_event(au) > 0);
	assert(auparse_normalize(au, NORM_OPT_NO_ATTRS) == 0);
	process_behavior_model(au, config);
	auparse_destroy(au);
}

/* A stale cursor must not react to an unrelated event; a session acts once. */
int main(void)
{
	struct ids_conf config = {
		.option_session_badness1_threshold = 8,
		.option_session_badness1_reaction = REACTION_TERMINATE_SESSION,
		.option_origin_failed_logins_threshold = 100,
	};
	ids_address_t address;
	session_data_t *session;
	origin_data_t *origin;

	init_accounts();
	init_origins();
	init_sessions();
	assert(ids_address_parse("192.0.2.1", &address) == 1);
	new_session(42, &address, "alice");
	session = find_session(42);
	assert(session != NULL);
	session->score = 8;
	origin = find_origin(&address);
	assert(origin != NULL);

	process_event("USER_AUTH", 99, 1, &config);
	assert(reactions == 0);
	assert(session->killed == 0);

	process_event("SYSCALL", 42, 2, &config);
	assert(reactions == 1);
	assert(session->killed == 1);
	assert(origin->karma == 2);

	process_event("SYSCALL", 42, 3, &config);
	assert(reactions == 1);
	assert(origin->karma == 2);

	destroy_sessions();
	destroy_origins();
	destroy_accounts();
	return 0;
}

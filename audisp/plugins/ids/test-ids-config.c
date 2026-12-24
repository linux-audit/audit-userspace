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
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ids_config.c"

static FILE *fixture;

/* __wrap_open - redirect the fixed IDS config path to a test fixture
 * @path: requested path
 * @flags: requested open flags
 *
 * Return: a duplicate fixture fd, or -1 when simulating a missing file.
 */
int __wrap_open(const char *path, int flags, ...)
{
	assert(strcmp(path, CONFIG_FILE) == 0);
	assert(flags == O_RDONLY);
	if (fixture == NULL) {
		errno = ENOENT;
		return -1;
	}
	return dup(fileno(fixture));
}

int __real_fstat(int fd, struct stat *st);

/* __wrap_fstat - give the fixture the ownership required by load_config
 * @fd: fixture descriptor
 * @st: result buffer
 *
 * Return: the real fstat result.
 */
int __wrap_fstat(int fd, struct stat *st)
{
	int rc = __real_fstat(fd, st);

	if (rc == 0)
		st->st_uid = 0;
	return rc;
}

/* set_fixture - make one seekable IDS configuration file for a test
 * @text: config file contents
 *
 * Return: none. Failures abort through assert().
 */
static void set_fixture(const char *text)
{
	int rc;

	fixture = tmpfile();
	assert(fixture != NULL);
	rc = fputs(text, fixture);
	assert(rc >= 0);
	rc = fflush(fixture);
	assert(rc == 0);
	rewind(fixture);
}

/* test_load_config_transaction - failed reloads keep active settings
 *
 * Return: none. Failures abort through assert().
 */
static void test_load_config_transaction(void)
{
	struct ids_conf active;
	int rc;

	reset_config(&active);
	active.option_session_badness1_reaction = REACTION_BLOCK_ADDRESS;
	active.option_bad_login_weight = 19;
	set_fixture("option_bad_login_weight = 7\n"
		"option_session_badness1_reaction = bad_value\n");
	rc = load_config(&active);
	assert(rc == 1);
	assert(active.option_session_badness1_reaction ==
		REACTION_BLOCK_ADDRESS);
	assert(active.option_bad_login_weight == 19);
	fclose(fixture);
	fixture = NULL;

	set_fixture("option_bad_login_weight = 7\n"
		"option_session_badness1_reaction = log,email\n");
	rc = load_config(&active);
	assert(rc == 0);
	assert(active.option_session_badness1_reaction ==
		(REACTION_LOG | REACTION_EMAIL));
	assert(active.option_bad_login_weight == 7);
	fclose(fixture);
	fixture = NULL;

	rc = load_config(&active);
	assert(rc == 0);
	assert(active.option_session_badness1_reaction ==
		REACTION_TERMINATE_SESSION);
}

/* test_reaction_parser - invalid names must preserve the active reaction
 *
 * Return: none. Failures abort through assert().
 */
static void test_reaction_parser(void)
{
	struct nv_pair nv = {
		.name = "option_session_badness1_reaction",
		.value = "not_a_reaction",
	};
	unsigned int value = REACTION_TERMINATE_SESSION;

	assert(reaction_parser(&nv, 1, &value) == 1);
	assert(value == REACTION_TERMINATE_SESSION);

	nv.value = "log,not_a_reaction";
	assert(reaction_parser(&nv, 2, &value) == 1);
	assert(value == REACTION_TERMINATE_SESSION);

	nv.value = "log,email";
	assert(reaction_parser(&nv, 3, &value) == 0);
	assert(value == (REACTION_LOG | REACTION_EMAIL));
}

/*
 * Exercise decimal weights and preserve the last good value on failure.
 * No arguments or return value.
 */
static void test_weight(void)
{
	struct nv_pair nv = { "option_bad_login_weight", "008" };
	struct ids_conf config = { 0 };

	assert(option_bad_login_weight_parser(&nv, 1, &config) == 0);
	assert(config.option_bad_login_weight == 8);
	nv.value = "";
	assert(option_bad_login_weight_parser(&nv, 1, &config) == 1);
	nv.value = "8x";
	assert(option_bad_login_weight_parser(&nv, 1, &config) == 1);
	nv.value = "2147483648";
	assert(option_bad_login_weight_parser(&nv, 1, &config) == 1);
	assert(config.option_bad_login_weight == 8);
}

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
	test_reaction_parser();
	test_weight();
	test_load_config_transaction();
	return 0;
}

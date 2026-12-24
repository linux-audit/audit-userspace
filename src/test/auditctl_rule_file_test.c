/*
 * auditctl_rule_file_test.c - auditctl rules file parsing tests
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#include "config.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define main auditctl_program_main
#define audit_add_rule_data test_audit_add_rule_data
#define audit_close test_audit_close
#define audit_set_enabled test_set_value
#define audit_set_failure test_set_value
#define audit_set_rate_limit test_set_value
#define audit_set_backlog_limit test_set_value
#define audit_set_backlog_wait_time test_set_value
#define audit_request_status test_request_status
#include "../auditctl.c"
#undef audit_request_status
#undef audit_set_backlog_wait_time
#undef audit_set_backlog_limit
#undef audit_set_rate_limit
#undef audit_set_failure
#undef audit_set_enabled
#undef audit_close
#undef audit_add_rule_data
#undef main

static int saw_syscall_0;
static int saw_syscall_1;
static int setter_calls;
static uint32_t last_value;

/* Capture value without using audit_fd and return a successful request. */
int test_set_value(int audit_fd, uint32_t value)
{
	(void)audit_fd;
	setter_calls++;
	last_value = value;
	return 1;
}

/* Return success without requesting kernel status on audit_fd. */
int test_request_status(int audit_fd)
{
	(void)audit_fd;
	return 1;
}

/*
 * Exercise numeric options without a kernel connection. A rejected option
 * must never reach a setter. No arguments or return value.
 */
static void test_numeric_options(void)
{
	static const struct {
		char *option;
		char *value;
		int status;
		uint32_t expected;
	} cases[] = {
		{ "-b", "8k", OPT_ERROR_NO_REPLY, 0 },
		{ "-b", "08192", OPT_ERROR_NO_REPLY, 0 },
		{ "-b", "0x2000", OPT_SUCCESS_REPLY, 8192 },
		{ "-r", "4294967296", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", "4294967295", OPT_SUCCESS_REPLY, UINT32_MAX },
		{ "-r", "-1", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", "-0", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", "+1", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", " 1", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", "1\t", OPT_ERROR_NO_REPLY, 0 },
		{ "-r", "0", OPT_SUCCESS_REPLY, 0 },
#if HAVE_DECL_AUDIT_VERSION_BACKLOG_WAIT_TIME == 1 || \
  HAVE_DECL_AUDIT_STATUS_BACKLOG_WAIT_TIME == 1
		{ "--backlog_wait_time", "60s", OPT_ERROR_NO_REPLY, 0 },
		{ "--backlog_wait_time", "010", OPT_SUCCESS_REPLY, 8 },
#endif
		{ "-e", "01", OPT_ERROR_NO_REPLY, 0 },
		{ "-e", "2", OPT_SUCCESS_REPLY, 2 },
		{ "-f", "3", OPT_ERROR_NO_REPLY, 0 },
		{ "-f", "0", OPT_SUCCESS_REPLY, 0 },
	};
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		char *argv[] = { "auditctl", cases[i].option, cases[i].value,
				 NULL };

		setter_calls = 0;
		assert(setopt(3, 0, argv) == cases[i].status);
		assert(setter_calls == (cases[i].status == OPT_SUCCESS_REPLY));
		if (setter_calls)
			assert(last_value == cases[i].expected);
	}
}

/*
 * Check file-only whitespace handling. No arguments or return value.
 * The line reader removes CRLF and the tokenizer leaves a trailing tab.
 */
static void test_file_limit(void)
{
	char line[] = "-b 8192\t\r\n";
	char buf[LINE_SIZE];
	char *argv[] = { "auditctl", NULL, NULL, NULL };
	FILE *f = fmemopen(line, sizeof(line) - 1, "r");

	assert(f);
	assert(get_line(f, buf));
	fclose(f);
	argv[1] = audit_strsplit(buf);
	argv[2] = audit_strsplit(NULL);
	setter_calls = 0;
	assert(setopt(3, 1, argv) == OPT_SUCCESS_REPLY);
	assert(setter_calls == 1 && last_value == 8192);
}

/*
 * test_audit_add_rule_data - capture the rule instead of sending it
 * @audit_fd: unused audit netlink descriptor
 * @rule: rule produced from the test file
 * @flags: unused audit rule filter
 * @action: unused audit rule action
 *
 * Returns: One to report a successful rule request.
 */
int test_audit_add_rule_data(int audit_fd, struct audit_rule_data *rule,
			     int flags, int action)
{
	(void)audit_fd;
	(void)flags;
	(void)action;
	saw_syscall_0 = !!(rule->mask[AUDIT_WORD(0)] & AUDIT_BIT(0));
	saw_syscall_1 = !!(rule->mask[AUDIT_WORD(1)] & AUDIT_BIT(1));
	return 1;
}

/*
 * test_audit_close - leave the synthetic audit descriptor untouched
 * @audit_fd: unused audit netlink descriptor
 *
 * Returns: None.
 */
void test_audit_close(int audit_fd)
{
	(void)audit_fd;
}

/*
 * test_dense_rule - retain every option from a densely tokenized rule
 *
 * Returns: None.
 */
static void test_dense_rule(void)
{
	static const char rule[] =
		"-a always,exit"
		" -S 0 -S 0 -S 0 -S 0 -S 0 -S 0 -S 0"
		" -S 0 -S 0 -S 0 -S 0 -S 0 -S 0 -S 0"
		" -S 1\n";
	char path[] = "/tmp/auditctl-rule-file-test-XXXXXX";
	int rule_fd;

	rule_fd = mkstemp(path);
	assert(rule_fd >= 0);
	assert(write(rule_fd, rule, sizeof(rule) - 1) == sizeof(rule) - 1);
	assert(close(rule_fd) == 0);

	fd = 42;
	assert(fileopt(path) == 0);
	assert(unlink(path) == 0);
	assert(saw_syscall_0 == 1);
	assert(saw_syscall_1 == 1);
	audit_rule_free_data(rule_new);
	rule_new = NULL;
}

/*
 * main - run auditctl rules file parsing regression tests
 *
 * Returns: Zero when all tests pass, nonzero on unsupported architectures.
 */
int main(void)
{
	test_numeric_options();
	test_file_limit();

	/* Numeric syscall rules still require native architecture detection. */
	if (audit_detect_machine() < 0) {
		fputs("Native architecture is unsupported: "
		      "no enabled syscall table\n", stderr);
		return EXIT_FAILURE;
	}

	test_dense_rule();
	return 0;
}

/* append_oom_test.c -- auparse append allocation failure tests
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "config.h"
#include "internal.h"
#include <assert.h>
#include <errno.h>
#include <stddef.h>

void *__real_malloc(size_t size);

static unsigned int rnode_allocations;
static unsigned int fail_node;
static int fail_copy, next_malloc;

/* Fail malloc for the selected node or its immediately following record
 * copy. All other sizes pass through to malloc unchanged.
 */
void *__wrap_malloc(size_t size)
{
	if (next_malloc) {
		next_malloc = 0;
		errno = ENOMEM;
		return NULL;
	}
	if (size == sizeof(rnode) && ++rnode_allocations == fail_node) {
		if (!fail_copy) {
			errno = ENOMEM;
			return NULL;
		}
		next_malloc = 1;
	}
	return __real_malloc(size);
}

/* Fail node creation or field parsing on record number node. On retry,
 * the final record must follow the one that succeeded.
 */
static void test_append_oom(unsigned int node, int copy)
{
	static const char input[] =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0\n"
		"type=PATH msg=audit(1.001:1): item=0 name=\"x\"\n"
		"type=PROCTITLE msg=audit(1.001:1): proctitle=\"x\"\n";
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, input);

	assert(au != NULL);
	rnode_allocations = 0;
	fail_node = node;
	fail_copy = copy;
	assert(auparse_next_event(au) == -1);
	assert(errno == ENOMEM);
	assert(rnode_allocations == node);

	fail_node = 0;
	assert(auparse_next_event(au) == 1);
	assert(auparse_get_num_records(au) == 2);
	assert(auparse_get_type(au) == (node == 1 ? AUDIT_PATH : AUDIT_SYSCALL));
	assert(auparse_next_record(au) == 1);
	assert(auparse_get_type(au) == AUDIT_PROCTITLE);
	assert(au->le->cur == au->le->tail);
	assert(auparse_next_record(au) == 0);
	assert(auparse_next_event(au) == 0);
	auparse_destroy(au);
}

/* main - execute append allocation failure regression coverage
 *
 * Return: 0 on success or aborts through assert().
 */
int main(void)
{
	test_append_oom(1, 0);
	test_append_oom(1, 1);
	test_append_oom(2, 0);
	test_append_oom(2, 1);
	return 0;
}

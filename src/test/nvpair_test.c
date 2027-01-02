/* nvpair_test.c - UID cache tests
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "ausearch-nvpair.h"
#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Check UID lookup, duplicate ownership and reuse. Return 0 on success. */
int main(void)
{
	const long ids[] = { LONG_MIN, 1, 2, 3, LONG_MAX };
	nvlist list;
	nvnode node;
	unsigned int i;

	search_list_create(&list);
	for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		node.val = ids[i];
		node.name = strdup("user");
		assert(node.name);
		assert(search_list_append(&list, &node) == 0);
	}
	for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		assert(search_list_find_val(&list, ids[i]));
		assert(list.cur->val == ids[i]);
	}
	assert(!search_list_find_val(&list, 0));
	node.val = 2;
	node.name = strdup("duplicate");
	assert(node.name);
	assert(search_list_append(&list, &node) == 1);
	free(node.name);
	assert(search_list_find_val(&list, 2));
	assert(strcmp(list.cur->name, "user") == 0);
	search_list_clear(&list);
	assert(!search_list_find_val(&list, 2));
	node.name = strdup("replacement");
	assert(node.name);
	assert(search_list_append(&list, &node) == 0);
	assert(search_list_find_val(&list, 2));
	search_list_clear(&list);
	return 0;
}

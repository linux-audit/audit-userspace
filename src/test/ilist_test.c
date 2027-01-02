/* ilist_test.c -- ausearch integer list tests
 * Copyright 2008,2015,2019 Red Hat Inc.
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
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file COPYING. If not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor
 * Boston, MA 02110-1335, USA.
 */

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include "ausearch-int.h"

/* Check transitions between increasing and out-of-order counts.
 * Takes no arguments and aborts on a broken link or incorrect count.
 */
static void test_indexed_counts(void)
{
	ilist l;
	int_node *node;
	int i;

	ilist_create(&l);
	for (i = 0; i < 512; i += 2)
		assert(ilist_add_if_uniq(&l, i, i) == 1);
	// A hit on the tail must not move the caller's cursor.
	ilist_first(&l);
	assert(ilist_add_if_uniq(&l, 510, 0) == 0);
	assert(l.cur == l.head && l.tail->hits == 2);
	assert(ilist_add_if_uniq(&l, INT_MAX, 0) == 1);
	for (i = 511; i > 0; i -= 2)
		assert(ilist_add_if_uniq(&l, i, i) == 1);
	assert(ilist_add_if_uniq(&l, INT_MIN, 0) == 1);
	assert(l.head->num == INT_MIN && l.tail->num == INT_MAX);
	assert(l.cnt == 514);
	node = l.head->next;
	for (i = 0; i < 512; i++) {
		assert(ilist_add_if_uniq(&l, i, -1) == 0);
		assert(node && node->num == i && node->aux1 == i);
		assert(node->hits == (i == 510 ? 3 : 2));
		node = node->next;
	}
	assert(node == l.tail && !node->next);
	ilist_sort_by_hits(&l);
	assert(l.head->num == 510 && l.cur == l.head);
	node = l.head->next;
	for (i = 0; i < 512; i++) {
		if (i == 510)
			continue;
		assert(node && node->num == i);
		node = node->next;
	}
	assert(node->num == INT_MIN && node->next == l.tail);
	assert(l.tail->num == INT_MAX && !l.tail->next);
	ilist_clear(&l);
	assert(!l.head && !l.tail && !l.index.root);
}

int main(void)
{
	int i = 0;
	ilist e;
	int_node *node;

	test_indexed_counts();
	ilist_create(&e);

	// This first test checks to see if list is 
	// created in a numeric order
	ilist_add_if_uniq(&e, 6, 0);
	ilist_add_if_uniq(&e, 5, 0);
	ilist_add_if_uniq(&e, 7, 0);
	ilist_add_if_uniq(&e, 1, 0);
	ilist_add_if_uniq(&e, 8, 0);
	ilist_add_if_uniq(&e, 2, 0);
	ilist_add_if_uniq(&e, 9, 0);
	ilist_add_if_uniq(&e, 0, 0);
	ilist_add_if_uniq(&e, 4, 0);
	ilist_add_if_uniq(&e, 3, 0);

	ilist_first(&e);
	do {
		node = ilist_get_cur(&e);
		if (i != node->num) {
			printf("Test failed - i:%d != num:%d\n", i, node->num);
			return 1;
		}
		i++;
	} while ((node = ilist_next(&e)));

	ilist_clear(&e);
	puts("starting sort test");

	// Now test to see if the sort function works
	// Fill the list exactly backwards
	ilist_add_if_uniq(&e, 3, 0);
	ilist_add_if_uniq(&e, 3, 0);
	ilist_add_if_uniq(&e, 4, 0);
	ilist_add_if_uniq(&e, 3, 0);
	ilist_add_if_uniq(&e, 4, 0);
	ilist_add_if_uniq(&e, 2, 0);
	ilist_add_if_uniq(&e, 4, 0);
	ilist_add_if_uniq(&e, 2, 0);
	ilist_add_if_uniq(&e, 4, 0); 
	ilist_add_if_uniq(&e, 1, 0);

	ilist_sort_by_hits(&e);

	i = 0;
	ilist_first(&e);
	do {
		node = ilist_get_cur(&e);
		if (node->hits != (4-i)) {
			printf("Sort test failed - i:%d != ihits:%u\n",
				i, node->hits);
			return 1;
		}
		i++;
	} while ((node = ilist_next(&e)));

	assert(e.tail->num == 1 && !e.tail->next);
	assert(ilist_append(&e, 5, 1, 0) == 0);
	assert(e.tail == e.cur && e.tail->num == 5 && !e.tail->next);
	
	ilist_clear(&e);

	printf("ilist tests passed\n");
	return 0;
}

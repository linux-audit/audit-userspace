/* slist_test.c -- ausearch string list tests
 * Copyright 2014-15,2017,2024 Red Hat Inc.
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
#include <stdio.h>
#include <string.h>
#include "ausearch-string.h"

slist s;

int print_list(void)
{
	int cnt = 0;
	slist_first(&s);
	do {
		snode *cur = slist_get_cur(&s);
		if (cur) {
			cnt++;
			printf("%s\n", cur->str);
		}
	} while (slist_next(&s));
	return cnt;
}

/* Check lookup and stable hit ordering for count strings. No return value. */
static void test_summary(unsigned int count)
{
	slist list;
	snode n = { .str = strdup("first"), .hits = 1 };
	snode *node;
	unsigned int i;
	char name[32];

	slist_create(&list);
	assert(n.str && slist_append(&list, &n) == 0);
	assert(slist_add_if_uniq(&list, "first") == 0);
	for (i = count; i > 0; i--) {
		snprintf(name, sizeof(name), "file-%u", i);
		assert(slist_add_if_uniq(&list, name) == 1);
	}
	assert(slist_add_if_uniq(&list, "file-1") == 0);
	slist_sort_by_hits(&list);
	assert(strcmp(list.head->str, "first") == 0);
	assert(strcmp(list.head->next->str, "file-1") == 0);
	assert(slist_add_if_uniq(&list, "file-1") == 0);
	assert(list.cur == list.head->next && list.cur->hits == 3);
	assert(slist_add_if_uniq(&list, "last") == 1);
	node = list.head->next->next;
	for (i = count; i > 1; i--) {
		snprintf(name, sizeof(name), "file-%u", i);
		assert(node && strcmp(node->str, name) == 0);
		node = node->next;
	}
	assert(node == list.last && strcmp(node->str, "last") == 0);
	assert(node->next == NULL && list.cnt == count + 2);
	slist_clear(&list);
	assert(slist_add_if_uniq(&list, "first") == 1);
	slist_clear(&list);
}

int main(void)
{
	snode n, *node;
	int rc, i = 0;

	test_summary(5);
	test_summary(512);
	slist_create(&s);

	// This first test checks to see if list is
	// created in a numeric order
	slist_add_if_uniq(&s, "test1");
	slist_add_if_uniq(&s, "test2");
	slist_first(&s);
	slist_add_if_uniq(&s, "test3");
	puts("should be 3");
	rc = print_list();
	if (s.cnt != 3 || rc !=3) {
		puts("test count is wrong");
		return 1;
	}

	n.str = strdup("test4");
	n.key = NULL;
	n.hits = 1;
	slist_append(&s, &n);
	puts("should add a #4");
	rc = print_list();
	if (s.cnt != 4 || rc != 4) {
		puts("test count is wrong");
		return 1;
	}

	slist_add_if_uniq(&s, "test2");
	puts("should be same");
	rc = print_list();
	if (s.cnt != 4 || rc != 4) {
		puts("test count is wrong");
		return 1;
	}

	slist_clear(&s);
	puts("should be empty");
	rc = print_list();
	if (s.cnt != 0 || rc != 0) {
		puts("test count is wrong");
		return 1;
	}
	puts("starting sort test");

	// Now test to see if the sort function works
	// Fill the list exactly backwards
	slist_add_if_uniq(&s, "test1");
	slist_add_if_uniq(&s, "test3");
	slist_add_if_uniq(&s, "test3");
	slist_add_if_uniq(&s, "test2");
	slist_add_if_uniq(&s, "test4");
	slist_add_if_uniq(&s, "test3");
	slist_add_if_uniq(&s, "test4");
	slist_add_if_uniq(&s, "test4");
	slist_add_if_uniq(&s, "test2");
	slist_add_if_uniq(&s, "test4");

	slist_sort_by_hits(&s);
	slist_first(&s);
	do {
		node = slist_get_cur(&s);
		if (node->hits != (4-i)) {
			printf("Sort test failed - i:%d != hits:%u\n",
			       i, node->hits);
			return 1;
		}
		i++;
	} while ((node = slist_next(&s)));
	puts("sort test passes");

	slist_clear(&s);
	
	return 0;
}

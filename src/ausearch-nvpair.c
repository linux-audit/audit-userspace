/*
* ausearch-nvpair.c - UID to user name cache
* Copyright (c) 2006-08 Red Hat Inc.
* All Rights Reserved. 
*
* This software may be freely redistributed and/or modified under the
* terms of the GNU General Public License as published by the Free
* Software Foundation; either version 2, or (at your option) any
* later version.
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
*
* Authors:
*   Steve Grubb <sgrubb@redhat.com>
*/

#include "config.h"
#include <stdlib.h>
#include "ausearch-nvpair.h"


/* Compare cache entries a and b by UID, returning -1, 0 or 1. */
static int compare_uid(void *a, void *b)
{
	const nvnode *left = a, *right = b;

	return (left->val > right->val) - (left->val < right->val);
}

void search_list_create(nvlist *l)
{
	avl_init(&l->index, compare_uid);
	l->cur = NULL;
}

int search_list_append(nvlist *l, nvnode *node)
{
	nvnode* newnode = malloc(sizeof(nvnode));
	if (newnode == NULL)
		return 1;

	newnode->name = node->name;
	newnode->val = node->val;
	if (avl_insert(&l->index, &newnode->avl) != &newnode->avl) {
		// Keep the first mapping. The caller still owns node->name.
		free(newnode);
		return 1;
	}

	l->cur = newnode;
	return 0;
}

int search_list_find_val(nvlist *l, long val)
{
	nvnode key = { .val = val };
	nvnode *node;

	// Consecutive fields in an event often name the same user.
	if (l->cur && l->cur->val == val)
		return 1;
	node = (nvnode *)avl_search(&l->index, &key.avl);
	if (node == NULL)
		return 0;
	l->cur = node;
	return 1;
}

void search_list_clear(nvlist* l)
{
	while (l->index.root) {
		nvnode *current = (nvnode *)avl_remove(&l->index, l->index.root);

		free(current->name);
		free(current);
	}
	l->cur = NULL;
}


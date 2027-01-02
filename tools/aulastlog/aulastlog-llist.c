/*
* aulastlog-llist.c - Minimal linked list library
* Copyright (c) 2008 Red Hat Inc..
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

#include <stdlib.h>
#include <string.h>
#include "aulastlog-llist.h"

/* Compare passwd entries a and b by UID, returning -1, 0 or 1. */
static int compare_uid(void *a, void *b)
{
	const lnode *left = a, *right = b;

	return (left->uid > right->uid) - (left->uid < right->uid);
}

void list_create(llist *l)
{
	avl_init(&l->index, compare_uid);
	l->unindexed = NULL;
	l->head = NULL;
	l->tail = NULL;
	l->cur = NULL;
	l->cnt = 0;
}

lnode *list_next(llist *l)
{
	if (l->cur == NULL)
		return NULL;
	l->cur = l->cur->next;
	return l->cur;
}

int list_append(llist *l, lnode *node)
{
	lnode* newnode;

	newnode = malloc(sizeof(lnode));
	if (newnode == NULL)
		return 1;

	newnode->sec = node->sec;
	newnode->uid = node->uid;
	newnode->name = strdup(node->name);
	if (node->host)
		newnode->host = strdup(node->host);
	else
		newnode->host = NULL;
	if (node->term)
		newnode->term = strdup(node->term);
	else
		newnode->term = NULL;
	newnode->item = l->cnt;
	newnode->next = NULL;

	if (l->tail)
		l->tail->next = newnode;
	else
		l->head = newnode;
	if (!l->unindexed)
		l->unindexed = newnode;
	l->tail = newnode;
	l->cur = newnode;
	l->cnt++;

	return 0;
}

void list_clear(llist* l)
{
	lnode* nextnode;
	register lnode* current;

	current = l->head;
	while (current) {
		nextnode=current->next;
		free(current->name);
		free(current->host);
		free(current->term);
		free(current);
		current=nextnode;
	}
	list_create(l);
}

int list_update_login(llist* l, time_t t)
{
        register lnode* cur;
	if (l == NULL)
		return 0;

	cur=list_get_cur(l);
	cur->sec = t;
	return 1;
}

int list_update_host(llist* l, const char *h)
{
        register lnode* cur;
	if (l == NULL)
		return 0;

	cur=list_get_cur(l);
	if (h) {
		free(cur->host);
		cur->host = strdup(h);
	} else
		cur->host = NULL;
	return 1;
}

int list_update_term(llist* l, const char *t)
{
        register lnode* cur;
	if (l == NULL)
		return 0;

	cur=list_get_cur(l);
	if (t) {
		free(cur->term);
		cur->term = strdup(t);
	} else
		cur->term = NULL;
	return 1;
}

lnode *list_find_uid(llist *l, uid_t uid)
{
	lnode key = { .uid = uid };
	lnode *node = (lnode *)avl_search(&l->index, &key.avl);

	// Index each account at most once, as far as the search needs.
	// Duplicate UIDs keep their first passwd entry in the index.
	while (!node && l->unindexed) {
		lnode *entry = l->unindexed;
		lnode *first = (lnode *)avl_insert(&l->index, &entry->avl);

		l->unindexed = entry->next;
		if (first->uid == uid)
			node = first;
	}
	if (node)
		l->cur = node;
	return node;
}


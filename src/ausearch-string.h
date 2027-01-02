/*
* ausearch-string.h - Header file for ausearch-string.c
* Copyright (c) 2005,2008,2023 Red Hat Inc.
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

#ifndef AUSTRING_HEADER
#define AUSTRING_HEADER

#include "config.h"
#include "avl.h"

/* This is the node of the linked list. message & item are the only elements
 * at this time. Any data elements that are per item goes here. */
typedef struct _snode{
  avl_t avl;		// First for lookup by string in summary lists
  char *str;		// The string
  char *key;		// The key string
  unsigned int hits;	// Number of times this string was attempted to be added
  struct _snode* next;	// Next string node pointer
} snode;

/* This is the linked list head. Only data elements that are 1 per
 * event goes here. */
typedef struct {
  snode *head;		// List head
  snode *cur;		// Pointer to current node
  snode *last;		// Last node in traversal order
  unsigned int cnt;	// How many items in this list
  avl_tree_t index;	// Enabled by slist_add_if_uniq
} slist;

void slist_create(slist *l);
static inline void slist_first(slist *l) { l->cur = l->head; }
snode *slist_next(slist *l);
static inline snode *slist_get_cur(const slist *l) { return l->cur; }
int slist_append(slist *l, const snode *node);
void slist_clear(slist* l);

/* append a string if its not already on the list */
int slist_add_if_uniq(slist *l, const char *str);
void slist_sort_by_hits(slist *l);

#endif


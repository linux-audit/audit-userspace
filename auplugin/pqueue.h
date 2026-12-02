/* pqueue.h -- file-backed queue for libauplugin */
/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef AUPLUGIN_PQUEUE_H
#define AUPLUGIN_PQUEUE_H

#include <stddef.h>
#include "common.h"

AUDIT_HIDDEN_START
int pqueue_init(unsigned int size, int flags, const char *path);
int pqueue_append(const char *record);
int pqueue_peek(char *record, size_t size);
int pqueue_drop(void);
void pqueue_stop(void);
void pqueue_close(void);
unsigned int pqueue_depth(void);
unsigned int pqueue_max_depth(void);
int pqueue_overflowed(void);
AUDIT_HIDDEN_END

#endif

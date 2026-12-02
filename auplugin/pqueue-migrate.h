/* pqueue-migrate.h -- conversion of legacy libauplugin queue files */
/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef AUPLUGIN_PQUEUE_MIGRATE_H
#define AUPLUGIN_PQUEUE_MIGRATE_H

#include "common.h"

AUDIT_HIDDEN_START
struct pqueue_migration {
	unsigned int replayed;
	size_t discarded;
	char *backup_path;
};

/* Return 1 after converting PATH, 0 for an empty or binary queue, and -1
 * on error. The original remains at PATH or under a backup name. */
int pqueue_migrate_legacy(const char *path, unsigned int queue_size,
			  struct pqueue_migration *result);
AUDIT_HIDDEN_END

#endif

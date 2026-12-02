/* pqueue.c -- durable, bounded queue for libauplugin callbacks */
/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stddef.h>
#include <stdlib.h>
#include <syslog.h>
#include "auplugin.h"
#include "common.h"
#include "persistent-queue.h"
#include "pqueue.h"
#include "pqueue-migrate.h"

/* The remote queue keeps its head on disk. A record stays there until the
 * worker has returned from the callback and explicitly drops it. */
static struct queue *queue;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static sem_t queue_nonempty;
static ATOMIC_INT active;
static ATOMIC_INT stopping;
static unsigned int max_depth;
static int overflowed;

/* Initialize the file queue at PATH with SIZE slots and storage FLAGS.
 * Return 0 on success or -1 with errno set on failure. */
int pqueue_init(unsigned int size, int flags, const char *path)
{
	struct pqueue_migration migration;
	unsigned int i, count;
	int rc, q_flags = Q_IN_MEMORY | Q_IN_FILE | Q_KEEP_LARGER;

	if (queue != NULL) {
		errno = EALREADY;
		return -1;
	}
	if (size == 0 || path == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (flags & AUPLUGIN_Q_CREAT)
		q_flags |= Q_CREAT;
	if (flags & AUPLUGIN_Q_EXCL)
		q_flags |= Q_EXCL;
	if (flags & AUPLUGIN_Q_SYNC)
		q_flags |= Q_SYNC;
	if (flags & AUPLUGIN_Q_RESIZE)
		q_flags |= Q_RESIZE;
	if (!(flags & AUPLUGIN_Q_EXCL)) {
		rc = pqueue_migrate_legacy(path, size, &migration);
		if (rc < 0) {
			int saved_errno = errno;

			syslog(LOG_ERR, "Cannot migrate legacy plugin queue %s: "
			       "%m; original records retained", path);
			errno = saved_errno;
			return -1;
		}
		if (rc > 0) {
			if (migration.discarded != 0)
				syslog(LOG_ERR, "Legacy plugin queue %s is corrupt: "
				       "%zu malformed records cannot be recovered. "
				       "Original retained at %s; starting binary "
				       "queue with %u recoverable records "
				       "(possible duplicates)",
				       path, migration.discarded,
				       migration.backup_path, migration.replayed);
			else
				syslog(LOG_WARNING, "Converted legacy plugin "
				       "queue %s; replaying %u records, "
				       "including possible duplicates. "
				       "Original retained at %s",
				       path, migration.replayed,
				       migration.backup_path);
			free(migration.backup_path);
		}
		/* Keep the just-synced conversion intact through this startup.
		 * A later restart may resize it after the backlog has drained. */
		if (rc > 0)
			q_flags &= ~Q_RESIZE;
	}

	queue = q_open(q_flags, path, size, QUEUE_ENTRY_SIZE);
	if (queue == NULL)
		return -1;
	if (q_queue_capacity(queue) > size)
		syslog(LOG_WARNING, "Saved plugin queue %s has %zu slots, "
		       "above configured depth %u; retaining its capacity",
		       path, q_queue_capacity(queue), size);
	if (sem_init(&queue_nonempty, 0, 0) != 0) {
		int saved_errno = errno;

		q_close(queue);
		queue = NULL;
		errno = saved_errno;
		return -1;
	}
	count = q_queue_length(queue);
	for (i = 0; i < count; i++) {
		if (sem_post(&queue_nonempty) != 0) {
			int saved_errno = errno;

			sem_destroy(&queue_nonempty);
			q_close(queue);
			queue = NULL;
			errno = saved_errno;
			return -1;
		}
	}
	max_depth = count;
	overflowed = 0;
	AUDIT_ATOMIC_STORE(stopping, 0);
	AUDIT_ATOMIC_STORE(active, 1);
	return 0;
}

/* Append RECORD before waking the worker. Return 0, 1 if full, or -1
 * on another error. The caller must stop processing after -1 because the
 * disk queue may have changed even if syncing its header failed. */
int pqueue_append(const char *record)
{
	int rc, saved_errno;
	unsigned int depth;

	rc = pthread_mutex_lock(&queue_lock);
	if (rc != 0) {
		errno = rc;
		return -1;
	}
	rc = q_append(queue, record);
	saved_errno = errno;
	if (rc == 0) {
		depth = q_queue_length(queue);
		if (depth > max_depth)
			max_depth = depth;
	} else if (saved_errno == ENOSPC)
		overflowed = 1;
	pthread_mutex_unlock(&queue_lock);
	if (rc == 0) {
		sem_post(&queue_nonempty);
		return 0;
	}
	errno = saved_errno;
	return saved_errno == ENOSPC ? 1 : -1;
}

/* Return the head record in RECORD without removing it. Return its length
 * including NUL, 0 on stop, and -1 on an I/O error. */
int pqueue_peek(char *record, size_t size)
{
	int rc, saved_errno;

	do {
		rc = sem_wait(&queue_nonempty);
	} while (rc < 0 && errno == EINTR &&
		 !AUDIT_ATOMIC_LOAD(stopping));
	if (AUDIT_ATOMIC_LOAD(stopping)) {
		errno = EINTR;
		return 0;
	}
	if (rc < 0)
		return -1;
	rc = pthread_mutex_lock(&queue_lock);
	if (rc != 0) {
		errno = rc;
		return -1;
	}
	rc = q_peek(queue, record, size);
	saved_errno = errno;
	pthread_mutex_unlock(&queue_lock);
	errno = saved_errno;
	return rc;
}

/* Acknowledge the record only after the callback has returned. Return
 * 0 on success or -1 on an I/O error. */
int pqueue_drop(void)
{
	int rc, saved_errno;

	rc = pthread_mutex_lock(&queue_lock);
	if (rc != 0) {
		errno = rc;
		return -1;
	}
	rc = q_drop_head(queue);
	saved_errno = errno;
	pthread_mutex_unlock(&queue_lock);
	errno = saved_errno;
	return rc;
}

/* Stop the worker and wake its semaphore. This may run in a signal handler. */
void pqueue_stop(void)
{
	AUDIT_ATOMIC_STORE(stopping, 1);
	if (AUDIT_ATOMIC_LOAD(active))
		sem_post(&queue_nonempty);
}

/* Close the queue after the inbound and worker threads have both exited. */
void pqueue_close(void)
{
	AUDIT_ATOMIC_STORE(active, 0);
	sem_destroy(&queue_nonempty);
	q_close(queue);
	queue = NULL;
}

/* Return the number of records still pending, including any in flight. */
unsigned int pqueue_depth(void)
{
	unsigned int depth;

	pthread_mutex_lock(&queue_lock);
	depth = queue ? q_queue_length(queue) : 0;
	pthread_mutex_unlock(&queue_lock);
	return depth;
}

/* Return the largest recorded pending depth since initialization. */
unsigned int pqueue_max_depth(void)
{
	unsigned int depth;

	pthread_mutex_lock(&queue_lock);
	depth = max_depth;
	pthread_mutex_unlock(&queue_lock);
	return depth;
}

/* Return whether an append encountered a full queue. */
int pqueue_overflowed(void)
{
	int value;

	pthread_mutex_lock(&queue_lock);
	value = overflowed;
	pthread_mutex_unlock(&queue_lock);
	return value;
}

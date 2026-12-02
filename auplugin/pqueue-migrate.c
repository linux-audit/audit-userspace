/* pqueue-migrate.c -- convert legacy append-only plugin queues */
/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "auplugin.h"
#include "persistent-queue.h"
#include "pqueue-migrate.h"

/* Read one line or final unterminated record from INPUT into RECORD.
 * Return 1 for a record, 2 for a malformed line, 0 at EOF, or -1 on I/O
 * error. Discard the rest of a malformed line before looking for another. */
static int next_legacy_record(FILE *input, char *record)
{
	size_t len = 0;
	int ch, bad = 0;

	while ((ch = fgetc(input)) != EOF) {
		if (ch == '\0' || len == MAX_AUDIT_MESSAGE_LENGTH - 1)
			bad = 1;
		if (!bad)
			record[len++] = ch;
		if (ch == '\n')
			break;
	}
	if (ferror(input))
		return -1;
	if (bad)
		return 2;
	if (len == 0)
		return 0;
	record[len] = '\0';
	return 1;
}

/* Link the source to an unused backup name, or reuse a link left by an
 * interrupted conversion. Return its allocated name or NULL on error. */
static char *link_backup(const char *path, const struct stat *original,
			 int corrupt)
{
	const char *suffix = corrupt ? ".corrupt" : ".legacy";
	char *backup;
	struct stat saved;
	size_t path_len = strlen(path), suffix_len = strlen(suffix);
	size_t len;
	unsigned int attempt;
	int saved_errno;

	if (path_len > SIZE_MAX - suffix_len - 12) {
		errno = EOVERFLOW;
		return NULL;
	}
	len = path_len + suffix_len;
	backup = malloc(len + 12);
	if (backup == NULL)
		return NULL;
	for (attempt = 0; ; attempt++) {
		if (attempt == 0)
			snprintf(backup, len + 12, "%s%s", path, suffix);
		else
			snprintf(backup, len + 12, "%s%s.%u", path,
				 suffix, attempt);
		if (link(path, backup) == 0) {
			if (lstat(backup, &saved) == 0 &&
			    saved.st_dev == original->st_dev &&
			    saved.st_ino == original->st_ino)
				return backup;
			/* Never report success for an unverified source inode. */
			if (unlink(backup) == 0)
				errno = EAGAIN;
			break;
		}
		if (errno != EEXIST || lstat(backup, &saved) != 0)
			break;
		if (saved.st_dev == original->st_dev &&
		    saved.st_ino == original->st_ino)
			return backup;
		if (attempt == UINT_MAX) {
			errno = EOVERFLOW;
			break;
		}
	}
	saved_errno = errno;
	free(backup);
	errno = saved_errno;
	return NULL;
}

/* Sync the directory containing PATH after creating its backup or
 * replacing the queue file. Return 0 on success or -1 with errno set. */
static int sync_parent(const char *path)
{
	char *dir = strdup(path);
	char *slash;
	int fd, rc, saved_errno;

	if (dir == NULL)
		return -1;
	slash = strrchr(dir, '/');
	if (slash == NULL)
		strcpy(dir, ".");
	else if (slash == dir)
		slash[1] = '\0';
	else
		*slash = '\0';
	fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	free(dir);
	if (fd < 0)
		return -1;
	rc = fsync(fd);
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return rc;
}

/* Convert every parseable legacy record before a plugin starts. The new
 * queue has room for all old records plus QUEUE_SIZE live arrivals. Install
 * it atomically only after a hard-link backup of the original is durable.
 * Return 1 on conversion, 0 when no conversion is needed, or -1 on error. */
int pqueue_migrate_legacy(const char *path, unsigned int queue_size,
			  struct pqueue_migration *result)
{
	char record[MAX_AUDIT_MESSAGE_LENGTH];
	char *temp_path = NULL, *backup_path = NULL;
	struct stat before, after, named;
	struct queue *converted = NULL;
	FILE *input;
	size_t path_len, count = 0, imported = 0, capacity;
	size_t discarded = 0, skipped = 0;
	int ch, fd = -1, rc, saved_errno;

	memset(result, 0, sizeof(*result));

	fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;
	/* Another plugin may be migrating this path. Keep the original locked
	 * until its replacement and backup are both durable. */
	if (lockf(fd, F_TLOCK, 0) != 0) {
		saved_errno = errno;
		close(fd);
		errno = saved_errno;
		return -1;
	}
	input = fdopen(fd, "rb");
	if (input == NULL) {
		saved_errno = errno;
		close(fd);
		errno = saved_errno;
		return -1;
	}
	fd = -1;
	if (fstat(fileno(input), &before) != 0)
		goto error;
	if (lstat(path, &named) != 0)
		goto error;
	if (!S_ISREG(before.st_mode) || !S_ISREG(named.st_mode) ||
	    named.st_dev != before.st_dev || named.st_ino != before.st_ino) {
		errno = EINVAL;
		goto error;
	}
	ch = fgetc(input);
	if (ch == EOF) {
		if (ferror(input))
			goto error;
		fclose(input);
		return 0;
	}
	/* The binary queue's magic begins with NUL; leave it to q_open() to
	 * check the remaining magic, version, size, and saved state. */
	if (ch == '\0') {
		fclose(input);
		return 0;
	}
	if (fseeko(input, 0, SEEK_SET) != 0)
		goto error;
	while ((rc = next_legacy_record(input, record)) > 0) {
		if (rc == 2) {
			discarded++;
			continue;
		}
		if (++count > UINT32_MAX - queue_size) {
			errno = EOVERFLOW;
			goto error;
		}
	}
	if (rc < 0)
		goto error;
	capacity = count + queue_size;
	if (fseeko(input, 0, SEEK_SET) != 0)
		goto error;

	path_len = strlen(path);
	if (path_len > SIZE_MAX - sizeof(".migrateXXXXXX")) {
		errno = EOVERFLOW;
		goto error;
	}
	temp_path = malloc(path_len + sizeof(".migrateXXXXXX"));
	if (temp_path == NULL)
		goto error;
	memcpy(temp_path, path, path_len);
	memcpy(temp_path + path_len, ".migrateXXXXXX",
	       sizeof(".migrateXXXXXX"));
	fd = mkstemp(temp_path);
	if (fd < 0)
		goto error;
	if (close(fd) != 0) {
		fd = -1;
		goto error;
	}
	fd = -1;
	converted = q_open(Q_IN_FILE, temp_path, capacity, QUEUE_ENTRY_SIZE);
	if (converted == NULL)
		goto error;
	while ((rc = next_legacy_record(input, record)) > 0) {
		if (rc == 2) {
			skipped++;
			continue;
		}
		if (q_append(converted, record) != 0)
			goto error;
		imported++;
	}
	if (rc < 0)
		goto error;
	if (imported != count || skipped != discarded) {
		errno = EAGAIN;
		goto error;
	}
	if (fstat(fileno(input), &after) != 0 || lstat(path, &named) != 0)
		goto error;
	if (after.st_size != before.st_size ||
	    after.st_mtim.tv_sec != before.st_mtim.tv_sec ||
	    after.st_mtim.tv_nsec != before.st_mtim.tv_nsec ||
	    after.st_ctim.tv_sec != before.st_ctim.tv_sec ||
	    after.st_ctim.tv_nsec != before.st_ctim.tv_nsec ||
	    named.st_dev != before.st_dev || named.st_ino != before.st_ino) {
		errno = EAGAIN;
		goto error;
	}
	q_close(converted);
	converted = NULL;
	fd = open(temp_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fsync(fd) != 0)
		goto error;
	if (close(fd) != 0) {
		fd = -1;
		goto error;
	}
	fd = -1;
	backup_path = link_backup(path, &before, discarded != 0);
	if (backup_path == NULL)
		goto error;
	if (sync_parent(path) != 0)
		goto error;
	if (rename(temp_path, path) != 0)
		goto error;
	if (sync_parent(path) != 0)
		goto error;
	fclose(input);
	free(temp_path);
	result->replayed = count;
	result->discarded = discarded;
	result->backup_path = backup_path;
	return 1;

error:
	saved_errno = errno;
	if (fd >= 0)
		close(fd);
	if (converted != NULL)
		q_close(converted);
	if (temp_path != NULL)
		unlink(temp_path);
	free(temp_path);
	free(backup_path);
	fclose(input);
	errno = saved_errno;
	return -1;
}

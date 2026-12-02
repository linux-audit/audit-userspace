/* pqueue_test.c -- verify restart behavior of the file-backed plugin queue */
/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "config.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "auplugin.h"
#include "pqueue.h"
#include "persistent-queue.h"

/* Check that acknowledgements survive restart while pending and in-flight
 * records replay in order. The on-disk queue must remain bounded. */
static void recovery_test(void)
{
	char path[] = "/tmp/auplugin-pqueue-XXXXXX";
	char record[64];
	struct stat st;
	int fd = mkstemp(path);
	int flags = AUPLUGIN_Q_IN_FILE | AUPLUGIN_Q_CREAT |
		AUPLUGIN_Q_SYNC;

	assert(fd >= 0);
	assert(close(fd) == 0);
	assert(pqueue_init(2, flags, path) == 0);
	assert(pqueue_append("A\n") == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "A\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_append("B\n") == 0);
	assert(pqueue_append("C\n") == 0);
	assert(pqueue_depth() == 2);
	pqueue_close();

	assert(pqueue_init(2, flags, path) == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "B\n") == 0);
	/* A crash during the callback must replay B. */
	pqueue_close();

	assert(pqueue_init(2, flags, path) == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "B\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "C\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_append("D\n") == 0);
	fd = open(path, O_RDONLY);
	assert(fd >= 0);
	assert(fstat(fd, &st) == 0);
	assert(close(fd) == 0);
	assert(st.st_size == 3 * QUEUE_ENTRY_SIZE);
	pqueue_close();
	assert(unlink(path) == 0);
}

/* Import all legacy records, including any already handled. Keep capacity
 * for new records and retain the original bytes as a backup. */
static void legacy_file_test(void)
{
	char path[] = "/tmp/auplugin-legacy-XXXXXX";
	char backup[sizeof(path) + sizeof(".legacy")];
	char buf[8] = {0}, record[64];
	struct stat st;
	int fd = mkstemp(path);

	assert(fd >= 0);
	assert(write(fd, "A\nB\nC", 5) == 5);
	assert(close(fd) == 0);
	assert(pqueue_init(2, AUPLUGIN_Q_IN_FILE, path) == 0);
	assert(pqueue_depth() == 3);
	assert(pqueue_append("D\n") == 0);
	assert(pqueue_append("E\n") == 0);
	assert(pqueue_append("F\n") == 1);
	assert(pqueue_overflowed() == 1);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "A\n") == 0);
	assert(pqueue_drop() == 0);
	pqueue_close();

	/* The saved capacity remains usable when the configured depth is 2. */
	assert(pqueue_init(2, AUPLUGIN_Q_IN_FILE | AUPLUGIN_Q_RESIZE,
			   path) == 0);
	assert(pqueue_depth() == 4);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "B\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 2);
	assert(strcmp(record, "C") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "D\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "E\n") == 0);
	assert(pqueue_drop() == 0);
	pqueue_close();

	assert(snprintf(backup, sizeof(backup), "%s.legacy", path) > 0);
	fd = open(backup, O_RDONLY);
	assert(fd >= 0);
	assert(read(fd, buf, sizeof(buf)) == 5);
	assert(memcmp(buf, "A\nB\nC", 5) == 0);
	assert(close(fd) == 0);
	fd = open(path, O_RDONLY);
	assert(fd >= 0);
	assert(fstat(fd, &st) == 0);
	assert(st.st_size == 6 * QUEUE_ENTRY_SIZE);
	assert(read(fd, buf, 1) == 1 && buf[0] == '\0');
	assert(close(fd) == 0);
	assert(unlink(backup) == 0);
	assert(unlink(path) == 0);
}

/* A wholly malformed legacy file is retained under a fresh backup name,
 * while the new binary queue remains writable across a restart. */
static void malformed_legacy_test(void)
{
	char path[] = "/tmp/auplugin-overlong-XXXXXX";
	char record[MAX_AUDIT_MESSAGE_LENGTH];
	char old_backup[sizeof(path) + sizeof(".corrupt")];
	char backup[sizeof(path) + sizeof(".corrupt.1")];
	char recovered[32];
	struct stat st;
	int fd = mkstemp(path);

	assert(fd >= 0);
	memset(record, 'X', sizeof(record));
	assert(write(fd, record, sizeof(record)) == sizeof(record));
	assert(close(fd) == 0);
	assert(snprintf(old_backup, sizeof(old_backup), "%s.corrupt",
			path) > 0);
	fd = open(old_backup, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(fd >= 0);
	assert(write(fd, "prior", 5) == 5);
	assert(close(fd) == 0);
	assert(pqueue_init(2, AUPLUGIN_Q_IN_FILE, path) == 0);
	assert(pqueue_depth() == 0);
	assert(pqueue_append("new\n") == 0);
	pqueue_close();
	assert(pqueue_init(2, AUPLUGIN_Q_IN_FILE, path) == 0);
	assert(pqueue_depth() == 1);
	assert(pqueue_peek(recovered, sizeof(recovered)) == 5);
	assert(strcmp(recovered, "new\n") == 0);
	assert(pqueue_drop() == 0);
	pqueue_close();
	assert(snprintf(backup, sizeof(backup), "%s.corrupt.1",
			path) > 0);
	assert(stat(backup, &st) == 0);
	assert(st.st_size == sizeof(record));
	fd = open(old_backup, O_RDONLY);
	assert(fd >= 0);
	assert(read(fd, recovered, sizeof(recovered)) == 5);
	assert(memcmp(recovered, "prior", 5) == 0);
	assert(close(fd) == 0);
	assert(unlink(old_backup) == 0);
	assert(unlink(backup) == 0);
	assert(unlink(path) == 0);
}

/* Malformed lines do not hide intact lines that follow them. */
static void mixed_legacy_test(void)
{
	char path[] = "/tmp/auplugin-mixed-XXXXXX";
	char backup[sizeof(path) + sizeof(".corrupt")];
	char overlong[MAX_AUDIT_MESSAGE_LENGTH];
	char record[32];
	int fd = mkstemp(path);

	assert(fd >= 0);
	memset(overlong, 'X', sizeof(overlong));
	assert(write(fd, "A\n", 2) == 2);
	assert(write(fd, overlong, sizeof(overlong)) == sizeof(overlong));
	assert(write(fd, "\nB\nbad\0line\nC\n", 14) == 14);
	assert(close(fd) == 0);
	assert(pqueue_init(2, AUPLUGIN_Q_IN_FILE, path) == 0);
	assert(pqueue_depth() == 3);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "A\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "B\n") == 0);
	assert(pqueue_drop() == 0);
	assert(pqueue_peek(record, sizeof(record)) == 3);
	assert(strcmp(record, "C\n") == 0);
	assert(pqueue_drop() == 0);
	pqueue_close();
	assert(snprintf(backup, sizeof(backup), "%s.corrupt", path) > 0);
	assert(access(backup, F_OK) == 0);
	assert(unlink(backup) == 0);
	assert(unlink(path) == 0);
}

/* Resizing must not replace the just-synced conversion during startup. */
static void legacy_resize_test(void)
{
	char path[] = "/tmp/auplugin-legacy-resize-XXXXXX";
	char backup[sizeof(path) + sizeof(".legacy")];
	struct stat st;
	int fd = mkstemp(path);

	assert(fd >= 0);
	assert(write(fd, "A\n", 2) == 2);
	assert(close(fd) == 0);
	assert(pqueue_init(4, AUPLUGIN_Q_IN_FILE | AUPLUGIN_Q_RESIZE,
			   path) == 0);
	assert(stat(path, &st) == 0);
	assert(st.st_size == 6 * QUEUE_ENTRY_SIZE);
	pqueue_close();
	assert(snprintf(backup, sizeof(backup), "%s.legacy", path) > 0);
	assert(unlink(backup) == 0);
	assert(unlink(path) == 0);
}

/* A damaged slot must stop recovery without advancing the saved head. */
static void damaged_slot_test(void)
{
	char path[] = "/tmp/auplugin-damaged-XXXXXX";
	char slot[QUEUE_ENTRY_SIZE];
	char record[64];
	int fd = mkstemp(path);
	int flags = AUPLUGIN_Q_IN_FILE | AUPLUGIN_Q_SYNC;

	assert(fd >= 0);
	assert(close(fd) == 0);
	assert(pqueue_init(1, flags, path) == 0);
	assert(pqueue_append("A\n") == 0);
	pqueue_close();
	memset(slot, 'X', sizeof(slot));
	fd = open(path, O_RDWR);
	assert(fd >= 0);
	assert(pwrite(fd, slot, sizeof(slot), QUEUE_ENTRY_SIZE) ==
	       (ssize_t)sizeof(slot));
	assert(close(fd) == 0);
	assert(pqueue_init(1, flags, path) == 0);
	assert(pqueue_peek(record, sizeof(record)) == -1);
	assert(errno == EIO);
	assert(pqueue_depth() == 1);
	pqueue_close();
	assert(unlink(path) == 0);
}

int main(void)
{
	recovery_test();
	legacy_file_test();
	malformed_legacy_test();
	mixed_legacy_test();
	legacy_resize_test();
	damaged_slot_test();
	return 0;
}

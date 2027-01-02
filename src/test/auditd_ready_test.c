/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Record write boundaries with the real event accounting and a fake disk. */
#include "config.h"
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/vfs.h>
#include <unistd.h>
#include "auditd-event.h"
#include "private.h"

static int active, fail_probe, written, probes, syncs;
static int groups[32], writes;

extern ssize_t __real_writev(int fd, const struct iovec *iov, int n);
extern int __real_fstatfs(int fd, struct statfs *buf);
extern int __real_fsync(int fd);

/* Count complete records on the test descriptor and accept all bytes. */
ssize_t __wrap_writev(int fd, const struct iovec *iov, int n)
{
	ssize_t bytes = 0;

	if (!active || fd != STDOUT_FILENO)
		return __real_writev(fd, iov, n);
	assert(n > 0 && n % 2 == 0 && n <= 2 * AUDIT_MAX_REPLIES);
	assert((unsigned int)writes < sizeof(groups) / sizeof(groups[0]));
	groups[writes++] = n / 2;
	for (int i = 0; i < n; i += 2) {
		assert(iov[i+1].iov_len == 1);
		assert(memcmp(iov[i+1].iov_base, "\n", 1) == 0);
		bytes += iov[i].iov_len + 1;
		written++;
	}
	return bytes;
}

/* Return plentiful space or fail one query to exercise immediate retry. */
int __wrap_fstatfs(int fd, struct statfs *buf)
{
	if (!active || fd != STDOUT_FILENO)
		return __real_fstatfs(fd, buf);
	probes++;
	if (fail_probe) {
		fail_probe = 0;
		errno = EIO;
		return -1;
	}
	*buf = (struct statfs){ .f_bsize = 4096, .f_bavail = 65536 };
	return 0;
}

/* Check the exact position of the inline sync, returning success. */
int __wrap_fsync(int fd)
{
	if (!active || fd != STDOUT_FILENO)
		return __real_fsync(fd);
	assert(written == 13);
	syncs++;
	return 0;
}

/*
 * Reuse the descriptor from the foreground formatter fixture. Switching
 * its configuration exercises the background writer without opening a
 * privileged log directory. Restore the fixture when finished.
 */
void test_ready_writes(struct daemon_conf *conf)
{
	struct daemon_conf saved = *conf;
	struct auditd_event event = { 0 };
	struct auditd_event *ready[AUDIT_MAX_REPLIES];
	char line[2048];

	if (AUDIT_MAX_REPLIES < 8)
		return;
	active = 1;
	conf->daemonize = D_BACKGROUND;
	conf->write_logs = 1;
	conf->max_log_size = 1;
	conf->flush = FT_NONE;
	memset(line, 'a', sizeof(line));
	line[255] = '\0';
	line[2047] = '\0';
	event.reply.message = line;
	for (int i = 0; i < AUDIT_MAX_REPLIES; i++)
		ready[i] = &event;

	/* The startup record cannot trigger SINGLE before notification. */
	log_ready_events(ready, 0);
	assert(writes == 0);
	log_ready_events(ready, 1);
	assert(written == 1 && probes == 0);
	start_space_checks();
	assert(probes == 1);

	/* Eight 256-byte lines leave the file-size residue unchanged. */
	log_ready_events(ready, 1);
	assert(written == 2 && probes == 1);
	log_ready_events(ready, 8);
	assert(writes == 4 && groups[2] == 7 && groups[3] == 1);
	assert(written == 10 && probes == 2);

	conf->flush = FT_INCREMENTAL;
	conf->freq = 3;
	log_ready_events(ready, 4);
	assert(writes == 6 && groups[4] == 3 && groups[5] == 1);
	assert(syncs == 1 && written == 14 && probes == 2);

	/* Two longer records cross 4 KiB before the next count limit. */
	conf->flush = FT_NONE;
	line[255] = 'a';
	fail_probe = 1;
	log_ready_events(ready, 3);
	assert(writes == 8 && groups[6] == 2 && groups[7] == 1);
	assert(written == 17 && probes == 4 && !fail_probe);

	conf->flush = FT_DATA;
	log_ready_events(ready, 2);
	assert(writes == 10 && groups[8] == 1 && groups[9] == 1);
	assert(written == 19 && probes == 5);
	*conf = saved;
	active = 0;
}

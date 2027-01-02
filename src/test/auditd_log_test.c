/* auditd_log_test.c - audit log write and path permission tests
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "config.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include "auditd-log.h"
#include "private.h"

static const int *writev_results;
static size_t writev_results_left;

extern ssize_t __real_writev(int fd, const struct iovec *iov, int count);

/* Apply the next scripted result to fd and iov, or call writev normally. */
ssize_t __wrap_writev(int fd, const struct iovec *iov, int count)
{
	int result;

	if (!writev_results_left)
		return __real_writev(fd, iov, count);
	writev_results_left--;
	result = *writev_results++;
	if (result < 0) {
		errno = -result;
		return -1;
	}
	/* A short write may stop in any vector, including a newline. */
	int left = result;
	for (int i = 0; left && i < count; i++) {
		size_t n = iov[i].iov_len < (size_t)left ?
				iov[i].iov_len : (size_t)left;

		assert(write(fd, iov[i].iov_base, n) == (ssize_t)n);
		left -= n;
	}
	assert(!left);
	return result;
}

/* Check the byte count, the emitted bytes, and the final write status. */
static void test_log_write(const int *results, size_t count, int error,
		const char *expected)
{
	char buf[sizeof("record\n")];
	size_t written;
	int fds[2];
	int rc;

	assert(pipe(fds) == 0);
	writev_results = results;
	writev_results_left = count;
	rc = auditd_log_write(fds[1], "record", &written);
	if (error)
		assert(rc == -1 && errno == error);
	else
		assert(rc == 0);
	assert(writev_results_left == 0);
	assert(written == strlen(expected));
	assert(close(fds[1]) == 0);
	assert(read(fds[0], buf, sizeof(buf)) == (ssize_t)written);
	assert(memcmp(buf, expected, written) == 0);
	assert(close(fds[0]) == 0);
}

/*
 * Exercise every split, including an empty middle record if it fits.
 * Verify the accepted prefix when the next write fails.
 */
static void test_group_write(void)
{
	static const char text[] = "abc\n"
#if AUDIT_MAX_REPLIES >= 3
			"\n"
#endif
			"defg\n";
	char buf[sizeof(text)];
	int fds[2];

	for (int split = 1; split < (int)sizeof(text) - 1; split++) {
		for (int fail = 0; fail < 2; fail++) {
			struct iovec parts[] = {
				{ "abc", 3 },
#if AUDIT_MAX_REPLIES >= 3
				{ "", 0 },
#endif
				{ "defg", 4 }
			};
			int script[] = { split, fail ? -ENOSPC : -EINTR };
			size_t written;
			int rc;

			assert(pipe(fds) == 0);
			writev_results = script;
			writev_results_left = 2;
			rc = auditd_log_writev(fds[1], parts,
				sizeof(parts) / sizeof(*parts), &written);
			if (fail)
				assert(rc == -1 && errno == ENOSPC);
			else
				assert(rc == 0);
			assert(!writev_results_left);
			assert(written == (fail ? (size_t)split :
					   sizeof(text) - 1));
			assert(close(fds[1]) == 0);
			assert(read(fds[0], buf, sizeof(buf)) ==
					(ssize_t)written);
			assert(!memcmp(buf, text, written));
			assert(close(fds[0]) == 0);
		}
	}
}

/* Verify the upper bound and reject a larger group before writing. */
static void test_group_limit(void)
{
	struct iovec records[AUDIT_MAX_REPLIES];
	int fds[2];
	size_t bytes;
	char buf[2 * AUDIT_MAX_REPLIES];

	for (int i = 0; i < AUDIT_MAX_REPLIES; i++)
		records[i] = (struct iovec){ "x", 1 };
	assert(pipe(fds) == 0);
	assert(auditd_log_writev(fds[1], records, AUDIT_MAX_REPLIES + 1,
				 &bytes) == -1);
	assert(bytes == 0 && errno == EINVAL);
	assert(auditd_log_writev(fds[1], records, AUDIT_MAX_REPLIES,
				 &bytes) == 0);
	assert(bytes == sizeof(buf));
	assert(close(fds[1]) == 0);
	assert(read(fds[0], buf, sizeof(buf)) == (ssize_t)bytes);
	for (size_t i = 0; i < bytes; i += 2)
		assert(buf[i] == 'x' && buf[i + 1] == '\n');
	assert(close(fds[0]) == 0);
}

/*
 * make_path - construct a path within the disposable test root
 * @path: output buffer
 * @size: size of the output buffer
 * @root: test-root pathname
 * @suffix: path relative to the test root
 *
 * Returns: None. The test aborts if the path does not fit.
 */
static void make_path(char *path, size_t size, const char *root,
		const char *suffix)
{
	int rc = snprintf(path, size, "%s/%s", root, suffix);

	assert(rc > 0 && (size_t)rc < size);
}

/*
 * make_directory - create one test directory with an exact mode
 * @path: directory pathname
 * @mode: directory mode
 *
 * Returns: None. The test aborts on failure.
 */
static void make_directory(const char *path, mode_t mode)
{
	assert(mkdir(path, mode) == 0);
	assert(chmod(path, mode) == 0);
}

/*
 * make_file - create one disposable regular file with an exact mode
 * @path: file pathname
 * @mode: file mode
 *
 * Returns: None. The test aborts on failure.
 */
static void make_file(const char *path, mode_t mode)
{
	int fd = open(path, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, mode);

	assert(fd >= 0);
	assert(close(fd) == 0);
	assert(chmod(path, mode) == 0);
}

/*
 * object_mode - read the permission bits for one test object
 * @path: object pathname
 *
 * Returns the permission bits. The test aborts on failure.
 */
static mode_t object_mode(const char *path)
{
	struct stat st;

	assert(stat(path, &st) == 0);
	return st.st_mode & 0777;
}

/*
 * object_group - read the group owner for one test object
 * @path: object pathname
 *
 * Returns the group ID. The test aborts on failure.
 */
static gid_t object_group(const char *path)
{
	struct stat st;

	assert(stat(path, &st) == 0);
	return st.st_gid;
}

/*
 * setup_tree - create the trusted and untrusted path test fixtures
 * @root: disposable test-root pathname
 *
 * Returns: None. The test aborts on failure.
 */
static void setup_tree(const char *root)
{
	char path[PATH_MAX];

	make_path(path, sizeof(path), root, "trusted");
	make_directory(path, 0700);
	make_path(path, sizeof(path), root, "trusted/log-dir");
	make_directory(path, 0700);
	make_path(path, sizeof(path), root, "trusted/victim-dir");
	make_directory(path, 0700);
	make_path(path, sizeof(path), root, "trusted/shared-dir");
	make_directory(path, 0755);
	make_path(path, sizeof(path), root, "trusted/log-link");
	assert(symlink("/trusted/log-dir", path) == 0);

	make_path(path, sizeof(path), root, "unsafe");
	make_directory(path, 0770);
	make_path(path, sizeof(path), root, "unsafe/log-dir");
	make_directory(path, 0700);
}

/*
 * test_group_repair_and_leaf_symlinks - verify legitimate repair behavior
 * @root: disposable test-root pathname
 * @root_fd: descriptor treated as the test resolution root
 * @policy: ownership and mode policy for the test
 *
 * Returns: None. The test aborts on failure.
 */
static void test_group_repair_and_leaf_symlinks(const char *root,
		int root_fd, const struct auditd_log_policy *policy)
{
	struct auditd_log_path log_path;
	char archive[PATH_MAX], skipped[PATH_MAX], current[PATH_MAX];
	char victim[PATH_MAX], numbered_link[PATH_MAX];

	make_path(archive, sizeof(archive), root,
		"trusted/log-dir/audit.log.1");
	make_file(archive, 0600);
	make_path(skipped, sizeof(skipped), root,
		"trusted/log-dir/audit.log.3");
	make_file(skipped, 0600);
	make_path(current, sizeof(current), root,
		"trusted/log-dir/audit.log");
	make_path(victim, sizeof(victim), root, "trusted/current-victim");
	make_file(victim, 0666);
	assert(symlink("../current-victim", current) == 0);

	assert(auditd_log_path_openat(&log_path, root_fd,
		"/trusted/log-dir/audit.log", policy) == 0);
	assert(auditd_log_repair_permissions(&log_path, policy) == 1);
	errno = 0;
	assert(openat(log_path.dir_fd, log_path.file_name,
		O_WRONLY|O_NOFOLLOW|O_CLOEXEC) == -1);
	assert(errno == ELOOP);
	auditd_log_path_close(&log_path);
	make_path(current, sizeof(current), root, "trusted/log-dir");
	assert(object_mode(current) == 0750);
	assert(object_group(current) == policy->group);
	assert(object_mode(archive) == 0440);
	assert(object_mode(skipped) == 0600);
	assert(object_mode(victim) == 0666);

	assert(unlink(archive) == 0);
	make_path(numbered_link, sizeof(numbered_link), root,
		"trusted/log-dir/audit.log.1");
	make_path(victim, sizeof(victim), root, "trusted/numbered-victim");
	make_file(victim, 0666);
	assert(symlink("../numbered-victim", numbered_link) == 0);
	assert(auditd_log_path_openat(&log_path, root_fd,
		"/trusted/log-dir/audit.log", policy) == 0);
	errno = 0;
	assert(auditd_log_repair_permissions(&log_path, policy) == -1);
	assert(errno == ELOOP);
	auditd_log_path_close(&log_path);
	assert(object_mode(victim) == 0666);
}

/*
 * test_untrusted_components_are_rejected - reject writable and symlink paths
 * @root: disposable test-root pathname
 * @root_fd: descriptor treated as the test resolution root
 * @policy: ownership policy for the test
 *
 * Returns: None. The test aborts on failure.
 */
static void test_untrusted_components_are_rejected(const char *root,
		int root_fd, const struct auditd_log_policy *policy)
{
	struct auditd_log_path log_path;
	char victim[PATH_MAX];

	make_path(victim, sizeof(victim), root, "trusted/victim-dir");
	errno = 0;
	assert(auditd_log_path_openat(&log_path, root_fd,
		"/unsafe/log-dir/audit.log", policy) == -1);
	assert(errno == EPERM);
	assert(object_mode(victim) == 0700);

	errno = 0;
	assert(auditd_log_path_openat(&log_path, root_fd,
		"/trusted/log-link/audit.log", policy) == -1);
	assert(object_mode(victim) == 0700);
}

/*
 * test_root_group_preserves_directory - avoid changing an ordinary parent
 * @root: disposable test-root pathname
 * @root_fd: descriptor treated as the test resolution root
 * @policy: ownership policy for the test
 *
 * Returns 1 when repair succeeds without changing the directory and 0
 * otherwise.
 */
static int test_root_group_preserves_directory(const char *root, int root_fd,
		const struct auditd_log_policy *policy)
{
	struct auditd_log_policy root_policy = *policy;
	struct auditd_log_path log_path;
	char directory[PATH_MAX];
	mode_t mode;
	gid_t group;
	int rc;

	root_policy.group = 0;
	root_policy.num_logs = 1;
	make_path(directory, sizeof(directory), root, "trusted/shared-dir");
	group = object_group(directory);
	assert(auditd_log_path_openat(&log_path, root_fd,
		"/trusted/shared-dir/audit.log", &root_policy) == 0);
	rc = auditd_log_repair_permissions(&log_path, &root_policy);
	auditd_log_path_close(&log_path);
	mode = object_mode(directory);
	return rc == 0 && mode == 0755 && object_group(directory) == group;
}

/*
 * test_search_only_ancestor - traverse a parent without directory read access
 * @root: disposable test-root pathname
 * @root_fd: descriptor treated as the test resolution root
 * @policy: ownership policy for the test
 *
 * Returns: None. The test aborts on failure.
 */
static void test_search_only_ancestor(const char *root, int root_fd,
		const struct auditd_log_policy *policy)
{
	struct auditd_log_policy root_policy = *policy;
	struct auditd_log_path log_path;
	char ancestor[PATH_MAX], directory[PATH_MAX];
	uid_t uid = geteuid();

	root_policy.group = 0;
	root_policy.num_logs = 1;
	make_path(ancestor, sizeof(ancestor), root, "search-only");
	make_directory(ancestor, 0700);
	make_path(directory, sizeof(directory), root, "search-only/log-dir");
	make_directory(directory, 0755);
	assert(chmod(ancestor, 0111) == 0);
	if (uid == 0) {
		/* Root-run CI must not bypass the missing read permission. */
		assert(chmod(root, 0711) == 0);
		assert(seteuid(65534) == 0);
	}
	errno = 0;
	assert(openat(root_fd, "search-only",
		O_RDONLY|O_DIRECTORY|O_CLOEXEC) == -1);
	assert(errno == EACCES);
	assert(auditd_log_path_openat(&log_path, root_fd,
		"/search-only/log-dir/audit.log", &root_policy) == 0);
	assert(auditd_log_repair_permissions(&log_path, &root_policy) == 0);
	auditd_log_path_close(&log_path);
	if (uid == 0) {
		assert(seteuid(0) == 0);
		assert(chmod(root, 0700) == 0);
	}
	assert(chmod(ancestor, 0700) == 0);
	assert(rmdir(directory) == 0);
	assert(rmdir(ancestor) == 0);
}

/*
 * cleanup_tree - remove every disposable test fixture
 * @root: disposable test-root pathname
 *
 * Returns: None. The test aborts on failure.
 */
static void cleanup_tree(const char *root)
{
	static const char *files[] = {
		"trusted/log-dir/audit.log",
		"trusted/log-dir/audit.log.1",
		"trusted/log-dir/audit.log.3",
		"trusted/current-victim",
		"trusted/numbered-victim",
		"trusted/log-link",
		NULL,
	};
	char path[PATH_MAX];
	unsigned int i;

	for (i = 0; files[i]; i++) {
		make_path(path, sizeof(path), root, files[i]);
		assert(unlink(path) == 0);
	}
	make_path(path, sizeof(path), root, "trusted/log-dir");
	assert(rmdir(path) == 0);
	make_path(path, sizeof(path), root, "trusted/victim-dir");
	assert(rmdir(path) == 0);
	make_path(path, sizeof(path), root, "trusted/shared-dir");
	assert(rmdir(path) == 0);
	make_path(path, sizeof(path), root, "trusted");
	assert(rmdir(path) == 0);
	make_path(path, sizeof(path), root, "unsafe/log-dir");
	assert(rmdir(path) == 0);
	make_path(path, sizeof(path), root, "unsafe");
	assert(rmdir(path) == 0);
	assert(rmdir(root) == 0);
}

/*
 * main - run audit log write and path permission regression coverage
 *
 * Returns EXIT_SUCCESS when every assertion passes.
 */
int main(void)
{
	const int interrupted[] = { -EINTR, 3, -EINTR, 3, -EINTR };
	const int disk_full[] = { 3, -ENOSPC };
	const int no_progress[] = { 0 };
	struct auditd_log_policy policy = {
		.owner = geteuid(),
		.group = geteuid() == 0 ? 1 : getegid(),
		.num_logs = 4,
	};
	char root[] = "auditd-log-test-XXXXXX";
	int root_fd, root_group_preserved;

	if (AUDIT_MAX_REPLIES >= 2)
		test_group_write();
	test_group_limit();
	test_log_write(interrupted, 5, 0, "record\n");
	test_log_write(disk_full, 2, ENOSPC, "rec");
	test_log_write(no_progress, 1, EIO, "");

	assert(mkdtemp(root) != NULL);
	assert(chmod(root, 0700) == 0);
	root_fd = open(root, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
	assert(root_fd >= 0);
	setup_tree(root);
	test_search_only_ancestor(root, root_fd, &policy);
	test_untrusted_components_are_rejected(root, root_fd, &policy);
	root_group_preserved = test_root_group_preserves_directory(root,
		root_fd, &policy);
	test_group_repair_and_leaf_symlinks(root, root_fd, &policy);
	assert(close(root_fd) == 0);
	cleanup_tree(root);
	assert(root_group_preserved);
	return EXIT_SUCCESS;
}

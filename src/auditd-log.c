/* auditd-log.c --
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
#include "auditd-log.h"
#include "private.h"

/*
 * auditd_log_write - append a formatted record and its newline
 * @fd: descriptor for the audit log
 * @message: NUL-terminated record, or NULL after a formatting allocation fails
 * @written: bytes accepted by the kernel, including on failure
 *
 * Returns 0 when the entire record was written, or -1 with errno set.
 */
int auditd_log_write(int fd, const char *message, size_t *written)
{
	struct iovec record;

	/* Keep the placeholder previously emitted by fprintf. */
	if (message == NULL)
		message = "(null)";
	record.iov_base = (void *)message;
	record.iov_len = strlen(message);
	return auditd_log_writev(fd, &record, 1, written);
}

/*
 * Append nr records and their newlines in arrival order. A short write
 * advances only the local vectors, leaving the caller's lengths intact.
 * Return zero or -1 with errno and the number of bytes accepted.
 */
int auditd_log_writev(int fd, const struct iovec *records, int nr,
		size_t *written)
{
	struct iovec parts[2 * AUDIT_MAX_REPLIES];
	struct iovec *part = parts;
	int count;

	*written = 0;
	if (nr < 1 || nr > AUDIT_MAX_REPLIES) {
		errno = EINVAL;
		return -1;
	}
	for (int i = 0; i < nr; i++) {
		parts[2 * i] = records[i];
		parts[2 * i + 1] = (struct iovec){ "\n", 1 };
	}
	count = nr * 2;
	while (count) {
		ssize_t rc;

		do {
			rc = writev(fd, part, count);
		} while (rc < 0 && errno == EINTR);
		if (rc < 0)
			return -1;
		if (rc == 0) {
			errno = EIO;
			return -1;
		}

		/* Resume at the first byte the kernel has not accepted. */
		*written += rc;
		while (count && (size_t)rc >= part->iov_len) {
			rc -= part->iov_len;
			part++;
			count--;
		}
		if (count) {
			part->iov_base = (char *)part->iov_base + rc;
			part->iov_len -= rc;
		}
	}
	return 0;
}

/*
 * validate_directory - verify that only the trusted owner can modify a dir
 * @dir_fd: descriptor for the directory to validate
 * @policy: ownership policy for the audit log hierarchy
 * @result: optional output for the directory metadata
 *
 * Returns 0 for a trusted directory and -1 with errno set otherwise.
 */
static int validate_directory(int dir_fd,
		const struct auditd_log_policy *policy, struct stat *result)
{
	struct stat st;

	if (fstat(dir_fd, &st) < 0)
		return -1;
	if (!S_ISDIR(st.st_mode)) {
		errno = ENOTDIR;
		return -1;
	}
	if (st.st_uid != policy->owner ||
			(st.st_mode & (S_IWGRP|S_IWOTH))) {
		errno = EPERM;
		return -1;
	}
	if (result)
		*result = st;
	return 0;
}

/*
 * open_directory - open and validate one non-symlink directory component
 * @dir_fd: descriptor for the containing directory
 * @name: component name to open
 * @policy: ownership policy for the audit log hierarchy
 *
 * Returns an owned O_PATH directory descriptor on success and -1 on failure.
 */
static int open_directory(int dir_fd, const char *name,
		const struct auditd_log_policy *policy)
{
	int fd;

	/* Ancestors need search/getattr access, not SELinux directory read. */
	fd = openat(dir_fd, name,
		O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (validate_directory(fd, policy, NULL) < 0) {
		int saved_errno = errno;

		close(fd);
		errno = saved_errno;
		return -1;
	}
	return fd;
}

/*
 * open_trusted_directory - open a directory without following symlinks
 * @root_fd: descriptor treated as the root of the absolute path
 * @directory: directory path to resolve
 * @policy: ownership policy for every traversed component
 *
 * Returns an owned descriptor for the resolved directory or -1 on failure.
 */
static int open_trusted_directory(int root_fd, const char *directory,
		const struct auditd_log_policy *policy)
{
	char *component, *copy, *saveptr;
	int dir_fd, fd;

	dir_fd = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
	if (dir_fd < 0)
		return -1;
	if (validate_directory(dir_fd, policy, NULL) < 0)
		goto bad_dir;

	copy = strdup(directory);
	if (copy == NULL)
		goto bad_dir;
	component = strtok_r(copy, "/", &saveptr);
	while (component) {
		/* Dot components make the configured path needlessly ambiguous. */
		if (strcmp(component, ".") == 0 ||
				strcmp(component, "..") == 0) {
			errno = EINVAL;
			goto bad_copy;
		}
		fd = open_directory(dir_fd, component, policy);
		if (fd < 0)
			goto bad_copy;
		close(dir_fd);
		dir_fd = fd;
		component = strtok_r(NULL, "/", &saveptr);
	}
	/* Permission repair needs a normal descriptor for fchmod/fchown. */
	fd = openat(dir_fd, ".",
		O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
	if (fd < 0)
		goto bad_copy;
	close(dir_fd);
	free(copy);
	return fd;

bad_copy:
	{
		int saved_errno = errno;

		free(copy);
		close(dir_fd);
		errno = saved_errno;
	}
	return -1;
bad_dir:
	{
		int saved_errno = errno;

		close(dir_fd);
		errno = saved_errno;
	}
	return -1;
}

/*
 * auditd_log_path_openat - resolve an audit log beneath a supplied root
 * @path: result containing the pinned directory and log-file name
 * @root_fd: descriptor treated as the root of absolute paths
 * @file: absolute audit log path to resolve
 * @policy: ownership policy for every traversed component
 *
 * Returns 0 on success and -1 with errno set on failure.
 */
int auditd_log_path_openat(struct auditd_log_path *path, int root_fd,
		const char *file, const struct auditd_log_policy *policy)
{
	char *parent, *slash;
	int dir_fd;

	path->dir_fd = -1;
	path->file_name = NULL;
	if (file[0] != '/') {
		errno = EINVAL;
		return -1;
	}
	parent = strdup(file);
	if (parent == NULL)
		return -1;
	slash = strrchr(parent, '/');
	if (slash == NULL || slash[1] == 0 ||
			strcmp(slash + 1, ".") == 0 ||
			strcmp(slash + 1, "..") == 0) {
		free(parent);
		errno = EINVAL;
		return -1;
	}
	path->file_name = strdup(slash + 1);
	if (path->file_name == NULL) {
		free(parent);
		return -1;
	}
	if (slash == parent)
		slash[1] = 0;
	else
		*slash = 0;

	dir_fd = open_trusted_directory(root_fd, parent, policy);
	free(parent);
	if (dir_fd < 0) {
		free(path->file_name);
		path->file_name = NULL;
		return -1;
	}
	path->dir_fd = dir_fd;
	return 0;
}

/*
 * auditd_log_path_open - resolve an audit log beneath the system root
 * @path: result containing the pinned directory and log-file name
 * @file: absolute audit log path to resolve
 * @policy: ownership policy for every traversed component
 *
 * Returns 0 on success and -1 with errno set on failure.
 */
int auditd_log_path_open(struct auditd_log_path *path, const char *file,
		const struct auditd_log_policy *policy)
{
	int root_fd, rc, saved_errno;

	root_fd = open("/", O_PATH|O_DIRECTORY|O_CLOEXEC);
	if (root_fd < 0)
		return -1;
	rc = auditd_log_path_openat(path, root_fd, file, policy);
	saved_errno = errno;
	close(root_fd);
	errno = saved_errno;
	return rc;
}

/*
 * validate_log_file - require an opened historical log to be trusted
 * @fd: descriptor for the historical log
 * @policy: ownership policy for audit log objects
 * @result: output for the log metadata
 *
 * Returns 0 for a trusted regular file and -1 otherwise.
 */
static int validate_log_file(int fd,
		const struct auditd_log_policy *policy, struct stat *result)
{
	if (fstat(fd, result) < 0)
		return -1;
	if (!S_ISREG(result->st_mode) || result->st_uid != policy->owner) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

/*
 * auditd_log_repair_permissions - repair a pinned log directory and archives
 * @path: pinned audit log directory and current-log name
 * @policy: desired owner, group, and numbered-log count
 *
 * Returns 1 when the directory changed, 0 when it did not, and -1 with errno
 * set on failure.
 */
int auditd_log_repair_permissions(const struct auditd_log_path *path,
		const struct auditd_log_policy *policy)
{
	mode_t dir_mode = policy->group ? 0750 : 0700;
	mode_t log_mode = policy->group ? 0440 : 0400;
	struct stat dir_st;
	size_t name_len;
	char *name;
	unsigned int directory_changed = 0, i;

	/* Never repair a directory that was writable by an untrusted user. */
	if (validate_directory(path->dir_fd, policy, &dir_st) < 0)
		return -1;
	/* A non-root log_group explicitly opts into directory repair. */
	if (policy->group) {
		if (dir_st.st_gid != policy->group) {
			if (fchown(path->dir_fd, (uid_t)-1, policy->group) < 0)
				return -1;
			directory_changed = 1;
		}
		if ((dir_st.st_mode & 07777) != dir_mode) {
			if (fchmod(path->dir_fd, dir_mode) < 0)
				return -1;
			directory_changed = 1;
		}
	}

	name_len = strlen(path->file_name) + 16;
	name = malloc(name_len);
	if (name == NULL)
		return -1;
	for (i = 1; i < policy->num_logs; i++) {
		struct stat st;
		int fd;

		snprintf(name, name_len, "%s.%u", path->file_name, i);
		fd = openat(path->dir_fd, name,
			O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
		if (fd < 0 && errno == ENOENT)
			break;
		if (fd < 0)
			goto bad;
		if (validate_log_file(fd, policy, &st) < 0 ||
				(((st.st_mode & 07777) != log_mode) &&
				fchmod(fd, log_mode) < 0)) {
			int saved_errno = errno;

			close(fd);
			errno = saved_errno;
			goto bad;
		}
		close(fd);
	}
	free(name);
	return directory_changed;

bad:
	{
		int saved_errno = errno;

		free(name);
		errno = saved_errno;
	}
	return -1;
}

/*
 * auditd_log_path_close - release a pinned audit log path
 * @path: path object to release
 *
 * Returns: None.
 */
void auditd_log_path_close(struct auditd_log_path *path)
{
	if (path->dir_fd >= 0)
		close(path->dir_fd);
	free(path->file_name);
	path->dir_fd = -1;
	path->file_name = NULL;
}

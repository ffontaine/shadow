// SPDX-FileCopyrightText: 2026, shadow-utils maintainers
// SPDX-License-Identifier: BSD-3-Clause


#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>  // Required by <cmocka.h>
#include <stddef.h>  // Required by <cmocka.h>
#include <setjmp.h>  // Required by <cmocka.h>
#include <signal.h>
#include <stdint.h>  // Required by <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cmocka.h>

#include "commonio.h"


static int close_hook_result = 1;

static int
close_hook(void)
{
	return close_hook_result;
}

static const struct commonio_ops fake_ops = {
	.cio_dup        = NULL,
	.cio_free       = NULL,
	.cio_getname    = NULL,
	.cio_parse      = NULL,
	.cio_put        = NULL,
	.cio_open_hook  = NULL,
	.cio_close_hook = close_hook,
};

struct fixture {
	char               dir[64];
	char               dbfile[96];
	char               lockfile[104];
	struct commonio_db db;
};

static int
setup(void **state)
{
	struct fixture *fx = calloc(1, sizeof(*fx));

	assert_non_null(fx);
	(void) snprintf(fx->dir, sizeof(fx->dir), "/tmp/commonio-lock-XXXXXX");
	assert_non_null(mkdtemp(fx->dir));
	(void) snprintf(fx->dbfile, sizeof(fx->dbfile), "%s/testdb", fx->dir);
	(void) snprintf(fx->lockfile, sizeof(fx->lockfile), "%s/testdb.lock", fx->dir);

	memset(&fx->db, 0, sizeof(fx->db));
	(void) strcpy(fx->db.filename, fx->dbfile);
	fx->db.ops = &fake_ops;
	fx->db.dirfd = -1;
	fx->db.lockfd = -1;
	fx->db.st_mode = 0644;
	fx->db.st_uid = geteuid();
	fx->db.st_gid = getegid();

	close_hook_result = 1;

	*state = fx;

	return 0;
}

static int
teardown(void **state)
{
	struct fixture *fx = *state;

	if (fx->db.locked)
		(void) commonio_unlock(&fx->db, false);

	(void) remove(fx->lockfile);
	(void) remove(fx->dbfile);
	(void) rmdir(fx->dir);
	free(fx);

	return 0;
}

/*
 * Return 1 if an exclusive flock on the lock file is currently held by
 * another descriptor, 0 if the lock is free, -1 if the file is missing.
 */
static int
probe_lock(const char *lockfile)
{
	int fd = open(lockfile, O_RDWR);

	if (fd < 0)
		return -1;
	if (0 == flock(fd, LOCK_EX | LOCK_NB)) {
		(void) flock(fd, LOCK_UN);
		(void) close(fd);
		return 0;
	}
	assert_int_equal(errno, EWOULDBLOCK);
	(void) close(fd);
	return 1;
}

static void read_lockfile(const char *lockfile, char buf[], size_t size);

static void test_unlock_releases_kernel_lock(MAYBE_UNUSED void **_1);
static void test_unlock_releases_lock_after_failed_close(MAYBE_UNUSED void **_1);
static void test_lock_nowait_contention(MAYBE_UNUSED void **_1);
static void test_lock_adopts_empty_lock_file(MAYBE_UNUSED void **_1);
static void test_lock_adopts_lock_file_of_live_unlocked_process(MAYBE_UNUSED void **_1);


int
main(void)
{
	const struct CMUnitTest  tests[] = {
		cmocka_unit_test_setup_teardown(test_unlock_releases_kernel_lock,
		                                 setup, teardown),
		cmocka_unit_test_setup_teardown(
		    test_unlock_releases_lock_after_failed_close, setup, teardown),
		cmocka_unit_test_setup_teardown(test_lock_nowait_contention,
		                                 setup, teardown),
		cmocka_unit_test_setup_teardown(test_lock_adopts_empty_lock_file,
		                                 setup, teardown),
		cmocka_unit_test_setup_teardown(
		    test_lock_adopts_lock_file_of_live_unlocked_process, setup,
		    teardown),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}


static void
read_lockfile(const char *lockfile, char buf[], size_t size)
{
	ssize_t len;
	int fd;

	fd = open(lockfile, O_RDONLY);
	assert_true(fd >= 0);
	len = read(fd, buf, size - 1);
	(void) close(fd);
	assert_true(len >= 0);
	buf[len] = '\0';
}


static void
test_unlock_releases_kernel_lock(void **state)
{
	struct fixture *fx = *state;

	assert_int_equal(commonio_lock(&fx->db), 1);
	assert_true(fx->db.locked);
	assert_true(fx->db.lockfd >= 0);
	assert_int_equal(probe_lock(fx->lockfile), 1);

	fx->db.isopen = true;

	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_false(fx->db.locked);
	assert_int_equal(fx->db.lockfd, -1);
	assert_int_equal(probe_lock(fx->lockfile), 0);
}


static void
test_unlock_releases_lock_after_failed_close(void **state)
{
	struct fixture *fx = *state;

	assert_int_equal(commonio_lock(&fx->db), 1);

	/*
	 * A changed, open database whose close hook reports failure. The
	 * production sequence is close() first, then unlock(): the failed
	 * close must not release the lock, and the unlock must release it
	 * and leave the lock count and lckpwdf bookkeeping balanced.
	 */
	fx->db.isopen = true;
	fx->db.changed = true;
	close_hook_result = 0;
	assert_int_equal(commonio_close(&fx->db, false), 0);
	assert_true(fx->db.locked);
	assert_int_equal(probe_lock(fx->lockfile), 1);

	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_false(fx->db.locked);
	assert_int_equal(fx->db.lockfd, -1);
	assert_int_equal(probe_lock(fx->lockfile), 0);

	/* A fresh lock cycle in the same process must still succeed. */
	assert_int_equal(commonio_lock(&fx->db), 1);
	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_int_equal(probe_lock(fx->lockfile), 0);
}


static void
test_lock_nowait_contention(void **state)
{
	struct fixture *fx = *state;
	int fd;

	/* Hold the lock from this process on a separate descriptor. */
	fd = open(fx->lockfile, O_RDWR | O_CREAT, 0600);
	assert_true(fd >= 0);
	assert_int_equal(flock(fd, LOCK_EX), 0);

	assert_int_equal(commonio_lock_nowait(&fx->db, false), 0);
	assert_false(fx->db.locked);
	assert_int_equal(fx->db.lockfd, -1);

	assert_int_equal(flock(fd, LOCK_UN), 0);
	(void) close(fd);

	assert_int_equal(commonio_lock_nowait(&fx->db, false), 1);
	assert_true(fx->db.locked);
	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_int_equal(probe_lock(fx->lockfile), 0);
}


static void
test_lock_adopts_empty_lock_file(void **state)
{
	struct fixture *fx = *state;
	char buf[32];
	char expected[32];
	int fd;

	/*
	 * Simulate a crash between creating the lock file and writing the
	 * PID: the file exists but is empty.
	 */
	fd = open(fx->lockfile, O_RDWR | O_CREAT, 0600);
	assert_true(fd >= 0);
	(void) close(fd);

	/* The lock is the sole authority: the empty file must be adopted. */
	assert_int_equal(commonio_lock(&fx->db), 1);
	assert_int_equal(probe_lock(fx->lockfile), 1);

	/* The holder's PID must have been written after acquisition. */
	read_lockfile(fx->lockfile, buf, sizeof(buf));
	(void) snprintf(expected, sizeof(expected), "%ld", (long) getpid());
	assert_string_equal(buf, expected);

	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_int_equal(probe_lock(fx->lockfile), 0);
}


static void
test_lock_adopts_lock_file_of_live_unlocked_process(void **state)
{
	struct fixture *fx = *state;
	char buf[32];
	char expected[32];
	pid_t child;
	int status;
	int fd;

	/*
	 * A live process whose PID is recorded in the lock file but which
	 * does not hold the flock: the lock, not the recorded PID, must
	 * decide.
	 */
	child = fork();
	assert_true(child >= 0);
	if (0 == child) {
		pause();
		_exit(0);
	}
	fd = open(fx->lockfile, O_RDWR | O_CREAT, 0600);
	assert_true(fd >= 0);
	(void) snprintf(buf, sizeof(buf), "%ld", (long) child);
	assert_int_equal(pwrite(fd, buf, strlen(buf), 0), (int) strlen(buf));
	(void) close(fd);

	assert_int_equal(commonio_lock(&fx->db), 1);
	assert_int_equal(probe_lock(fx->lockfile), 1);

	/* The adopted file now records our PID. */
	read_lockfile(fx->lockfile, buf, sizeof(buf));
	(void) snprintf(expected, sizeof(expected), "%ld", (long) getpid());
	assert_string_equal(buf, expected);

	assert_int_equal(commonio_unlock(&fx->db, false), 1);
	assert_int_equal(probe_lock(fx->lockfile), 0);

	(void) kill(child, SIGKILL);
	(void) waitpid(child, &status, 0);
}
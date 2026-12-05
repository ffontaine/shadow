/*
  vipw, vigr  edit the password or group file
  with -s will edit shadow or gshadow file
 *
 * SPDX-FileCopyrightText: 1997       , Guy Maor <maor@ece.utexas.edu>
 * SPDX-FileCopyrightText: 1999 - 2000, Marek Michałkiewicz
 * SPDX-FileCopyrightText: 2002 - 2006, Tomasz Kłoczko
 * SPDX-FileCopyrightText: 2007 - 2013, Nicolas François
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#ident "$Id$"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#ifdef WITH_SELINUX
#include <selinux/selinux.h>
#endif				/* WITH_SELINUX */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utime.h>

#include "defines.h"
#include "getdef.h"
#include "groupio.h"
#include "commonio.h"
#include "io/fprintf.h"
#include "nscd.h"
#include "prototypes.h"
#include "pwio.h"
#include "sgroupio.h"
#include "shadowio.h"
/*@-exitarg@*/
#include "exitcodes.h"
#ifdef WITH_TCB
#include <tcb.h>
#include "tcbfuncs.h"
#endif				/* WITH_TCB */
#include "shadowlog.h"
#include "sssd.h"
#include "fs/mkstemp/fmkomstemp.h"
#include "string/sprintf/aprintf.h"
#include "string/sprintf/stprintf.h"
#include "string/strcmp/streq.h"


#define MSG_WARN_EDIT_OTHER_FILE _( \
	"You have modified %s.\n"\
	"You may need to modify %s for consistency.\n"\
	"Please use the command '%s' to do so.\n")

/*
 * Global variables
 */
static const char *Prog;

static const char *filename, *fileeditname;
static char fileedit_basename[PATH_MAX];
static char *resolved_filename;
static int target_dirfd = -1;
static bool filelocked = false;
static bool lock_attempted = false;
static bool createedit = false;
static int (*unlock) (bool);
static bool quiet = false;
#ifdef WITH_TCB
static const char *user = NULL;
static bool tcb_mode = false;
#define SHADOWTCB_SCRATCHDIR ":tmp"
#endif				/* WITH_TCB */

/* local function prototypes */
static void usage (int status);
static int create_backup_file (FILE *, char *, struct stat *);
static int create_scratch_at (int, char *, size_t, const char *, FILE *,
                               const struct stat *);
static void vipwexit (const char *msg, int syserr, int ret);
static void vipwedit (const char *file, struct commonio_db *db,
                      int (*file_lock) (void), int (*file_unlock) (bool));
static char *shell_quote (const char *s);

/*
 * shell_quote - Return a single-quoted copy of s that can be embedded
 * in a shell command passed to system(3) without being re-interpreted.
 */
static char *
shell_quote (const char *s)
{
	char  *q;
	size_t i;

	q = malloc (strlen (s) * 4 + 3);
	if (NULL == q)
		return NULL;
	q[0] = '\'';
	for (i = 1; '\0' != *s; s++) {
		if ('\'' == *s) {
			q[i++] = '\'';
			q[i++] = '\\';
			q[i++] = '\'';
			q[i++] = '\'';
		} else {
			q[i++] = *s;
		}
	}
	q[i++] = '\'';
	q[i] = '\0';
	return q;
}

/*
 * usage - display usage message and exit
 */
static void usage (int status)
{
	FILE *usageout = (E_SUCCESS != status) ? stderr : stdout;
	(void) fprintf (usageout,
	                _("Usage: %s [options]\n"
	                  "\n"
	                  "Options:\n"),
	                Prog);
	(void) fputs (_("  -g, --group                   edit group database\n"), usageout);
	(void) fputs (_("  -h, --help                    display this help message and exit\n"), usageout);
	(void) fputs (_("  -p, --passwd                  edit passwd database\n"), usageout);
	(void) fputs (_("  -q, --quiet                   quiet mode\n"), usageout);
	(void) fputs (_("  -R, --root CHROOT_DIR         directory to chroot into\n"), usageout);
	(void) fputs (_("  -s, --shadow                  edit shadow or gshadow database\n"), usageout);
#ifdef WITH_TCB
	(void) fputs (_("  -u, --user                    which user's tcb shadow file to edit\n"), usageout);
#endif				/* WITH_TCB */
	(void) fputs (_("\n"), usageout);
	exit (status);
}

/*
 *
 */
static int create_backup_file (FILE * fp, char *backup, struct stat *sb)
{
	struct timespec times[2];
	FILE *bkfp;
	int c;

	bkfp = fmkomstemp(backup, 0, 0600);
	if (NULL == bkfp) {
		return -1;
	}

	c = 0;
	if (fseeko (fp, 0, SEEK_SET) == 0)
		while ((c = getc (fp)) != EOF) {
			if (putc (c, bkfp) == EOF) {
				break;
			}
		}
	if ((EOF != c) || (ferror (fp) != 0) || (fflush (bkfp) != 0)) {
		fclose (bkfp);
		unlink (backup);
		return -1;
	}
	if (fsync (fileno (bkfp)) != 0) {
		(void) fclose (bkfp);
		unlink (backup);
		return -1;
	}

	times[0] = sb->st_atim;
	times[1] = sb->st_mtim;
	if (   (futimens (fileno (bkfp), times) != 0)
	    || (fchown(fileno(bkfp), sb->st_uid, sb->st_gid) != 0)
	    || (fchmod(fileno(bkfp), sb->st_mode) != 0)) {
		fclose(bkfp);
		unlink (backup);
		return -1;
	}

	if (fclose (bkfp) != 0) {
		unlink (backup);
		return -1;
	}
	return 0;
}

/*
 * create_scratch_at - create the scratch file pinned to a directory
 * descriptor
 *
 * The file is created relative to dirfd with O_CREAT | O_EXCL and a
 * CSPRNG-generated name, so it cannot be pre-created or swapped by a
 * local attacker. Its content is copied from src and its timestamps,
 * owner and mode match those of the original database. The absolute
 * path of the scratch file is stored in path.
 */
static int
create_scratch_at (int dirfd, char *path, size_t path_size,
                   const char *parent, FILE *src, const struct stat *sb)
{
	char    name[32];
	char   *fmt;
	int     fd;
	FILE   *fp;
	int     c;
	unsigned int tries;

	for (tries = 0; tries < 100; tries++) {
		/*
		 * With O_EXCL the name only needs to be unique, and an
		 * unpredictable name stops a local attacker with write
		 * access to the directory from pre-creating it.
		 */
		unsigned long r = csrand_uniform (UINT32_MAX + 1UL);
		if (stprintf_a (name, ".%s.%08lx", Prog, r) == -1) {
			errno = ENAMETOOLONG;
			return -1;
		}
		fd = openat (dirfd, name,
		             O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd >= 0)
			break;
		if (errno != EEXIST)
			return -1;
	}
	if (fd < 0)
		return -1;

	fmt = (0 == strcmp (parent, "/")) ? "%s%s" : "%s/%s";
	if (stprintf (path, path_size, fmt, parent, name) == -1) {
		(void) close (fd);
		(void) unlinkat (dirfd, name, 0);
		errno = ENAMETOOLONG;
		return -1;
	}

	fp = fdopen (fd, "w");
	if (NULL == fp) {
		(void) close (fd);
		(void) unlinkat (dirfd, name, 0);
		return -1;
	}
	c = 0;
	if (fseeko (src, 0, SEEK_SET) == 0)
		while ((c = getc (src)) != EOF) {
			if (putc (c, fp) == EOF)
				break;
		}
	if (   ((EOF != c)
	       || (ferror (src) != 0)
	       || (fflush (fp) != 0)
	       || (fsync (fileno (fp)) != 0))) {
		goto fail;
	}
	{
		struct timespec times[2];
		times[0] = sb->st_atim;
		times[1] = sb->st_mtim;
		if (   (futimens (fileno (fp), times) != 0)
		    || (fchown (fileno (fp), sb->st_uid, sb->st_gid) != 0)
		    || (fchmod (fileno (fp), sb->st_mode) != 0)) {
			goto fail;
		}
	}
	if (fclose (fp) != 0) {
		(void) close (fd);
		(void) unlinkat (dirfd, name, 0);
		return -1;
	}
	return 0;
      fail:
	if (fclose (fp) != 0)
		(void) close (fd);
	(void) unlinkat (dirfd, name, 0);
	return -1;
}

/*
 *
 */
static void vipwexit (const char *msg, int syserr, int ret)
{
	int err = errno;

	if (createedit) {
		if (   ((target_dirfd >= 0)
		      ? unlinkat (target_dirfd, fileedit_basename, 0)
		      : unlink (fileeditname))
		    != 0) {
			eprintf(_("%s: failed to remove %s\n"), Prog, fileeditname);
			/* continue */
		}
	}
	if (filelocked) {
		if ((*unlock) (true) == 0) {
			eprintf(_("%s: failed to unlock %s\n"), Prog, fileeditname);
			SYSLOG(LOG_ERR, "failed to unlock %s", fileeditname);
			/* continue */
		}
	}
	if (!lock_attempted) {
		free (resolved_filename);
		resolved_filename = NULL;
		if (target_dirfd >= 0) {
			(void) close (target_dirfd);
			target_dirfd = -1;
		}
	}
	if (NULL != msg) {
		eprintf("%s: %s", Prog, msg);
	}
	if (0 != syserr) {
		eprintf(": %s", strerror(err));
	}
	if (   (NULL != msg)
	    || (0 != syserr)) {
		(void) fputs ("\n", stderr);
	}
	if (!quiet)
		printf(_("%s: %s is unchanged\n"), Prog, filename);

	exit (ret);
}

#ifndef DEFAULT_EDITOR
#define DEFAULT_EDITOR "vi"
#endif

/*
 *
 */
static void
vipwedit (const char *file, struct commonio_db *db,
          int (*file_lock) (void), int (*file_unlock) (bool))
{
	int          status;
	char         *to_rename;
	FILE         *f;
	pid_t        pid, orig_pgrp, editor_pgrp = -1;
	sigset_t     mask, omask;
	const char   *editor;
	const char   *target_file = file;
	struct stat  st1, st2;
	/* FIXME: the following should have variable sizes */
	char         filebackup[PATH_MAX + 2], fileedit[PATH_MAX + 32];
	char         resolved[PATH_MAX];
	char         parent[PATH_MAX];
	char         target_basename[PATH_MAX];
	char         backup_basename[PATH_MAX];
	char         *slash;

#ifdef WITH_TCB
	if (tcb_mode) {
		if (   (mkdir (TCB_DIR "/" SHADOWTCB_SCRATCHDIR, 0700) != 0)
		    && (errno != EEXIST)) {
			vipwexit (_("failed to create scratch directory"), errno, 1);
		}
		if (shadowtcb_drop_priv () == SHADOWTCB_FAILURE) {
			vipwexit (_("failed to drop privileges"), errno, 1);
		}
		stprintf_a(fileedit,
		         TCB_DIR "/" SHADOWTCB_SCRATCHDIR "/.%s.shadow.%s.XXXXXX",
		         Prog, user);
	} else {
#endif				/* WITH_TCB */
#ifdef WITH_TCB
	}
#endif				/* WITH_TCB */
	unlock = file_unlock;
	filename = file;
	fileeditname = fileedit;
	lock_attempted = false;

	if (access (file, F_OK) != 0) {
		vipwexit (file, 1, 1);
	}
	/* Keep temporary and backup files alongside the actual database. */
#ifdef WITH_TCB
	if (tcb_mode) {
		stprintf_a(filebackup, "%s-", file);
	} else
#endif				/* WITH_TCB */
	{
		if (NULL == realpath (file, resolved)) {
			vipwexit (file, 1, 1);
		}
		resolved_filename = strdup (resolved);
		if (NULL == resolved_filename) {
			vipwexit (_("out of memory"), 0, 1);
		}
		target_file = resolved_filename;
		slash = strrchr (resolved_filename, '/');
		if (NULL == slash || '\0' == slash[1]) {
			vipwexit (_("invalid database path"), 0, 1);
		}
		if (stprintf_a (target_basename, "%s", slash + 1) == -1) {
			vipwexit (_("invalid database path"), 0, 1);
		}
		if (stprintf_a (backup_basename, "%s-", target_basename) == -1) {
			vipwexit (_("invalid database path"), 0, 1);
		}
		if (slash == resolved_filename) {
			strcpy (parent, "/");
		} else {
			(void) snprintf (parent, sizeof (parent), "%.*s",
			                 (int) (slash - resolved_filename), resolved_filename);
		}
		target_dirfd = commonio_open_dir (parent);
		if (target_dirfd < 0) {
			vipwexit (_("failed to open database directory"), errno, 1);
		}
		if (stprintf_a (filebackup, "%s-", target_file) == -1) {
			vipwexit (_("invalid database path"), 0, 1);
		}
		if (stprintf_a (fileedit, "%s/.%s.XXXXXX", parent, Prog) == -1) {
			vipwexit (_("invalid database path"), 0, 1);
		}
	}
	fileeditname = fileedit;
#ifdef WITH_SELINUX
	/* if SE Linux is enabled then set the context of all new files
	   to be the context of the file we are editing */
	if (is_selinux_enabled () != 0) {
		char *passwd_context_raw = NULL;
		int ret = 0;
		if (getfilecon_raw (file, &passwd_context_raw) < 0) {
			vipwexit (_("Couldn't get file context"), errno, 1);
		}
		ret = setfscreatecon_raw (passwd_context_raw);
		freecon (passwd_context_raw);
		if (0 != ret) {
			vipwexit (_("setfscreatecon () failed"), errno, 1);
		}
	}
#endif				/* WITH_SELINUX */
#ifdef WITH_TCB
	if (tcb_mode && (shadowtcb_gain_priv () == SHADOWTCB_FAILURE)) {
		vipwexit (_("failed to gain privileges"), errno, 1);
	}
#endif				/* WITH_TCB */
	if (target_dirfd >= 0) {
		/*
		 * Pin the database to the resolution vipw already used, so the
		 * lock is taken on the same directory as the source opened
		 * below and the rename, instead of re-resolving the pathname
		 * (which may be a symlink that is swapped in the meantime).
		 */
		char *basename_dup = strdup (target_basename);
		if (NULL == basename_dup) {
			vipwexit (_("out of memory"), 0, 1);
		}
		db->resolved_filename = resolved_filename;
		db->resolved_basename = basename_dup;
		db->dirfd = target_dirfd;
		lock_attempted = true;
	}
	if (file_lock () == 0) {
		vipwexit (_("Couldn't lock file"), errno, 5);
	}
	filelocked = true;
#ifdef WITH_TCB
	if (tcb_mode && (shadowtcb_drop_priv () == SHADOWTCB_FAILURE)) {
		vipwexit (_("failed to drop privileges"), errno, 1);
	}
#endif				/* WITH_TCB */

	/* edited copy has same owners, perm */
	if (target_dirfd >= 0) {
		/*
		 * Open the source through the pinned directory so it is the same
		 * inode the lock is held on and the rename below replaces, even
		 * if the original pathname (a symlink) is swapped between the
		 * initial resolution and now.
		 */
		int srcfd = openat (target_dirfd, target_basename,
		                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
		if (srcfd < 0) {
			vipwexit (file, 1, 1);
		}
		if (fstat (srcfd, &st1) != 0 || !S_ISREG (st1.st_mode)) {
			(void) close (srcfd);
			vipwexit (file, 1, 1);
		}
		f = fdopen (srcfd, "r");
		if (NULL == f) {
			(void) close (srcfd);
			vipwexit (file, 1, 1);
		}
	} else {
		if (stat (file, &st1) != 0) {
			vipwexit (file, 1, 1);
		}
		f = fopen (file, "r");
		if (NULL == f) {
			vipwexit (file, 1, 1);
		}
	}
#ifdef WITH_TCB
	if (tcb_mode && (shadowtcb_gain_priv () == SHADOWTCB_FAILURE))
		vipwexit (_("failed to gain privileges"), errno, 1);
#endif				/* WITH_TCB */
	if (target_dirfd >= 0) {
		/*
		 * Create the scratch file pinned to the resolved parent
		 * directory, so the pathname and the rename below cannot
		 * refer to different directories.
		 */
		if (create_scratch_at (target_dirfd, fileedit, sizeof (fileedit),
		                        parent, f, &st1) != 0) {
			vipwexit (_("Couldn't make backup"), errno, 1);
		}
		slash = strrchr (fileedit, '/');
		if (NULL == slash) {
			vipwexit (_("invalid scratch file path"), 0, 1);
		}
		if (stprintf_a (fileedit_basename, "%s", slash + 1) == -1) {
			vipwexit (_("invalid scratch file path"), 0, 1);
		}
	} else {
		if (create_backup_file (f, fileedit, &st1) != 0) {
			vipwexit (_("Couldn't make backup"), errno, 1);
		}
	}
	(void) fclose (f);
	createedit = true;

	editor = getenv ("VISUAL");
	if (NULL == editor) {
		editor = getenv ("EDITOR");
	}
	if (NULL == editor) {
		editor = DEFAULT_EDITOR;
	}

	orig_pgrp = tcgetpgrp(STDIN_FILENO);

	/* set SIGCHLD to default for waitpid */
	signal(SIGCHLD, SIG_DFL);

	pid = fork ();
	if (-1 == pid) {
		vipwexit ("fork", 1, 1);
	} else if (0 == pid) {
		/* use the system() call to invoke the editor so that it accepts
		   command line args in the EDITOR and VISUAL environment vars */
		char  *buf;
		char  *quoted;

		/* Wait for parent to make us the foreground pgrp. */
		if (orig_pgrp != -1) {
			pid = getpid();
			setpgid(0, 0);
			while (tcgetpgrp(STDIN_FILENO) != pid)
				continue;
		}

		/* fileedit may contain shell metacharacters if the database is
		   a symbolic link to a path with such characters in it. */
		quoted = shell_quote (fileedit);
		if (NULL == quoted) {
			exit (1);
		}
		buf = xaprintf("%s %s", editor, quoted);

		status = system (buf);
		if (-1 == status) {
			eprinte("%s: %s", Prog, editor);
			exit (1);
		} else if (   WIFEXITED (status)
		           && (WEXITSTATUS (status) != 0)) {
			eprintf("%s: %s: WEXITSTATUS(): %d\n",
			        Prog, editor, WEXITSTATUS(status));
			exit (WEXITSTATUS (status));
		} else if (WIFSIGNALED (status)) {
			eprintf("%s: %s: WTERMSIG(): %d\n",
			        Prog, editor, WTERMSIG(status));
			exit (1);
		} else {
			exit (0);
		}
	}

	/* Run child in a new pgrp and make it the foreground pgrp. */
	if (orig_pgrp != -1) {
		setpgid(pid, pid);
		tcsetpgrp(STDIN_FILENO, pid);

		/* Avoid SIGTTOU when changing foreground pgrp below. */
		sigemptyset(&mask);
		sigaddset(&mask, SIGTTOU);
		sigprocmask(SIG_BLOCK, &mask, &omask);
	}

	for (;;) {
		pid = waitpid (pid, &status, WUNTRACED);
		if ((pid != -1) && (WIFSTOPPED (status) != 0)) {
			/* The child (editor) was suspended.
			 * Restore terminal pgrp and suspend vipw. */
			if (orig_pgrp != -1) {
				editor_pgrp = tcgetpgrp(STDIN_FILENO);
				if (editor_pgrp == -1) {
					eprinte("%s: %s", Prog, "tcgetpgrp");
				}
				if (tcsetpgrp(STDIN_FILENO, orig_pgrp) == -1) {
					eprinte("%s: %s", Prog, "tcsetpgrp");
				}
			}
			kill (getpid (), SIGSTOP);
			/* wake child when resumed */
			if (editor_pgrp != -1) {
				if (tcsetpgrp(STDIN_FILENO, editor_pgrp) == -1) {
					eprinte("%s: %s", Prog, "tcsetpgrp");
				}
			}
			killpg (pid, SIGCONT);
		} else {
			break;
		}
	}

	if (orig_pgrp != -1) {
		 /* Restore terminal pgrp after editing. */
		if (tcsetpgrp(STDIN_FILENO, orig_pgrp) == -1) {
			eprinte("%s: %s", Prog, "tcsetpgrp");
		}
		sigprocmask(SIG_SETMASK, &omask, NULL);
	}

	if (-1 == pid) {
		vipwexit (editor, 1, 1);
	} else if (   WIFEXITED (status)
	           && (WEXITSTATUS (status) != 0)) {
		vipwexit (NULL, 0, WEXITSTATUS (status));
	} else if (WIFSIGNALED (status)) {
		eprintf(_("%s: %s killed by signal %d\n"),
		         Prog, editor, WTERMSIG(status));
		vipwexit (NULL, 0, 1);
	}

	if (stat (fileedit, &st2) != 0) {
		vipwexit (fileedit, 1, 1);
	}
	if (st1.st_mtime == st2.st_mtime) {
		vipwexit(NULL, 0, 0);
	}
#ifdef WITH_SELINUX
	/* unset the fscreatecon */
	if (is_selinux_enabled () != 0) {
		if (setfscreatecon_raw (NULL) != 0) {
			vipwexit (_("setfscreatecon () failed"), errno, 1);
		}
	}
#endif				/* WITH_SELINUX */

	/*
	 * XXX - here we should check fileedit for errors; if there are any,
	 * ask the user what to do (edit again, save changes anyway, or quit
	 * without saving). Use pwck or grpck to do the check.  --marekm
	 */
	createedit = false;
#ifdef WITH_TCB
	if (tcb_mode) {
		f = fopen (fileedit, "r");
		if (NULL == f) {
			vipwexit (_("failed to open scratch file"), errno, 1);
		}
		if (unlink (fileedit) != 0) {
			vipwexit (_("failed to unlink scratch file"), errno, 1);
		}
		if (shadowtcb_drop_priv () == SHADOWTCB_FAILURE) {
			vipwexit (_("failed to drop privileges"), errno, 1);
		}
		if (stat (file, &st1) != 0) {
			vipwexit (_("failed to stat edited file"), errno, 1);
		}
		to_rename = aprintf("%s,XXXXXX", file);
		if (to_rename == NULL)
			vipwexit (_("aprintf() failed"), errno, 1);

		if (create_backup_file (f, to_rename, &st1) != 0) {
			free(to_rename);
			vipwexit (_("failed to create backup file"), errno, 1);
		}
		(void) fclose (f);
	} else {
#endif				/* WITH_TCB */
		to_rename = fileedit;
#ifdef WITH_TCB
	}
#endif				/* WITH_TCB */
	if (target_dirfd >= 0) {
		(void) unlinkat (target_dirfd, backup_basename, 0);
		(void) linkat (target_dirfd, target_basename,
		               target_dirfd, backup_basename, 0);
	} else {
		unlink (filebackup);
		link (target_file, filebackup);
	}
	if ((target_dirfd >= 0
	     ? renameat (target_dirfd, fileedit_basename,
	                 target_dirfd, target_basename)
	     : rename (to_rename, target_file)) == -1) {
		eprinte(_("%s: can't restore %s (your changes are in %s)"),
		        Prog, file, to_rename);
#ifdef WITH_TCB
		if (tcb_mode) {
			free(to_rename);
		}
#endif				/* WITH_TCB */
		vipwexit(NULL, 0, 1);
	}

#ifdef WITH_TCB
	if (tcb_mode) {
		free(to_rename);
		if (shadowtcb_gain_priv () == SHADOWTCB_FAILURE) {
			vipwexit (_("failed to gain privileges"), errno, 1);
		}
	}
#endif				/* WITH_TCB */

	if ((*file_unlock) (true) == 0) {
		eprintf(_("%s: failed to unlock %s\n"), Prog, fileeditname);
		SYSLOG(LOG_ERR, "failed to unlock %s", fileeditname);
		/* continue */
	}
	SYSLOG(LOG_INFO, "file %s edited", fileeditname);
	if (!lock_attempted) {
		free (resolved_filename);
		resolved_filename = NULL;
		if (target_dirfd >= 0) {
			(void) close (target_dirfd);
			target_dirfd = -1;
		}
	}
}

int main (int argc, char **argv)
{
	bool  editshadow = false;
	bool  do_vigr;

	do_vigr = streq(Basename(argv[0]), "vigr");

	Prog = do_vigr ? "vigr" : "vipw";
	log_set_progname(Prog);
	log_set_logfd(stderr);

	(void) setlocale (LC_ALL, "");
	(void) bindtextdomain (PACKAGE, LOCALEDIR);
	(void) textdomain (PACKAGE);

	process_root_flag ("-R", argc, argv);

	OPENLOG(Prog);

	{
		/*
		 * Parse the command line options.
		 */
		int c;
		static struct option long_options[] = {
			{"group",  no_argument,       NULL, 'g'},
			{"help",   no_argument,       NULL, 'h'},
			{"passwd", no_argument,       NULL, 'p'},
			{"quiet",  no_argument,       NULL, 'q'},
			{"root",   required_argument, NULL, 'R'},
			{"shadow", no_argument,       NULL, 's'},
#ifdef WITH_TCB
			{"user",   required_argument, NULL, 'u'},
#endif				/* WITH_TCB */
			{NULL, 0, NULL, '\0'}
		};
		while ((c = getopt_long (argc, argv,
#ifdef WITH_TCB
		                         "ghpqR:su:",
#else				/* !WITH_TCB */
		                         "ghpqR:s",
#endif				/* !WITH_TCB */
		                         long_options, NULL)) != -1) {
			switch (c) {
			case 'g':
				do_vigr = true;
				break;
			case 'h':
				usage (E_SUCCESS);
				break;
			case 'p':
				do_vigr = false;
				break;
			case 'q':
				quiet = true;
				break;
			case 'R': /* no-op, handled in process_root_flag () */
				break;
			case 's':
				editshadow = true;
				break;
#ifdef WITH_TCB
			case 'u':
				user = optarg;
				break;
#endif				/* WITH_TCB */
			default:
				usage (E_USAGE);
			}
		}

		if (optind != argc) {
			usage (E_USAGE);
		}
	}

	if (do_vigr) {
#ifdef SHADOWGRP
		if (editshadow) {
			vipwedit (sgr_dbname (), __sgr_get_db (), sgr_lock, sgr_unlock);
			printf (MSG_WARN_EDIT_OTHER_FILE,
			        sgr_dbname (),
			        gr_dbname (),
			        "vigr");
		} else {
#endif				/* SHADOWGRP */
			vipwedit (gr_dbname (), __gr_get_db (), gr_lock, gr_unlock);
#ifdef SHADOWGRP
			if (sgr_file_present ()) {
				printf (MSG_WARN_EDIT_OTHER_FILE,
				        gr_dbname (),
				        sgr_dbname (),
				        "vigr -s");
			}
		}
#endif				/* SHADOWGRP */
	} else {
		if (editshadow) {
#ifdef WITH_TCB
			if (getdef_bool ("USE_TCB") && (NULL != user)) {
				if (shadowtcb_set_user (user) == SHADOWTCB_FAILURE) {
					eprintf(_("%s: failed to find tcb directory for %s\n"),
					         Prog, user);
					return E_SHADOW_NOTFOUND;
				}
				tcb_mode = true;
			}
#endif				/* WITH_TCB */
			vipwedit (spw_dbname (), __spw_get_db (), spw_lock, spw_unlock);
			printf (MSG_WARN_EDIT_OTHER_FILE,
			        spw_dbname (),
			        pw_dbname (),
			        "vipw");
		} else {
			vipwedit (pw_dbname (), __pw_get_db (), pw_lock, pw_unlock);
			if (spw_file_present ()) {
				printf (MSG_WARN_EDIT_OTHER_FILE,
				        pw_dbname (),
				        spw_dbname (),
				        "vipw -s");
			}
		}
	}

	nscd_flush_cache ("passwd");
	nscd_flush_cache ("group");
	sssd_flush_cache (SSSD_DB_PASSWD | SSSD_DB_GROUP);

	return E_SUCCESS;
}


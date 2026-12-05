"""
Test vipw
"""

from __future__ import annotations

import pytest

from framework.roles.shadow import Shadow
from framework.topology import KnownTopology


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__add_user_to_passwd(shadow: Shadow):
    """
    :title: Run vipw on passwd file and add a user
    :setup:
    :steps:
        1. Run vipw and add a user entry in passwd
        2. Check the user's passwd entry
    :expectedresults:
        1. vipw runs successfully
        2. User's passwd entry is correct
    :customerscenario: False
    """
    editor_script = "Go\ntuser:x:1001:1001::/home/tuser:/bin/bash\n:wq"
    shadow.vipw(editor_script=editor_script)

    passwd_entry = shadow.tools.getent.passwd("tuser")
    assert passwd_entry is not None, "User should be found"
    assert passwd_entry.name == "tuser", "Incorrect username"
    shadow.tools.password.assert_in_shadow(passwd_entry.password)
    assert passwd_entry.uid == 1001, "Incorrect UID"
    assert passwd_entry.gid == 1001, "Incorrect GID"
    assert passwd_entry.home == "/home/tuser", "Incorrect home"
    assert passwd_entry.shell == "/bin/bash", "Incorrect shell"


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__add_user_to_shadow(shadow: Shadow):
    """
    :title: Run vipw on shadow file and add a user
    :setup:
    :steps:
        1. Run vipw and add a user entry in shadow
        2. Check the user's shadow entry
    :expectedresults:
        1. vipw runs successfully
        2. User's shadow entry is correct
    :customerscenario: False
    """
    editor_script = "Go\ntuser:!:20342:0:99999:7:::\n:wq!"
    shadow.vipw("-s", editor_script=editor_script)

    shadow_entry = shadow.tools.getent.shadow("tuser")
    assert shadow_entry is not None, "User should be found"
    assert shadow_entry.name == "tuser", "Incorrect username"
    assert shadow_entry.password is not None, "Password should not be None"
    shadow.tools.password.assert_locked(shadow_entry.password)
    assert shadow_entry.last_changed == 20342, "Incorrect last changed"
    assert shadow_entry.max_days == 99999, "Incorrect max days"
    assert shadow_entry.warn_days == 7, "Incorrect warn days"


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__add_group_to_group(shadow: Shadow):
    """
    :title: Run vipw on group file and add a group
    :setup:
    :steps:
        1. Run vipw and add a group entry in group
        2. Check the group's group entry
    :expectedresults:
        1. vipw runs successfully
        2. Group's shadow group is correct
    :customerscenario: False
    """
    editor_script = "Go\ntgroup:x:1001:\n:wq"
    shadow.vipw("-g", editor_script=editor_script)

    group_entry = shadow.tools.getent.group("tgroup")
    assert group_entry is not None, "Group should be found"
    assert group_entry.name == "tgroup", "Incorrect groupname"
    assert group_entry.gid == 1001, "Incorrect GID"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.builtwith(shadow="gshadow")
def test_vipw__add_group_to_gshadow(shadow: Shadow):
    """
    :title: Run vipw on gshadow file and add a group
    :setup:
    :steps:
        1. Run vipw and add a gshadow entry in group
        2. Check the group's gshadow entry
    :expectedresults:
        1. vipw runs successfully
        2. Group's shadow gshadow is correct
    :customerscenario: False
    """
    editor_script = "Go\ntgroup:!::\n:wq!"
    shadow.vipw("-gs", editor_script=editor_script)

    gshadow_entry = shadow.tools.getent.gshadow("tgroup")
    assert gshadow_entry is not None, "Group should be found"
    assert gshadow_entry.name == "tgroup", "Incorrect groupname"
    shadow.tools.password.assert_locked(gshadow_entry.password)


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__symlinked_passwd_database(shadow: Shadow):
    """
    :title: Edit passwd when /etc/passwd is a symbolic link
    :setup:
        1. Save /etc/passwd
        2. Replace it with a symbolic link to a writable copy
    :steps:
        1. Add an account using vipw
        2. Check that the symbolic link is preserved
        3. Check that the target contains the new account
    :expectedresults:
        1. vipw succeeds
        2. /etc/passwd remains a symbolic link
        3. The target database contains the new account
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-vipw.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            cp -L -p /etc/passwd '{tmpdir}/passwd'
            rm -f /etc/passwd
            ln -s '{tmpdir}/passwd' /etc/passwd
            """
        )
        shadow.vipw(editor_script="Go\ntuser_vipw:x:1001:1001::/home/tuser_vipw:/bin/bash\n:wq")
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/passwd
            test "$(readlink /etc/passwd)" = '{tmpdir}/passwd'
            grep -q '^tuser_vipw:' '{tmpdir}/passwd'
            test -f '{tmpdir}/passwd-'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__symlinked_group_database(shadow: Shadow):
    """
    :title: Edit group when /etc/group is a symbolic link
    :setup:
        1. Save /etc/group
        2. Replace it with a symbolic link to a writable copy
    :steps:
        1. Add a group using vigr
        2. Check that the symbolic link is preserved
        3. Check that the target contains the new group
    :expectedresults:
        1. vigr succeeds
        2. /etc/group remains a symbolic link
        3. The target database contains the new group
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-vigr.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/group '{tmpdir}/original-group'
            cp -L -p /etc/group '{tmpdir}/group'
            rm -f /etc/group
            ln -s '{tmpdir}/group' /etc/group
            """
        )
        shadow.host.conn.run(
            f"""
            printf '%s\n' '#!/bin/sh' 'printf "%s\n" "tgroup_symlink:x:1001:" >> "$1"' > '{tmpdir}/editor'
            chmod 0700 '{tmpdir}/editor'
            EDITOR='{tmpdir}/editor' vigr
            """
        )
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/group
            test "$(readlink /etc/group)" = '{tmpdir}/group'
            grep -q '^tgroup_symlink:' '{tmpdir}/group'
            test -f '{tmpdir}/group-'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/group
            cp -a '{tmpdir}/original-group' /etc/group
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__symlinked_target_with_shell_metacharacters(shadow: Shadow):
    """
    :title: Edit passwd when the symlink target path contains shell metacharacters
    :setup:
        1. Save /etc/passwd
        2. Create a target directory whose name contains shell metacharacters
        3. Copy passwd into it and replace /etc/passwd with a symbolic link
    :steps:
        1. Add an account using vipw
        2. Check that the symbolic link is preserved
        3. Check that the target contains the new account
        4. Check that no shell command was executed from the path
    :expectedresults:
        1. vipw succeeds
        2. /etc/passwd remains a symbolic link
        3. The target database contains the new account
        4. The $(touch ...) metacharacter embedded in the path was not executed
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-vipw-meta.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    target = f"{tmpdir}/db $(touch {tmpdir}/injected) x"
    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            mkdir -p '{target}'
            cp -L -p /etc/passwd '{target}/passwd'
            rm -f /etc/passwd
            ln -s '{target}/passwd' /etc/passwd
            """
        )
        shadow.vipw(editor_script="Go\ntuser_meta:x:1002:1002::/home/tuser_meta:/bin/bash\n:wq")
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/passwd
            test "$(readlink /etc/passwd)" = '{target}/passwd'
            grep -q '^tuser_meta:' '{target}/passwd'
            test -f '{target}/passwd-'
            test ! -e '{tmpdir}/injected'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            userdel tuser_meta 2>/dev/null || true
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__symlink_replaced_during_edit(shadow: Shadow):
    """
    :title: vipw commits to the database resolved at startup if the symlink is replaced mid-edit
    :setup:
        1. Save /etc/passwd
        2. Create two target copies of passwd (a and b)
        3. Replace /etc/passwd with a symbolic link to target a
    :steps:
        1. Start vipw with an editor that pauses before writing
        2. While the editor is paused, repoint /etc/passwd to target b
        3. Let the editor finish and vipw commit
    :expectedresults:
        1. vipw succeeds
        2. The edit is written to target a (the path resolved at startup)
        3. Target b is unchanged
        4. /etc/passwd remains a symbolic link (now pointing to target b)
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-vipw-swap.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            cp -L -p /etc/passwd '{tmpdir}/a'
            cp -L -p /etc/passwd '{tmpdir}/b'
            rm -f /etc/passwd
            ln -s '{tmpdir}/a' /etc/passwd
            printf '%s\\n' '#!/bin/sh' 'sleep 3' 'printf "%s\\n" "tuser_swap:x:1003:1003::/home/tuser_swap:/bin/sh" >> "$1"' > '{tmpdir}/editor'
            chmod 0700 '{tmpdir}/editor'
            EDITOR='{tmpdir}/editor' vipw &
            vpid=$!
            sleep 1.5
            rm -f /etc/passwd
            ln -s '{tmpdir}/b' /etc/passwd
            set +e
            wait $vpid
            rc=$?
            set -e
            test "$rc" -eq 0
            """
        )
        shadow.host.conn.run(
            f"""
            set -e
            grep -q '^tuser_swap:' '{tmpdir}/a'
            ! grep -q '^tuser_swap:' '{tmpdir}/b'
            test -L /etc/passwd
            test "$(readlink /etc/passwd)" = '{tmpdir}/b'
            test -f '{tmpdir}/a-'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/passwd
            ln -s '{tmpdir}/a' /etc/passwd
            userdel tuser_swap 2>/dev/null || true
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_vipw__symlink_replaced_before_source_open(shadow: Shadow):
    """
    :title: vipw locks and reads the database resolved at startup when the symlink is replaced while waiting for the lock
    :setup:
        1. Save /etc/passwd
        2. Create two target copies of passwd (a and b) carrying distinct marker accounts,
           with target a's mtime pinned to an old fixed time
        3. Replace /etc/passwd with a symbolic link to target a
        4. Hold a fcntl(2) F_WRLCK whole-file record lock on /etc/.pwd.lock from a
           background holder process - the same lock type lckpwdf() takes
    :steps:
        1. Start vipw while the record lock is held, so it blocks in lckpwdf()
        2. Wait until vipw is confirmed blocked on the lock (wchan fcntl_setlk)
        3. While vipw is blocked, repoint /etc/passwd to target b
        4. Release the lock and let vipw finish
    :expectedresults:
        1. vipw succeeds
        2. The new account is written to target a (the path resolved at startup)
        3. Target a keeps its own marker account, proving the source was read from a, not b
        4. Target b is unchanged
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-vipw-pin.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            cp -L -p /etc/passwd '{tmpdir}/a'
            cp -L -p /etc/passwd '{tmpdir}/b'
            echo 'tmarker_a:x:65001:65001:Marker A:/home/tmarker_a:/bin/false' >> '{tmpdir}/a'
            echo 'tmarker_b:x:65002:65002:Marker B:/home/tmarker_b:/bin/false' >> '{tmpdir}/b'
            # Pin the source mtime to an old fixed time. vipw treats the file
            # as unchanged when source and scratch share the same
            # integer-second st_mtime, so a distinct mtime guarantees the edit
            # is detected.
            touch -d '1970-01-02 00:00:00 UTC' '{tmpdir}/a'
            rm -f /etc/passwd
            ln -s '{tmpdir}/a' /etc/passwd
            printf '%s\\n' '#!/bin/sh' 'printf "%s\\n" "tuser_pin:x:1006:1006::/home/tuser_pin:/bin/sh" >> "$1"' > '{tmpdir}/editor'
            chmod 0700 '{tmpdir}/editor'
            # Barrier: hold a fcntl(2) F_WRLCK whole-file record lock on
            # /etc/.pwd.lock from a background holder. lckpwdf() takes exactly
            # this lock, so vipw blocks inside lckpwdf() (wchan fcntl_setlk).
            # A flock(2) on the same file would not block lckpwdf().
            rm -f '{tmpdir}/barrier'
            python3 -c 'import fcntl,os,time; fd=os.open("/etc/.pwd.lock",os.O_RDWR|os.O_CREAT,0o600); fcntl.lockf(fd,fcntl.LOCK_EX); open("{tmpdir}/barrier","w").close(); time.sleep(300)' &
            hp=$!
            i=0
            while [ "$i" -lt 50 ] && [ ! -f '{tmpdir}/barrier' ]; do
                sleep 0.1
                i=$((i + 1))
            done
            test -f '{tmpdir}/barrier'
            # Start vipw. It resolves the path, then blocks in lckpwdf() on
            # the barrier.
            EDITOR='{tmpdir}/editor' vipw &
            vpid=$!
            # Explicit sync: wait until vipw is actually blocked on the fcntl
            # lock (wchan fcntl_setlk). It has resolved the path by then, so
            # swapping the symlink now is safe.
            w=
            i=0
            while [ "$i" -lt 200 ]; do
                test -d "/proc/$vpid" || break
                w=$(cat "/proc/$vpid/wchan" 2>/dev/null || true)
                [ "$w" = "fcntl_setlk" ] && break
                sleep 0.05
                i=$((i + 1))
            done
            test "$w" = "fcntl_setlk"
            # Swap the symlink while vipw is blocked on the lock.
            rm -f /etc/passwd
            ln -s '{tmpdir}/b' /etc/passwd
            # Release the barrier so vipw can proceed.
            kill -9 "$hp" 2>/dev/null || true
            set +e
            wait $vpid
            rc=$?
            set -e
            test "$rc" -eq 0
            # Ensure the fcntl record lock is fully released before finishing.
            i=0
            while [ "$i" -lt 25 ]; do
                python3 -c 'import fcntl,os,sys; fd=os.open("/etc/.pwd.lock",os.O_RDWR|os.O_CREAT,0o600); fcntl.lockf(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); fcntl.lockf(fd,fcntl.LOCK_UN); sys.exit(0)' 2>/dev/null && break
                sleep 0.2
                i=$((i + 1))
            done
            """
        )
        shadow.host.conn.run(
            f"""
            set -e
            grep -q '^tuser_pin:' '{tmpdir}/a'
            grep -q '^tmarker_a:' '{tmpdir}/a'
            ! grep -q '^tmarker_b:' '{tmpdir}/a'
            ! grep -q '^tuser_pin:' '{tmpdir}/b'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/passwd
            ln -s '{tmpdir}/a' /etc/passwd
            userdel tuser_pin 2>/dev/null || true
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )

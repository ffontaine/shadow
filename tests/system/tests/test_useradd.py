"""
Test useradd
"""

from __future__ import annotations

import pytest
from pytest_mh.conn import ProcessError

from framework.misc import days_since_epoch
from framework.roles.shadow import Shadow
from framework.topology import KnownTopology


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__add_user(shadow: Shadow):
    """
    :title: Basic user creation
    :setup:
        1. Create user
    :steps:
        1. Check passwd entry
        2. Check shadow entry
        3. Check group entry
        4. Check gshadow entry
        5. Check home folder
        6. Check subordinate id ranges
    :expectedresults:
        1. passwd entry for the user exists and the attributes are correct
        2. shadow entry for the user exists and the attributes are correct
        3. group entry for the user exists and the attributes are correct
        4. gshadow entry for the user exists and the attributes are correct
        5. Home folder exists
        6. One subuid range and one subgid range, each 100000 with 65536 ids, owned by the user
    :customerscenario: False
    """
    shadow.useradd("tuser")

    passwd_entry = shadow.tools.getent.passwd("tuser")
    assert passwd_entry is not None, "User should be found"
    assert passwd_entry.name == "tuser", "Incorrect username"
    shadow.tools.password.assert_in_shadow(passwd_entry.password)
    assert passwd_entry.uid == 1001, "Incorrect UID"
    assert passwd_entry.gid == 1001, "Incorrect GID"
    assert passwd_entry.home == "/home/tuser", "Incorrect home"
    if "Debian" in shadow.host.distro_name:
        assert passwd_entry.shell == "/bin/sh", "Incorrect shell"
    else:
        assert passwd_entry.shell == "/bin/bash", "Incorrect shell"

    shadow_entry = shadow.tools.getent.shadow("tuser")
    assert shadow_entry is not None, "User should be found"
    assert shadow_entry.name == "tuser", "Incorrect username"
    shadow.tools.password.assert_locked(shadow_entry.password)
    assert shadow_entry.last_changed == days_since_epoch(), "Incorrect last changed"
    assert shadow_entry.max_days == 99999, "Incorrect max days"
    assert shadow_entry.warn_days == 7, "Incorrect warn days"

    group_entry = shadow.tools.getent.group("tuser")
    assert group_entry is not None, "Group should be found"
    assert group_entry.name == "tuser", "Incorrect groupname"
    assert group_entry.gid == 1001, "Incorrect GID"

    if shadow.host.features["gshadow"]:
        gshadow_entry = shadow.tools.getent.gshadow("tuser")
        assert gshadow_entry is not None, "User should be found"
        assert gshadow_entry.name == "tuser", "Incorrect username"
        shadow.tools.password.assert_locked(gshadow_entry.password)

    assert shadow.fs.exists("/home/tuser"), "Home folder should be found"

    subuid = shadow.tools.getsubids("tuser")
    assert subuid is not None, "Subuid ranges should be found"
    assert len(subuid) == 1, "Incorrect number of subuid ranges"
    assert subuid[0].owner == "tuser", "Incorrect subuid owner"
    assert subuid[0].start == 100000, "Incorrect subuid start"
    assert subuid[0].count == 65536, "Incorrect subuid count"

    subgid = shadow.tools.getsubids("tuser", gid=True)
    assert subgid is not None, "Subgid ranges should be found"
    assert len(subgid) == 1, "Incorrect number of subgid ranges"
    assert subgid[0].owner == "tuser", "Incorrect subgid owner"
    assert subgid[0].start == 100000, "Incorrect subgid start"
    assert subgid[0].count == 65536, "Incorrect subgid count"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__shadow_database_is_symlink(shadow: Shadow):
    """
    :title: Create user when /etc/shadow is a symbolic link
    :setup:
        1. Save the original shadow database
        2. Copy it to a temporary writable location
        3. Replace /etc/shadow with a symbolic link to the copy
    :steps:
        1. Create a user
        2. Check that /etc/shadow remains a symbolic link
        3. Check that the new account is written to the symlink target
    :expectedresults:
        1. User creation succeeds
        2. The symbolic link is preserved
        3. The new account exists in the target database
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/shadow '{tmpdir}/original-shadow'
            cp -L -p /etc/shadow '{tmpdir}/shadow'
            rm -f /etc/shadow
            ln -s '{tmpdir}/shadow' /etc/shadow
            """
        )
        shadow.useradd("-M tuser_symlink")
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/shadow
            test "$(readlink /etc/shadow)" = '{tmpdir}/shadow'
            grep -q '^tuser_symlink:' '{tmpdir}/shadow'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/shadow
            cp -a '{tmpdir}/original-shadow' /etc/shadow
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__recreate_deleted_user(shadow: Shadow):
    """
    :title: Recreate deleted user
    :setup:
        1. Create user
        2. Delete the user
        3. Create again the deleted user
    :steps:
        1. Check user exists and UID matches
        2. Check group exists and GID matches
        3. Check home folder exists
    :expectedresults:
        1. User is found and UID matches
        2. Group is found and GID matches
        3. Home folder is found
    :customerscenario: False
    """
    shadow.useradd("tuser")
    shadow.userdel("tuser")
    shadow.useradd("tuser")

    id_entry = shadow.tools.id("tuser")
    assert id_entry is not None, "User should be found"
    assert id_entry.user.name == "tuser", "Incorrect username"
    assert id_entry.user.id == 1001, "Incorrect UID"

    group_entry = shadow.tools.getent.group("tuser")
    assert group_entry is not None, "Group should be found"
    assert group_entry.name == "tuser", "Incorrect groupname"
    assert group_entry.gid == 1001, "Incorrect GID"

    assert shadow.fs.exists("/home/tuser"), "Home folder should be found"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "expiration_date, expected_date",
    [
        ("0", 0),  # 1970-01-01
        ("1", 1),  # 1970-01-02
        ("20089", 20089),  # 2025-01-01
        ("1000000", 1000000),  # This will happen in a very long time
        ("1970-01-01", 0),
        ("1970-01-02", 1),
        ("2025-01-01", 20089),
    ],
)
def test_useradd__set_expire_date_with_valid_date(shadow: Shadow, expiration_date: str, expected_date: int | None):
    """
    :title: Create account with valid expiration date
    :setup:
        1. Create user account with valid expiration date
    :steps:
        1. Check user exists and expiration date
    :expectedresults:
        1. User is found and expiration date is valid
    :customerscenario: False
    """
    shadow.useradd(f"tuser1 -e {expiration_date}")

    result = shadow.tools.getent.shadow("tuser1")
    assert result is not None, "User should be found"
    assert result.name == "tuser1", "Incorrect username"
    assert result.expiration_date == expected_date, "Incorrect expiration date"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "expiration_date",
    [
        "-2",  # Dates can't be in negative numbers
        "-1000",  # Dates can't be in negative numbers
        "2025-18-18",  # That month and day don't exist
        "1969-01-01",  # This is before 1970-01-01
        "2025-13-01",  # That month doesn't exist
        "2025-01-32",  # That day doesn't exist
        "today",
        "tomorrow",
    ],
)
def test_useradd__set_expire_date_with_invalid_date(shadow: Shadow, expiration_date: str):
    """
    :title: Create account with invalid expiration date
    :steps:
        1. Create user account with invalid account expiration date
        2. Check user exists
    :expectedresults:
        1. The process fails and the expiration date isn't changed
        2. User isn't found
    :customerscenario: False
    """
    with pytest.raises(ProcessError):
        shadow.useradd(f"tuser1 -e {expiration_date}")

    result = shadow.tools.getent.shadow("tuser1")
    assert result is None, "User shouldn't be found"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "expiration_date",
    [
        "-1",
        "''",
    ],
)
def test_useradd__set_expire_date_with_empty_date(shadow: Shadow, expiration_date: str):
    """
    :title: Create account with empty expiration date
    :setup:
        1. Create user account with empty expiration date
    :steps:
        1. Check user exists and expiration date
    :expectedresults:
        1. User is found and expiration date is empty
    :customerscenario: False
    """
    shadow.useradd(f"tuser1 -e {expiration_date}")

    result = shadow.tools.getent.shadow("tuser1")
    assert result is not None, "User should be found"
    assert result.name == "tuser1", "Incorrect username"
    assert result.expiration_date is None, "Expiration date should be empty"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__additional_options(shadow: Shadow):
    """
    :title: Create user with comment, expiredate, inactive, shell and custom home
    :setup:
        1. Create user with multiple additional options
    :steps:
        1. Check passwd entry
        2. Check shadow entry
        3. Check home directory
    :expectedresults:
        1. Passwd attributes are correct
        2. Shadow expiration and inactive values are correct
        3. Home directory exists
    :customerscenario: False
    """

    shadow.useradd(
        "testuser "
        "--comment 'comment testuser' "
        "--expiredate 2006-02-04 "
        "--shell /bin/bash "
        "--inactive 12 "
        "--home-dir /nonexistenthomedir"
    )

    passwd_entry = shadow.tools.getent.passwd("testuser")
    assert passwd_entry is not None, "User should exist"
    assert passwd_entry.name == "testuser"
    assert passwd_entry.home == "/nonexistenthomedir"
    assert passwd_entry.shell == "/bin/bash"
    assert passwd_entry.gecos == "comment testuser"

    shadow_entry = shadow.tools.getent.shadow("testuser")
    assert shadow_entry is not None, "Shadow entry should exist"
    assert shadow_entry.name == "testuser"
    assert shadow_entry.expiration_date == 13183, f"Expected expiration_date 13183, got {shadow_entry.expiration_date}"
    assert shadow_entry.inactivity_days == 12, "Inactive days should be 12"
    assert shadow.fs.exists("/nonexistenthomedir"), "Home directory should exist"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__specified_uid(shadow: Shadow):
    """
    :title: Add a new user with a specific UID
    :setup:
        1. Create user with custom UID 4242
    :steps:
        1. Check passwd entry
        2. Check group entry
    :expectedresults:
        1. Passwd entry has UID 4242
        2. Group entry matching 4242
    :customerscenario: False
    """
    shadow.useradd("test1 -u 4242")

    passwd_entry = shadow.tools.getent.passwd("test1")
    assert passwd_entry is not None, "User test1 should be found in passwd"
    assert passwd_entry.name == "test1", "Incorrect username"
    assert passwd_entry.uid == 4242, f"Incorrect UID (expected 4242, got {passwd_entry.uid})"
    assert passwd_entry.gid == 4242, f"Incorrect GID (expected 4242, got {passwd_entry.gid})"

    group_entry = shadow.tools.getent.group("test1")
    assert group_entry is not None, "Group test1 should be found"
    assert group_entry.name == "test1", "Incorrect group name"
    assert group_entry.gid == 4242, f"Incorrect GID (expected 4242, got {group_entry.gid})"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__two_users_same_ids(shadow: Shadow):
    """
    :title: Add two users with same UID and GID
    :setup:
        1. Create first user with UID 4242
        2. Create second user with same UID and GID using -o flag
    :steps:
        1. Check passwd entries for both users
        2. Check group entries for both groups
    :expectedresults:
        1. Both users exist in passwd with UID 4242
        2. First group should have entry with GID 4242, while second group shouldn't exist
    :customerscenario: False
    """
    shadow.useradd("test1 -u 4242")

    shadow.useradd("test2 -u 4242 -g 4242 -o")

    passwd_entry1 = shadow.tools.getent.passwd("test1")
    assert passwd_entry1 is not None, "User test1 should be found in passwd"
    assert passwd_entry1.name == "test1", "Incorrect username for test1"
    assert passwd_entry1.uid == 4242, "test1 should have UID 4242"
    assert passwd_entry1.gid == 4242, "test1 should have GID 4242"

    passwd_entry2 = shadow.tools.getent.passwd("test2")
    assert passwd_entry2 is not None, "User test2 should be found in passwd"
    assert passwd_entry2.name == "test2", "Incorrect username for test2"
    assert passwd_entry2.uid == 4242, "test2 should have UID 4242"
    assert passwd_entry2.gid == 4242, "test2 should have GID 4242"

    group_entry1 = shadow.tools.getent.group("test1")
    assert group_entry1 is not None, "Group test1 should be found"
    assert group_entry1.name == "test1", "Incorrect group name for test1"
    assert group_entry1.gid == 4242, "test1 group should have GID 4242"

    group_entry2 = shadow.tools.getent.group("test2")
    assert group_entry2 is None, "Group test2 should not be found"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__two_users_same_uid(shadow: Shadow):
    """
    :title: Add two users with same UID using -o flag (allow non-unique UID)
    :setup:
        1. Create first user with UID 4242
        2. Create second user with same UID using -o flag (allows non-unique UIDs)
    :steps:
        1. Check passwd entries for both users
        2. Check group entries for both users
    :expectedresults:
        1. Both users exist with UID 4242 and different auto-assigned GIDs
        2. Each user has their own group with unique GID
    :customerscenario: False
    """
    shadow.useradd("test1 -u 4242")
    shadow.useradd("test2 -u 4242 -o")

    passwd_entry1 = shadow.tools.getent.passwd("test1")
    assert passwd_entry1 is not None, "User test1 should be found in passwd"
    assert passwd_entry1.name == "test1", "Incorrect username for test1"
    assert passwd_entry1.uid == 4242, "test1 should have UID 4242"
    assert passwd_entry1.gid == 4242, "test1 should have GID 4242"

    passwd_entry2 = shadow.tools.getent.passwd("test2")
    assert passwd_entry2 is not None, "User test2 should be found in passwd"
    assert passwd_entry2.name == "test2", "Incorrect username for test2"
    assert passwd_entry2.uid == 4242, "test2 should have UID 4242"
    assert passwd_entry2.gid == 4243, "test2 should have GID 4243 (different from test1)"

    group_entry1 = shadow.tools.getent.group("test1")
    assert group_entry1 is not None, "Group test1 should be found"
    assert group_entry1.name == "test1", "Incorrect group name for test1"
    assert group_entry1.gid == 4242, "test1 group should have GID 4242"

    group_entry2 = shadow.tools.getent.group("test2")
    assert group_entry2 is not None, "Group test2 should be found"
    assert group_entry2.name == "test2", "Incorrect group name for test2"
    assert group_entry2.gid == 4243, "test2 group should have GID 4243"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__add_user_with_existing_uid(shadow: Shadow):
    """
    :title: Verify useradd fails when adding user with existing UID without -o flag
    :setup:
        1. Create first user with UID 4242
    :steps:
        1. Check passwd entry for first user
        2. Try to create second user with same UID 4242 without using -o flag
    :expectedresults:
        1. First user exists in passwd with UID 4242
        2. Second user creation fails with error
    :customerscenario: False
    """
    shadow.useradd("test1 -u 4242")

    passwd_entry = shadow.tools.getent.passwd("test1")
    assert passwd_entry is not None, "passwd_entry is None"
    assert passwd_entry.uid == 4242, "First user should still have UID 4242"

    with pytest.raises(ProcessError) as exc_info:
        shadow.useradd("test2 -u 4242")

    assert exc_info.value.rc == 4, f"Expected return code 4 (UID already in use), got {exc_info.value.rc}"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "group_identifier",
    [
        pytest.param(4242, id="invalid_numeric_gid"),
        pytest.param("nekral", id="invalid_named_group"),
    ],
)
def test_useradd__invalid_primary_group(shadow: Shadow, group_identifier: int | str):
    """
    :title: Add a new user with a specified non-existing primary group
    :steps:
        1. Attempt to create user with -g {group_identifier} option
        2. Verify command fails with appropriate error code and message
        3. Check passwd and group entries
        4. Check home directory
    :expectedresults:
        1. Useradd command fails
        2. Return code is 6 (specified group doesn't exist) and error message indicates group doesn't exist
        3. No entries are added to passwd and group
        4. No home directory is created
    :customerscenario: False
    """
    with pytest.raises(ProcessError) as exc_info:
        shadow.useradd(f"test1 -g {group_identifier}")

    actual_rc = getattr(exc_info.value, "rc", getattr(exc_info.value, "returncode", None))
    assert actual_rc == 6, f"Expected return code 6 (specified group doesn't exist), got {actual_rc}"

    error_output = exc_info.value.stderr.lower() if exc_info.value.stderr else ""
    assert (
        "group" in error_output and "does not exist" in error_output
    ), f"Error message should indicate group doesn't exist. Got: {error_output}"

    assert shadow.tools.getent.passwd("test1") is None, "User test1 should not be found in passwd"
    assert shadow.tools.getent.group("test1") is None, "Group test1 should not be found"
    assert not shadow.fs.exists("/home/test1"), "Home directory should not be created"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "group_name, group_gid",
    [
        pytest.param("testgroup", None, id="valid_named_group"),
        pytest.param("testgroup5000", 5000, id="valid_numeric_gid"),
    ],
)
def test_useradd__valid_group_as_primary(shadow: Shadow, group_name: str, group_gid: int | None):
    """
    :title: Add a new user with a valid existing group as primary
    :steps:
        1. Create a group
        2. Check group entry
        3. Create user with that group as primary
        4. Check passwd entry
    :expectedresults:
        1. Group created successfully
        2. Group attributes are correct
        3. User created with the specified group as primary
        4. User's GID matches the group's GID
    :customerscenario: False
    """
    if group_gid:
        shadow.groupadd(f"{group_name} -g {group_gid}")
    else:
        shadow.groupadd(group_name)

    group_entry = shadow.tools.getent.group(group_name)
    assert group_entry is not None, f"Group {group_name} should exist"
    assert group_entry.name == group_name, f"Incorrect group name, expected '{group_name}', got '{group_entry.name}'"

    if group_gid:
        assert group_entry.gid == group_gid, f"Incorrect GID, expected {group_gid}, got {group_entry.gid}"

    if group_gid:
        shadow.useradd(f"testuser -g {group_gid}")
    else:
        shadow.useradd(f"testuser -g {group_name}")

    passwd_entry = shadow.tools.getent.passwd("testuser")
    assert passwd_entry is not None, "User testuser should exist"
    assert (
        passwd_entry.gid == group_entry.gid
    ), f"User's GID ({passwd_entry.gid}) should match group's GID ({group_entry.gid})"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "uid_value, expected_error",
    [
        pytest.param(-1, "useradd: invalid user ID '-1'", id="negative_uid"),
        pytest.param(4294967295, "useradd: invalid user ID '4294967295'", id="exceeds_maximum_uid"),
        pytest.param(4294967296, "useradd: invalid user ID '4294967296'", id="out_of_range_uid"),
    ],
)
def test_useradd__invalid_uid(shadow: Shadow, uid_value: int, expected_error: str):
    """
    :title: Add a new user with an invalid UID
    :steps:
        1. Attempt to create user with invalid UID
        2. Verify command fails with appropriate error code and message
        3. Check passwd, group entries
        4. Check home directory
    :expectedresults:
        1. useradd command fails
        2. Return code is 3 (invalid argument)
        3. No entries are added to passwd, group
        4. No home directory is created
    :customerscenario: False
    """
    with pytest.raises(ProcessError) as exc_info:
        shadow.useradd(f"test1 -u {uid_value}")

    actual_rc = getattr(exc_info.value, "rc", getattr(exc_info.value, "returncode", None))
    assert actual_rc == 3, f"Expected return code 3 (invalid argument), got {actual_rc}"

    error_output = exc_info.value.stderr.strip() if exc_info.value.stderr else ""
    assert error_output == expected_error, f"Expected error message '{expected_error}', got '{error_output}'"

    assert shadow.tools.getent.passwd("test1") is None, "User test1 should not be found in passwd"
    assert shadow.tools.getent.group("test1") is None, "Group test1 should not be found"
    assert not shadow.fs.exists("/home/test1"), "Home directory should not be created"


@pytest.mark.topology(KnownTopology.Shadow)
@pytest.mark.parametrize(
    "uid_value",
    [
        pytest.param(2147483647, id="maximum_signed_32bit_uid"),
        pytest.param(4294967294, id="maximum_unsigned_32bit_uid"),
    ],
)
def test_useradd__successful_large_uid(shadow: Shadow, uid_value: int):
    """
    :title: Verify user creation succeeds with large valid UIDs
    :steps:
        1. Create user with UID {uid_value}
        2. Check passwd entry
        3. Check group entry
    :expectedresults:
        1. User is created successfully
        2. Passwd entry exists with correct UID {uid_value}
        3. Group entry exists
    :customerscenario: False
    """
    shadow.useradd(f"test1 -u {uid_value}")

    passwd_entry = shadow.tools.getent.passwd("test1")
    assert passwd_entry is not None, "User test1 should be found in passwd"
    assert passwd_entry.name == "test1", "Incorrect username"
    assert passwd_entry.uid == uid_value, f"Incorrect UID, expected {uid_value}, got {passwd_entry.uid}"

    group_entry = shadow.tools.getent.group("test1")
    assert group_entry is not None, "Group test1 should be found"
    assert group_entry.name == "test1", "Incorrect group name"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd_custom_primary_and_supplementary_groups(shadow: Shadow):
    """
    :title: Add a new user with custom primary group and supplementary groups
    :steps:
        1. Create required groups
        2. Create user with primary group and supplementary groups
        3. Check passwd entry
        4. Verify primary group
        5. Verify user is a member of all supplementary groups
    :expectedresults:
        1. Groups are created successfully
        2. User is created successfully
        3. Passwd entry exists with correct attributes
        4. User has primary group
        5. User is added to supplementary groups as a member
    :customerscenario: False
    """
    username = "testuser1"
    groups_to_create = ["testgroup", "testgroup1", "testgroup2", "testgroup3"]
    for group in groups_to_create:
        shadow.groupadd(group)

    shadow.useradd(f"{username} -g testgroup -G testgroup1,testgroup2,testgroup3")

    passwd_entry = shadow.tools.getent.passwd(username)
    assert passwd_entry is not None, f"User {username} should be found in passwd"
    assert passwd_entry.name == username, "Incorrect username"
    assert passwd_entry.home == f"/home/{username}", "Incorrect home directory"

    testgroup_entry = shadow.tools.getent.group("testgroup")
    assert testgroup_entry is not None, "Group testgroup should exist"
    assert (
        passwd_entry.gid == testgroup_entry.gid
    ), f"User's primary GID ({passwd_entry.gid}) should match testgroup GID ({testgroup_entry.gid})"

    supplementary_groups = ["testgroup1", "testgroup2", "testgroup3"]
    for group_name in supplementary_groups:
        group_entry = shadow.tools.getent.group(group_name)
        assert group_entry is not None, f"Group {group_name} should exist"
        assert username in group_entry.members, f"User {username} should be a member of {group_name} group"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd_default_primary_group_with_supplementary(shadow: Shadow):
    """
    :title: Add a new user with supplementary group using default primary group
    :steps:
        1. Create required group
        2. Create user with supplementary group
        3. Check passwd and group entries
        4. Verify user is a member of supplementary group
    :expectedresults:
        1. Group created successfully
        2. User is created successfully
        3. Passwd entry exists and group exists
        4. User is added to group as a member
    :customerscenario: False
    """
    username = "testuser1"
    shadow.groupadd("testgroup")
    shadow.useradd(f"{username} -G testgroup")

    passwd_entry = shadow.tools.getent.passwd(username)
    assert passwd_entry is not None, f"User {username} should be found in passwd"
    assert passwd_entry.name == username, "Incorrect username"
    assert passwd_entry.home == f"/home/{username}", "Incorrect home directory"

    user_group = shadow.tools.getent.group(username)
    assert user_group is not None, f"Group {username} should be found"
    assert user_group.name == username, f"{username} should have group {user_group.name}"
    assert (
        passwd_entry.gid == user_group.gid
    ), f"User's GID ({passwd_entry.gid}) should match group's GID ({user_group.gid})"

    for group_name in ["testgroup"]:
        group_entry = shadow.tools.getent.group(group_name)
        assert group_entry is not None, f"Group {group_name} should exist"
        assert username in group_entry.members, f"User {username} should be a member of {group_name} group"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__create_homedir(shadow: Shadow):
    """
    :title: Add a new user with home directory creation
    :setup:
        1. Set CREATE_HOME=no in /etc/login.defs to ensure home directory isn't created by default
        2. Create user with --create-home option
    :steps:
        1. Check passwd and group entry
        2. Verify home directory exists
    :expectedresults:
        1. Passwd and group entry exists with correct attributes
        2. Home directory is created at /home/test1
    :customerscenario: False
    """
    shadow.login_defs["CREATE_HOME"] = "no"

    shadow.useradd("--create-home test1")

    passwd_entry = shadow.tools.getent.passwd("test1")
    assert passwd_entry is not None, "User test1 should be found in passwd"
    assert passwd_entry.name == "test1", "Incorrect username"
    assert passwd_entry.home == "/home/test1", "Incorrect home directory"

    group_entry = shadow.tools.getent.group("test1")
    assert group_entry is not None, "Group test1 should be found"
    assert group_entry.name == "test1", "Incorrect group name"

    home_dir = "/home/test1"
    assert shadow.fs.exists(home_dir), f"Home directory {home_dir} should exist when using --create-home flag"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__system_user_has_no_subordinate_ids(shadow: Shadow):
    """
    :title: System user without subordinate ids
    :setup:
        1. Create system user
    :steps:
        1. List the subuid ranges of the user
        2. List the subgid ranges of the user
    :expectedresults:
        1. getsubids returns no range (no subordinate ID is allocated)
        2. getsubids returns no range (no subordinate ID is allocated)
    :customerscenario: False
    """
    shadow.useradd("tsysuser -r")

    subuid = shadow.tools.getsubids("tsysuser")
    assert subuid in ([], None), f"System user should have no subuid ranges, got {subuid!r}"

    subgid = shadow.tools.getsubids("tsysuser", gid=True)
    assert subgid in ([], None), f"System user should have no subgid ranges, got {subgid!r}"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__unknown_user_has_no_subordinate_ids(shadow: Shadow):
    """
    :title: User that does not exist
    :setup:
        1. None required
    :steps:
        1. List the subuid ranges of a user that does not exist
        2. List the subgid ranges of a user that does not exist
    :expectedresults:
        1. getsubids returns no range for an unknown user
        2. getsubids returns no range for an unknown user
    :customerscenario: False
    """
    subuid = shadow.tools.getsubids("nosuchuser")
    assert subuid in ([], None), f"Unknown user should have no subuid ranges, got {subuid!r}"

    subgid = shadow.tools.getsubids("nosuchuser", gid=True)
    assert subgid in ([], None), f"Unknown user should have no subgid ranges, got {subgid!r}"


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__shadow_symlink_with_missing_target(shadow: Shadow):
    """
    :title: Create shadow database through a symbolic link with a missing target
    :setup:
        1. Save the original shadow database
        2. Replace /etc/shadow with a symbolic link to a nonexistent file
    :steps:
        1. Create a user
        2. Check that the symbolic link is preserved
        3. Check that the target database is created and contains the user
    :expectedresults:
        1. User creation succeeds
        2. The symbolic link is preserved
        3. The missing target is created with the new account
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd-missing.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/shadow '{tmpdir}/original-shadow'
            rm -f /etc/shadow
            ln -s '{tmpdir}/shadow' /etc/shadow
            """
        )
        shadow.useradd("-M tuser_missing_shadow_target")
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/shadow
            test "$(readlink /etc/shadow)" = '{tmpdir}/shadow'
            test -f '{tmpdir}/shadow'
            grep -q '^tuser_missing_shadow_target:' '{tmpdir}/shadow'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            rm -f /etc/shadow
            cp -a '{tmpdir}/original-shadow' /etc/shadow
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__symlinked_databases_and_lock_file(shadow: Shadow):
    """
    :title: Create user when all shadow databases and the lckpwdf lock are symbolic links
    :setup:
        1. Save the original shadow databases
        2. Copy each database to a temporary writable directory
        3. Replace each database with a symbolic link to its copy
        4. Replace /etc/.pwd.lock with a symbolic link into the temporary directory
    :steps:
        1. Create a user
        2. Check that the symbolic links are preserved
        3. Check that the new account is written to the symlink targets
        4. Check that database lock files are created in the symlink target directory
        5. Check that the lckpwdf lock file is created through the symlink
    :expectedresults:
        1. User creation succeeds
        2. All symbolic links are preserved
        3. The new account exists in the target databases
        4. Lock files exist in the target directory
        5. /etc/.pwd.lock remains a symbolic link and the target lock file exists
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd-sym.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    databases = ["passwd", "shadow", "group", "gshadow", "subuid", "subgid"]
    try:
        shadow.host.conn.run(
            f"""
            set -e
            for db in {' '.join(databases)}; do
                if [ -f "/etc/$db" ]; then
                    cp -a "/etc/$db" "{tmpdir}/original-$db"
                    cp -L -p "/etc/$db" "{tmpdir}/$db"
                    rm -f "/etc/$db"
                    ln -s "{tmpdir}/$db" "/etc/$db"
                fi
            done
            if [ -f /etc/.pwd.lock ]; then
                cp -a /etc/.pwd.lock '{tmpdir}/original-pwd.lock'
            fi
            rm -f /etc/.pwd.lock
            ln -s '{tmpdir}/.pwd.lock' /etc/.pwd.lock
            """
        )
        shadow.useradd("-M tuser_allsym")
        shadow.host.conn.run(
            f"""
            set -e
            for db in {' '.join(databases)}; do
                if [ -f "{tmpdir}/original-$db" ]; then
                    test -L "/etc/$db"
                    test "$(readlink "/etc/$db")" = "{tmpdir}/$db"
                fi
            done
            grep -q '^tuser_allsym:' '{tmpdir}/passwd'
            grep -q '^tuser_allsym:' '{tmpdir}/shadow'
            test -L /etc/.pwd.lock
            test -f '{tmpdir}/.pwd.lock'
            test -s '{tmpdir}/passwd.lock'
            test -s '{tmpdir}/group.lock'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            userdel tuser_allsym 2>/dev/null || true
            for db in {' '.join(databases)}; do
                if [ -f "{tmpdir}/original-$db" ]; then
                    rm -f "/etc/$db"
                    cp -a "{tmpdir}/original-$db" "/etc/$db"
                fi
            done
            rm -f /etc/.pwd.lock
            if [ -f '{tmpdir}/original-pwd.lock' ]; then
                cp -a '{tmpdir}/original-pwd.lock' /etc/.pwd.lock
            fi
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__concurrent_stale_lock_recovery(shadow: Shadow):
    """
    :title: Concurrent useradd on a symlinked passwd with a stale lock recovers without losing entries
    :setup:
        1. Save the original passwd database
        2. Copy it to a temporary writable location
        3. Replace /etc/passwd with a symbolic link to the copy
        4. Seed the target lock file with a dead PID
    :steps:
        1. Run two useradd commands concurrently
        2. Check that every successful run left its entry in the target database
    :expectedresults:
        1. At least one useradd succeeds
        2. Each successful useradd has its entry present in the target database
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd-stale.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            cp -L -p /etc/passwd '{tmpdir}/passwd'
            rm -f /etc/passwd
            ln -s '{tmpdir}/passwd' /etc/passwd
            printf '%s' "$(cat /proc/sys/kernel/pid_max)" > '{tmpdir}/passwd.lock'
            set +e
            useradd -M cuser1 > '{tmpdir}/cuser1.out' 2>&1 &
            p1=$!
            useradd -M cuser2 > '{tmpdir}/cuser2.out' 2>&1 &
            p2=$!
            wait $p1
            rc1=$?
            wait $p2
            rc2=$?
            set -e
            printf '%s %s\\n' "$rc1" "$rc2" > '{tmpdir}/rcs'
            """
        )
        result = shadow.host.conn.run(f"cat '{tmpdir}/rcs'").stdout.strip().split()
        rc1, rc2 = int(result[0]), int(result[1])

        assert rc1 == 0 or rc2 == 0, f"At least one useradd should succeed, got rc1={rc1}, rc2={rc2}"
        if rc1 == 0:
            shadow.host.conn.run(
                f"grep -q '^cuser1:' '{tmpdir}/passwd'",
            )
        if rc2 == 0:
            shadow.host.conn.run(
                f"grep -q '^cuser2:' '{tmpdir}/passwd'",
            )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            userdel cuser1 2>/dev/null || true
            userdel cuser2 2>/dev/null || true
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__lock_released_after_abnormal_termination(shadow: Shadow):
    """
    :title: Lock file is released when a lock holder is killed with SIGKILL
    :setup:
        1. Seed /etc/group.lock with a dead PID
        2. Start a process holding an exclusive flock on /etc/group.lock
    :steps:
        1. Verify groupadd is blocked while the flock is held
        2. Kill the holder process group with SIGKILL
        3. Verify the lock is free
        4. Verify groupadd succeeds
    :expectedresults:
        1. groupadd fails with rc=10 while the lock is held
        2. The kernel releases the flock when the holder dies
        3. groupadd succeeds after the holder is killed
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd-kill.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            printf '%s' "$(cat /proc/sys/kernel/pid_max)" > /etc/group.lock
            setsid flock -x /etc/group.lock -c 'sleep 300' &
            echo $! > '{tmpdir}/holder'
            sleep 0.5
            """
        )
        with pytest.raises(ProcessError) as exc_info:
            shadow.groupadd("tgroup_killed")
        assert exc_info.value.rc == 10, f"Expected rc=10 (cannot lock file), got {exc_info.value.rc}"

        shadow.host.conn.run(
            f"""
            set -e
            hp=$(cat '{tmpdir}/holder')
            kill -9 -- "-$hp" 2>/dev/null || true
            i=0
            while [ "$i" -lt 25 ] && ! flock -x -n /etc/group.lock -c true; do
                sleep 0.2
                i=$((i + 1))
            done
            flock -x -n /etc/group.lock -c true
            """
        )
        shadow.groupadd("tgroup_killed")
    finally:
        shadow.host.conn.run("groupdel tgroup_killed 2>/dev/null || true")
        shadow.host.conn.run(f"rm -rf '{tmpdir}'")


@pytest.mark.topology(KnownTopology.Shadow)
def test_useradd__symlinked_nested_target(shadow: Shadow):
    """
    :title: Create user when /etc/passwd is a symbolic link into a nested directory
    :setup:
        1. Save the original passwd database
        2. Create a nested temporary directory structure
        3. Copy passwd into it and replace /etc/passwd with a symbolic link
    :steps:
        1. Create a user
        2. Check that the symbolic link is preserved
        3. Check that the new account is written to the nested symlink target
        4. Check that the lock file is created in the nested target directory
    :expectedresults:
        1. User creation succeeds
        2. The symbolic link is preserved
        3. The new account exists in the nested target database
        4. The lock file exists in the nested target directory
    :customerscenario: False
    """
    tmpdir = shadow.host.conn.run("mktemp -d /var/tmp/shadow-useradd-nested.XXXXXX").stdout.strip()
    assert tmpdir, "Failed to create temporary directory"

    try:
        shadow.host.conn.run(
            f"""
            set -e
            cp -a /etc/passwd '{tmpdir}/original-passwd'
            mkdir -p '{tmpdir}/a/b/c'
            cp -L -p /etc/passwd '{tmpdir}/a/b/c/passwd'
            rm -f /etc/passwd
            ln -s '{tmpdir}/a/b/c/passwd' /etc/passwd
            """
        )
        shadow.useradd("-M tuser_nested")
        shadow.host.conn.run(
            f"""
            set -e
            test -L /etc/passwd
            test "$(readlink /etc/passwd)" = '{tmpdir}/a/b/c/passwd'
            grep -q '^tuser_nested:' '{tmpdir}/a/b/c/passwd'
            test -s '{tmpdir}/a/b/c/passwd.lock'
            """
        )
    finally:
        shadow.host.conn.run(
            f"""
            set -e
            userdel tuser_nested 2>/dev/null || true
            rm -f /etc/passwd
            cp -a '{tmpdir}/original-passwd' /etc/passwd
            rm -rf '{tmpdir}'
            """
        )

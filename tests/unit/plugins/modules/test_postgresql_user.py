# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import sys

import pytest

if sys.version_info[0] == 3:
    from plugins.modules import postgresql_user
    from plugins.modules.postgresql_user import parse_user_configuration, compare_user_configurations, _pg_quote_user, \
        user_configuration, get_user_configuration
elif sys.version_info[0] == 2:
    from ansible_collections.community.postgresql.plugins.modules import postgresql_user
    from ansible_collections.community.postgresql.plugins.modules.postgresql_user import parse_user_configuration, \
        compare_user_configurations, _pg_quote_user, user_configuration, get_user_configuration


def test_parse_user_configuration(mocker):
    """Tests if correct inputs return the expected results"""
    module = mocker.MagicMock()
    test_input = ["some_setting=some_value", "another.setting=20MB", "nested=something=null"]
    expected = {"some_setting": "some_value", "another.setting": "20MB", "nested": "something=null"}
    result = parse_user_configuration(module, test_input)
    assert result == expected
    assert parse_user_configuration(module, None) == {}


def test_parse_user_config_incorrect_input(mocker):
    """Tests if incorrect input is handled properly"""
    module = mocker.MagicMock()
    faulty_input = ["key=value", "incorrect"]
    parse_user_configuration(module, faulty_input)
    module.fail_json.assert_called_once_with(
        msg="Expecting a list of strings where each string has the format 'key=value'.")


def test_compare_user_configurations():
    """Tests if the correct update-path is created from input"""
    # for some reason this one fails in Python 2
    if sys.version_info[0] == 2:
        return

    desired = {"some_setting": "some_value", "another_setting": "different_value"}
    current = {"some_setting": "some_value", "another_setting": "DIFFERENT_VALUE", "ghost_setting": "no_value"}
    expected = {"reset": ["ghost_setting"],
                "update": {"another_setting": "different_value"}
                }
    output = compare_user_configurations(current, desired, True)
    assert output == expected
    output = compare_user_configurations(current, {}, True)
    # TODO the last for lines of the following assertion were added because the assertion fails
    # when testing against stable-2.15 probably due to some specific Python version used.
    # Remove them when stable-2.15 gets EOL in November 2024.
    assert output == {"reset": ["some_setting", "another_setting", "ghost_setting"], "update": {}} or \
        output == {'reset': ['another_setting', 'some_setting', 'ghost_setting'], 'update': {}} or \
        output == {'reset': ['some_setting', 'ghost_setting', 'another_setting'], 'update': {}} or \
        output == {'reset': ['ghost_setting', 'some_setting', 'another_setting'], 'update': {}} or \
        output == {'reset': ['ghost_setting', 'another_setting', 'some_setting'], 'update': {}} or \
        output == {'reset': ['another_setting', 'ghost_setting', 'some_setting'], 'update': {}}
    output = compare_user_configurations({}, desired, True)
    assert output == {"reset": [], "update": desired}
    output = compare_user_configurations(current, desired, False)
    no_reset_expected = {"reset": [],
                         "update": {"another_setting": "different_value"}
                         }
    assert output == no_reset_expected
    output = compare_user_configurations(current, {}, False)
    assert output == {"reset": [], "update": {}}


def test__pg_quote_user(mocker):
    """Tests if quoting users works correctly"""
    module = mocker.MagicMock()
    output = _pg_quote_user('someuser', module)
    assert output == '"someuser"'
    output = _pg_quote_user('"someuser"', module)
    assert output == '"someuser"'
    output = _pg_quote_user('some.user.with.dots', module)
    assert output == '"some.user.with.dots"'
    output = _pg_quote_user('some.user.with\"\"quotes', module)
    assert output == '"some.user.with\"\"quotes"'
    _pg_quote_user('someuser"', module)
    module.fail_json.assert_called_once_with("The value of the user-field can't contain a double-quote in the end "
                                             "if it doesn't start with one and vice-versa.")
    module = mocker.MagicMock()
    _pg_quote_user('"someuser', module)
    module.fail_json.assert_called_once_with("The value of the user-field can't contain a double-quote in the end "
                                             "if it doesn't start with one and vice-versa.")
    module = mocker.MagicMock()
    with pytest.raises(Exception, match='User escaped identifiers must escape extra quotes'):
        _pg_quote_user('some.user.with\"illegal.quotes', module)


def test_user_configuration_equivalent_value_is_not_a_change(mocker):
    """A value that PostgreSQL normalizes to the stored one is rolled back and not reported as changed"""
    module = mocker.MagicMock()
    cursor = mocker.MagicMock()
    # rolconfig is identical before and after the ALTER ROLE: the value was equivalent
    cursor.fetchone.return_value = {"rolconfig": ['search_path=a, public']}
    changed = user_configuration(cursor, module, 'user', {'search_path': 'A,public'}, False, False)
    assert not changed
    assert cursor.execute.call_args_list[-1] == mocker.call('ROLLBACK TO SAVEPOINT ansible_pg_user_config;')


def test_get_user_configuration(mocker):
    """Tests that the raw rolconfig array is returned and that a missing role fails the module"""
    module = mocker.MagicMock()
    cursor = mocker.MagicMock()
    cursor.fetchone.return_value = {"rolconfig": ['search_path=a, public']}
    assert get_user_configuration(cursor, module, 'user') == ['search_path=a, public']
    cursor.execute.assert_called_once_with("SELECT rolconfig FROM pg_roles WHERE rolname = %(user)s;", {"user": 'user'})
    module.fail_json.assert_not_called()

    cursor.fetchone.return_value = None
    module.fail_json.side_effect = SystemExit
    try:
        get_user_configuration(cursor, module, 'missing')
    except SystemExit:
        pass
    module.fail_json.assert_called_once_with(msg="Can't find user missing in 'pg_roles'")


def test_user_configuration_rolls_back_only_equivalent_values(mocker):
    """Tests that, of two parameters, the equivalent one is rolled back and the changed one is kept"""
    module = mocker.MagicMock()
    cursor = mocker.MagicMock()
    # rolconfig read: initially, after SET search_path (unchanged), after SET work_mem (changed)
    stored = ['search_path=a, public', 'work_mem=8MB']
    cursor.fetchone.side_effect = [{"rolconfig": stored}, {"rolconfig": stored},
                                   {"rolconfig": ['search_path=a, public', 'work_mem=16MB']}]
    changed = user_configuration(cursor, module, 'user', {'search_path': 'A,public', 'work_mem': '16MB'}, False, False)
    assert changed
    statements = [c.args[0] for c in cursor.execute.call_args_list if not c.args[0].startswith('SELECT')]
    assert statements == [
        'SAVEPOINT ansible_pg_user_config;',
        'ALTER ROLE "user" SET "search_path" TO A,public;',
        'ROLLBACK TO SAVEPOINT ansible_pg_user_config;',
        'SAVEPOINT ansible_pg_user_config;',
        'ALTER ROLE "user" SET "work_mem" TO 16MB;',
        'RELEASE SAVEPOINT ansible_pg_user_config;',
    ]


class ProgrammingError(Exception):
    pass


def test_get_role_attrs_falls_back_to_pg_roles_without_rollback(mocker):
    """Tests that a pg_authid read the role may not do is rolled back to a savepoint only.

    Rolling back the transaction would also undo SET ROLE for session_role
    and an ALTER USER the module has already run.
    """
    mocker.patch.object(postgresql_user, 'psycopg', mocker.Mock(ProgrammingError=ProgrammingError), create=True)
    db_connection = mocker.MagicMock()
    cursor = mocker.MagicMock()

    def execute(query, params=None):
        if 'pg_authid' in query:
            raise ProgrammingError('permission denied for table pg_authid')

    cursor.execute.side_effect = execute
    cursor.fetchone.return_value = {'rolname': 'test_user', 'rolcanlogin': False}

    attrs = postgresql_user.get_role_attrs(db_connection, mocker.MagicMock(), cursor, 'test_user')

    assert attrs == {'rolname': 'test_user', 'rolcanlogin': False}
    db_connection.rollback.assert_not_called()
    assert cursor.execute.call_args_list == [
        mocker.call('SAVEPOINT ansible_pgsql_user_authid'),
        mocker.call('SELECT * FROM pg_authid where rolname=%(user)s', {'user': 'test_user'}),
        mocker.call('ROLLBACK TO SAVEPOINT ansible_pgsql_user_authid'),
        mocker.call('RELEASE SAVEPOINT ansible_pgsql_user_authid'),
        mocker.call('SELECT * FROM pg_roles where rolname=%(user)s', {'user': 'test_user'}),
    ]


def test_get_role_attrs_reads_pg_authid(mocker):
    """Tests that the pg_authid row is returned and the savepoint released when the read works"""
    mocker.patch.object(postgresql_user, 'psycopg', mocker.Mock(ProgrammingError=ProgrammingError), create=True)
    db_connection = mocker.MagicMock()
    cursor = mocker.MagicMock()
    cursor.fetchone.return_value = {'rolname': 'test_user', 'rolpassword': None}

    attrs = postgresql_user.get_role_attrs(db_connection, mocker.MagicMock(), cursor, 'test_user')

    assert attrs == {'rolname': 'test_user', 'rolpassword': None}
    db_connection.rollback.assert_not_called()
    assert cursor.execute.call_args_list == [
        mocker.call('SAVEPOINT ansible_pgsql_user_authid'),
        mocker.call('SELECT * FROM pg_authid where rolname=%(user)s', {'user': 'test_user'}),
        mocker.call('RELEASE SAVEPOINT ansible_pgsql_user_authid'),
    ]

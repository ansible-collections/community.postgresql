# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_table
from ansible_collections.community.postgresql.plugins.modules.postgresql_table import Table


def make_table(mocker, relpersistence=None):
    """Return a Table object whose existence check is mocked.

    If relpersistence is None, the table does not exist.
    """
    rows = []
    if relpersistence is not None:
        rows = [{
            'oid': 42,
            'tableowner': 'alice',
            'tablespace': None,
            'reloptions': None,
            'relpersistence': relpersistence,
        }]
    exec_sql = mocker.patch.object(postgresql_table, 'exec_sql', return_value=rows)
    table = Table('test_table', mocker.MagicMock(), mocker.MagicMock())
    exec_sql.reset_mock()
    exec_sql.return_value = True
    return table, exec_sql


@pytest.mark.parametrize('relpersistence, expected', [('u', True), ('p', False)])
def test_info_unlogged(mocker, relpersistence, expected):
    table, dummy = make_table(mocker, relpersistence)
    assert table.exists is True
    assert table.info['unlogged'] is expected


@pytest.mark.parametrize('unlogged, expected', [
    (True, 'ALTER TABLE "test_table" SET UNLOGGED'),
    (False, 'ALTER TABLE "test_table" SET LOGGED'),
])
def test_set_unlogged(mocker, unlogged, expected):
    table, exec_sql = make_table(mocker, 'p')
    assert table.set_unlogged(unlogged) is True
    exec_sql.assert_called_once_with(table, expected, return_bool=True)


@pytest.mark.parametrize('relpersistence, unlogged, expected', [
    ('p', True, 'ALTER TABLE "test_table" SET UNLOGGED'),
    ('u', False, 'ALTER TABLE "test_table" SET LOGGED'),
])
def test_create_existing_table_changes_persistence(mocker, relpersistence, unlogged, expected):
    table, exec_sql = make_table(mocker, relpersistence)
    assert table.create(unlogged=unlogged) is True
    exec_sql.assert_called_once_with(table, expected, return_bool=True)


@pytest.mark.parametrize('relpersistence, unlogged', [
    ('p', False),
    ('u', True),
    ('p', None),
    ('u', None),
])
def test_create_existing_table_keeps_persistence(mocker, relpersistence, unlogged):
    table, exec_sql = make_table(mocker, relpersistence)
    assert table.create(unlogged=unlogged) is False
    exec_sql.assert_not_called()


@pytest.mark.parametrize('unlogged, expected', [
    (True, 'CREATE UNLOGGED TABLE "test_table" ()'),
    (False, 'CREATE TABLE "test_table" ()'),
    (None, 'CREATE TABLE "test_table" ()'),
])
def test_create_new_table(mocker, unlogged, expected):
    table, exec_sql = make_table(mocker)
    assert table.exists is False
    assert table.create(unlogged=unlogged) is True
    exec_sql.assert_called_once_with(table, expected, return_bool=True)


class FailJson(Exception):
    pass


def run_main_with_params(mocker, **params):
    module_params = {
        'table': 'test_table',
        'state': 'present',
        'tablespace': None,
        'owner': None,
        'unlogged': None,
        'like': None,
        'including': None,
        'storage_params': None,
        'truncate': False,
        'columns': None,
        'partition_on': None,
        'partition_by': None,
        'cascade': False,
        'session_role': None,
        'trust_input': True,
    }
    module_params.update(params)
    module = mocker.MagicMock()
    module.params = module_params
    module.fail_json.side_effect = FailJson
    mocker.patch.object(postgresql_table, 'AnsibleModule', return_value=module)
    connect = mocker.patch.object(postgresql_table, 'ensure_required_libs', side_effect=AssertionError('must fail before connecting'))
    with pytest.raises(FailJson):
        postgresql_table.main()
    connect.assert_not_called()
    return module.fail_json.call_args[1]['msg']


@pytest.mark.parametrize('unlogged', [True, False])
def test_absent_is_mutually_exclusive_with_unlogged(mocker, unlogged):
    msg = run_main_with_params(mocker, state='absent', unlogged=unlogged)
    assert 'state=absent is mutually exclusive with' in msg


@pytest.mark.parametrize('unlogged', [True, False])
def test_truncate_is_mutually_exclusive_with_unlogged(mocker, unlogged):
    msg = run_main_with_params(mocker, truncate=True, unlogged=unlogged)
    assert 'truncate is mutually exclusive with' in msg


@pytest.mark.parametrize('options', [
    {'state': 'absent'}, {'truncate': True}, {'like': 'source'},
    {'storage_params': ['fillfactor=90']}, {'unlogged': True},
])
def test_partition_conflicts(mocker, options):
    msg = run_main_with_params(mocker, partition_by='range', partition_on=['id'], **options)
    assert 'partition_by is incompatible' in msg


@pytest.mark.parametrize('keys', [[], [''], ['  '], ['a\x00b'], ['id', 'id'], ['x' * 64], [u'\u00e9' * 32]])
def test_invalid_partition_keys(mocker, keys):
    msg = run_main_with_params(mocker, partition_by='range', partition_on=keys)
    assert 'partition_on requires' in msg


@pytest.mark.parametrize('name', ['events', '.events', 'app.', '"app.events"'])
def test_range_requires_schema(mocker, name):
    msg = run_main_with_params(mocker, table=name, partition_by='range', partition_on=['id'])
    assert 'schema-qualified' in msg


def test_create_range_parent(mocker):
    table, exec_sql = make_table(mocker)
    table.partition_on = ['a.b', 'x"); DROP TABLE other; --']
    assert table.create(columns='LIKE source', tblspace='fast') is True
    exec_sql.assert_called_once_with(
        table, 'CREATE TABLE "test_table" (LIKE source) PARTITION BY RANGE ("a.b", "x""); DROP TABLE other; --") TABLESPACE "fast"',
        return_bool=True)


@pytest.mark.parametrize('tablespace', ['', 'pg_default'])
def test_matching_range_parent(mocker, tablespace):
    table, exec_sql = make_table(mocker, 'p')
    table.partition_on = ['day', 'id']
    exec_sql.return_value = [{'attname': 'day'}, {'attname': 'id'}]
    assert table.create(tblspace=tablespace) is False
    assert exec_sql.call_count == 1
    assert exec_sql.call_args[1] == {'query_params': (42,), 'add_to_executed': False}


@pytest.mark.parametrize('keys', [[], ['id'], ['id', 'day'], ['day', None, 'id']])
def test_incompatible_range_parent_before_owner_change(mocker, keys):
    table, exec_sql = make_table(mocker, 'p')
    table.partition_on = ['day', 'id']
    table.module.fail_json.side_effect = FailJson
    exec_sql.return_value = [{'attname': key} for key in keys]
    with pytest.raises(FailJson):
        table.create(owner='bob')
    assert exec_sql.call_count == 1

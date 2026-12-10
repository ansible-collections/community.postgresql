# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_tablespace


def run_main(mocker, exists, check_mode, **params):
    """Run the module against a mocked database.

    Return the module, the connection, the set_autocommit mock and the
    statements that were executed. The tablespace "acme" is located in
    /ssd if it exists.
    """
    module = mocker.MagicMock()
    module.check_mode = check_mode
    module.params = {
        'tablespace': 'acme',
        'state': 'present',
        'location': None,
        'owner': None,
        'set': None,
        'session_role': None,
        'trust_input': True,
        'comment': None,
    }
    module.params.update(params)
    mocker.patch.object(postgresql_tablespace, 'AnsibleModule', return_value=module)
    mocker.patch.object(postgresql_tablespace, 'ensure_required_libs')
    mocker.patch.object(postgresql_tablespace, 'get_conn_params', return_value={})
    # None when no psycopg is installed, as in the unit test environment
    mocker.patch.object(postgresql_tablespace, 'pg_cursor_args', {})
    db_connection = mocker.MagicMock()
    mocker.patch.object(postgresql_tablespace, 'connect_to_db', return_value=(db_connection, None))
    set_autocommit = mocker.patch.object(postgresql_tablespace, 'set_autocommit')

    executed = []

    def exec_sql(obj, query, query_params=None, return_bool=False, add_to_executed=True):
        if return_bool:
            executed.append(query)
            obj.executed_queries.append(query)
            return True
        if "column_name = 'spcoptions'" in query:
            return [{'?column?': 1}]
        if "column_name = 'spclocation'" in query:
            return []
        if exists:
            return [{'comment': None, 'rolname': 'postgres', 'spcoptions': None, 'loc_string': '/ssd'}]
        return []

    mocker.patch.object(postgresql_tablespace, 'exec_sql', side_effect=exec_sql)
    postgresql_tablespace.main()
    return module, db_connection, set_autocommit, executed


@pytest.mark.parametrize('exists, params, query', [
    (False, {'location': '/ssd'}, 'CREATE TABLESPACE "acme" LOCATION \'/ssd\''),
    (True, {'state': 'absent'}, 'DROP TABLESPACE "acme"'),
])
def test_check_mode_does_not_change_anything(mocker, exists, params, query):
    module, db_connection, set_autocommit, executed = run_main(mocker, exists, True, **params)
    assert executed == []
    set_autocommit.assert_not_called()
    db_connection.rollback.assert_called_once_with()
    db_connection.commit.assert_not_called()
    kw = module.exit_json.call_args[1]
    assert kw['changed'] is True
    assert kw['queries'] == [query]


@pytest.mark.parametrize('exists, params, query', [
    (False, {'location': '/ssd'}, 'CREATE TABLESPACE "acme" LOCATION \'/ssd\''),
    (True, {'state': 'absent'}, 'DROP TABLESPACE "acme"'),
])
def test_without_check_mode_runs_in_autocommit(mocker, exists, params, query):
    module, db_connection, set_autocommit, executed = run_main(mocker, exists, False, **params)
    assert executed == [query]
    set_autocommit.assert_called_once_with(db_connection, True)
    kw = module.exit_json.call_args[1]
    assert kw['changed'] is True
    assert kw['queries'] == [query]

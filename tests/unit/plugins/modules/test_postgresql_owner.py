# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_owner


@pytest.mark.parametrize('name, quoted_name, current_owner, already_owned', [
    ('public.test_table', '"public"."test_table"', 'bob', True),
    ('test_table', '"test_table"', 'alice', False),
    ('"My.Schema"."My.Table"', '"My.Schema"."My.Table"', 'bob', True),
])
def test_owner_table_check_uses_alter_table_identifier(mocker, name, quoted_name, current_owner, already_owned):
    module = mocker.MagicMock()
    cursor = mocker.MagicMock()

    # Other schemas can have the same table name under the requested owner.
    # Only the object resolved by ALTER TABLE should be checked.
    def execute(obj, query, query_params=None, return_bool=False, add_to_executed=True):
        if query.startswith('SELECT 1 FROM pg_roles'):
            return [{}]
        if return_bool:
            return True
        if 'FROM pg_tables' in query:
            # Simulate an unrelated matching table, ignoring the search path,
            # and no match when the whole schema-qualified name is compared.
            return [{}] if query_params['obj_name'] == 'test_table' else []
        assert 'pg_catalog.to_regclass(%(obj_name)s)' in query
        assert query_params == {'obj_name': quoted_name, 'role': 'bob'}
        return [{}] if current_owner == query_params['role'] else []

    execute_mock = mocker.patch.object(postgresql_owner, 'exec_sql', side_effect=execute)
    ownership = postgresql_owner.PgOwnership(module, cursor, 140000, 'bob')
    ownership.set_owner('table', name)
    assert ownership.changed is not already_owned
    if already_owned:
        assert execute_mock.call_count == 2
    else:
        execute_mock.assert_called_with(
            ownership, 'ALTER TABLE %s OWNER TO "bob"' % quoted_name, return_bool=True)

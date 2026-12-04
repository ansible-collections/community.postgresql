# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_privs


def test_absent_default_privileges_revoke_only_requested_privileges_and_objects():
    query = (
        postgresql_privs.QueryBuilder('absent')
        .for_objtype('default_privs')
        .for_whom('"developers"')
        .as_who('"writers"')
        .for_schema('"public"')
        .set_what('TRUNCATE,TRIGGER')
        .for_objs(['TABLES'])
        .build()
    )

    assert query == (
        'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
        'REVOKE TRUNCATE,TRIGGER ON TABLES FROM "developers";'
    )


def test_absent_default_privileges_without_target_role_or_schema():
    query = (
        postgresql_privs.QueryBuilder('absent')
        .for_objtype('default_privs')
        .for_whom('"reader"')
        .as_who(None)
        .for_schema(None)
        .set_what('SELECT')
        .for_objs(['TABLES', 'SEQUENCES'])
        .build()
    )

    assert set(query.splitlines()) == {
        'ALTER DEFAULT PRIVILEGES REVOKE SELECT ON TABLES FROM "reader";',
        'ALTER DEFAULT PRIVILEGES REVOKE SELECT ON SEQUENCES FROM "reader";',
    }


def test_present_default_privileges_keep_existing_revoke_all_then_grant_behavior():
    query = (
        postgresql_privs.QueryBuilder('present')
        .for_objtype('default_privs')
        .for_whom('"developers"')
        .as_who('"writers"')
        .for_schema('"public"')
        .set_what('SELECT')
        .for_objs(['TABLES'])
        .build()
    )

    assert query.splitlines() == [
        'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
        'REVOKE ALL ON TABLES FROM "developers";',
        'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
        'GRANT SELECT ON TABLES TO "developers";',
    ]


def test_absent_default_privileges_all_default_all_revokes_legacy_object_classes():
    query = (
        postgresql_privs.QueryBuilder('absent')
        .for_objtype('default_privs')
        .for_whom('"developers"')
        .as_who('"writers"')
        .for_schema('"public"')
        .set_what('ALL')
        .for_objs(['TABLES', 'FUNCTIONS', 'SEQUENCES', 'TYPES'])
        .build()
    )

    assert set(query.splitlines()) == {
        (
            'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
            'REVOKE ALL ON TABLES FROM "developers";'
        ),
        (
            'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
            'REVOKE ALL ON FUNCTIONS FROM "developers";'
        ),
        (
            'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
            'REVOKE ALL ON SEQUENCES FROM "developers";'
        ),
        (
            'ALTER DEFAULT PRIVILEGES FOR ROLE "writers" IN SCHEMA "public" '
            'REVOKE ALL ON TYPES FROM "developers";'
        ),
    }


# state=exact

def test_diff_privs_nothing_to_do():
    assert postgresql_privs.diff_privs({'SELECT': False}, {'SELECT'}, False) == ([], [], [])


def test_diff_privs_add_only():
    assert postgresql_privs.diff_privs({'SELECT': False}, {'SELECT', 'INSERT'}, False) == ([], ['INSERT'], [])


def test_diff_privs_revoke_only():
    assert postgresql_privs.diff_privs({'SELECT': False, 'INSERT': False}, {'SELECT'}, False) == (['INSERT'], [], [])


def test_diff_privs_grant_option_added():
    assert postgresql_privs.diff_privs({'SELECT': False}, {'SELECT', 'INSERT'}, True) == ([], [], ['INSERT', 'SELECT'])


def test_diff_privs_grant_option_removed():
    assert postgresql_privs.diff_privs({'SELECT': True}, {'SELECT'}, False) == ([], ['SELECT'], [])


def test_diff_privs_empty_desired_revokes_everything():
    assert postgresql_privs.diff_privs({'SELECT': True, 'INSERT': False}, frozenset(), False) == (['INSERT', 'SELECT'], [], [])


def test_normalize_exact_privs_all_depends_on_version():
    old = postgresql_privs.normalize_exact_privs('table', ['ALL'], 160000)
    new = postgresql_privs.normalize_exact_privs('table', ['all'], 170000)
    assert old == {'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'}
    assert new == old | {'MAINTAIN'}


def test_normalize_exact_privs_all_other_types():
    assert postgresql_privs.normalize_exact_privs('database', ['ALL']) == {'CREATE', 'CONNECT', 'TEMPORARY'}
    assert postgresql_privs.normalize_exact_privs('parameter', ['ALL']) == {'SET', 'ALTER SYSTEM'}
    assert postgresql_privs.normalize_exact_privs('function', ['ALL']) == {'EXECUTE'}


def test_normalize_exact_privs_aliases():
    assert postgresql_privs.normalize_exact_privs('database', ['temp']) == {'TEMPORARY'}
    assert postgresql_privs.normalize_exact_privs('database', ['TEMPORARY', 'TEMP']) == {'TEMPORARY'}
    assert postgresql_privs.normalize_exact_privs('parameter', ['ALTER_SYSTEM']) == {'ALTER SYSTEM'}


def test_normalize_exact_privs_empty():
    assert postgresql_privs.normalize_exact_privs('table', []) == frozenset()


def entry(name, privs, **kwargs):
    result = {'name': name, 'privs': privs}
    result.update(kwargs)
    return result


def validate(privs, state='exact', obj_type='table', grant_option=None):
    return postgresql_privs.validate_privs_arg(state, privs, obj_type, grant_option)


def test_validate_exact_valid():
    assert validate([entry('a', ['SELECT'], grant_option=True), entry('b', [])]) is None
    assert validate([entry('*', ['ALL'])]) is None
    assert validate([]) is None


def test_validate_star_with_other_entries():
    assert '"*"' in validate([entry('*', ['SELECT']), entry('a', ['SELECT'])])


def test_validate_duplicate_names():
    assert 'Duplicate' in validate([entry('a', ['SELECT']), entry('a', ['INSERT'])])


def test_validate_duplicate_function_names_with_colons():
    assert 'Duplicate' in validate([entry('f(int:int)', ['EXECUTE']), entry('f(int,int)', [])], obj_type='function')


def test_validate_string_with_exact():
    assert 'list of dictionaries' in validate('SELECT')


def test_validate_missing_privs_with_exact():
    assert 'required' in validate(None)


def test_validate_list_with_present_and_absent():
    for state in ('present', 'absent'):
        assert 'can only be a list' in validate([entry('a', ['SELECT'])], state=state)


def test_validate_string_with_present_is_untouched():
    assert validate('SELECT,INSERT', state='present') is None
    assert validate(None, state='absent') is None
    assert validate('', state='present') is None


def test_validate_grant_option_with_exact():
    assert 'grant_option' in validate([entry('a', ['SELECT'])], grant_option=False)


def test_validate_unsupported_types():
    for obj_type in ('group', 'default_privs'):
        assert 'not supported' in validate([entry('a', ['SELECT'])], obj_type=obj_type)


def test_validate_invalid_privilege():
    assert 'Invalid privileges' in validate([entry('a', ['FOO'])])


def test_validate_alter_system_spelling():
    # only ALTER_SYSTEM is accepted, as with state present and absent
    assert validate([entry('a', ['ALTER_SYSTEM'])], obj_type='parameter') is None
    assert 'Invalid privileges' in validate([entry('a', ['ALTER SYSTEM'])], obj_type='parameter')
    assert 'not valid for type "table"' in validate([entry('a', ['ALTER_SYSTEM'])])


def test_validate_privilege_not_valid_for_type():
    assert 'not valid for type "table"' in validate([entry('a', ['USAGE'])])
    assert 'not valid for type "database"' in validate([entry('a', ['SELECT'])], obj_type='database')
    assert validate([entry('a', ['TEMP', 'ALL'])], obj_type='database') is None


def test_validate_missing_keys():
    assert 'Key "name"' in validate([{'privs': ['SELECT']}])
    assert 'Key "privs"' in validate([{'name': 'a'}])


def test_validate_unknown_key_and_wrong_types():
    assert 'Unknown key' in validate([entry('a', [], foo=1)])
    assert 'dictionary' in validate(['a'])
    assert 'list of strings' in validate([entry('a', 'SELECT')])
    assert 'non-empty string' in validate([entry('', ['SELECT'])])


def test_validate_non_bool_grant_option():
    assert 'boolean' in validate([entry('a', ['SELECT'], grant_option='yes')])
    assert validate([entry('a', ['SELECT'], grant_option=None)]) is None


def test_normalize_exact_entries_integer_name():
    original = [entry(2024, ['SELECT']), entry('b', ['SELECT'])]
    result = postgresql_privs.normalize_exact_entries(original)
    assert result[0]['name'] == '2024'
    assert result[1]['name'] == 'b'
    # The input is not modified
    assert original[0]['name'] == 2024
    assert validate(result) is None


def test_normalize_exact_entries_keeps_invalid_values():
    # Booleans and floats are not converted, validation rejects them
    for name in (True, 1.5):
        result = postgresql_privs.normalize_exact_entries([entry(name, ['SELECT'])])
        assert result[0]['name'] is name
        assert 'non-empty string' in validate(result)
    # Not a list of dictionaries: returned unchanged
    assert postgresql_privs.normalize_exact_entries('SELECT') == 'SELECT'
    assert postgresql_privs.normalize_exact_entries(['x']) == ['x']


def test_validate_exact_roles():
    assert postgresql_privs.validate_exact_roles(['alice', 'PUBLIC']) is None
    for role in ('CURRENT_USER', 'current_role', 'SESSION_USER'):
        assert 'not supported' in postgresql_privs.validate_exact_roles(['alice', role])
    entries = [{'name': 't1', 'privs': ['SELECT'], 'grant_option': True}]
    assert 'PUBLIC' in postgresql_privs.validate_exact_roles(['PUBLIC'], entries)
    assert postgresql_privs.validate_exact_roles(['alice'], entries) is None
    assert postgresql_privs.validate_exact_roles(['PUBLIC'], [{'name': 't1', 'privs': ['SELECT']}]) is None


def test_resolve_exact_entries():
    result = postgresql_privs.resolve_exact_entries(
        [entry('a', ['SELECT'], grant_option=True)], ['a', 'b'], 'table')
    assert result == {'a': (['SELECT'], True), 'b': ([], False)}


def test_resolve_exact_entries_star():
    result = postgresql_privs.resolve_exact_entries([entry('*', ['SELECT'])], ['a', 'b'], 'table')
    assert result == {'a': (['SELECT'], False), 'b': (['SELECT'], False)}


def test_resolve_exact_entries_unknown_name():
    with pytest.raises(postgresql_privs.Error, match='not found in "objs": c'):
        postgresql_privs.resolve_exact_entries([entry('c', ['SELECT'])], ['a'], 'table')


def test_resolve_exact_entries_function_names():
    result = postgresql_privs.resolve_exact_entries(
        [entry('f(int:int)', ['EXECUTE'])], ['f(int,int)'], 'function')
    assert result == {'f(int,int)': (['EXECUTE'], False)}


def test_plan_exact_calls_order():
    current = {'SELECT': True, 'DELETE': False, 'UPDATE': False}
    calls = postgresql_privs.plan_exact_calls(current, {'SELECT', 'UPDATE', 'INSERT'}, False)
    assert calls == [('absent', ['DELETE'], None), ('present', ['INSERT', 'SELECT'], False)]


def test_plan_exact_calls_nothing():
    assert postgresql_privs.plan_exact_calls({'SELECT': False}, {'SELECT'}, False) == []


def test_build_acl_query_table_and_database():
    query, params = postgresql_privs.build_acl_query('table', 'public', 'books')
    assert 'pg_catalog.pg_class' in query and "acldefault('r', o.relowner)" in query
    assert params == ('books', 'public')
    query, params = postgresql_privs.build_acl_query('database', None, 'db')
    assert "acldefault('d', o.datdba)" in query
    assert params == ('db',)


def test_build_acl_query_parameter_has_no_default():
    query, params = postgresql_privs.build_acl_query('parameter', None, 'work_mem')
    assert 'acldefault' not in query
    assert params == ('work_mem',)


def test_build_acl_query_function():
    query, params = postgresql_privs.build_acl_query('function', 'public', 'add(integer, integer)')
    assert 'to_regprocedure' in query
    assert params == ('"public"."add"(integer, integer)',)


def test_parse_acl_rows():
    rows = [{'grantee': 5, 'privilege_type': 'SELECT', 'is_grantable': False},
            {'grantee': 5, 'privilege_type': 'SELECT', 'is_grantable': True},
            {'grantee': 0, 'privilege_type': 'USAGE', 'is_grantable': False},
            {'grantee': None, 'privilege_type': None, 'is_grantable': None}]
    assert postgresql_privs.parse_acl_rows(rows) == {5: {'SELECT': True}, 0: {'USAGE': False}}


class FakeConnection(postgresql_privs.Connection):
    """Connection without a database, records executed statements."""

    def __init__(self, acl):
        self.pg_version = 170000
        self.acl = acl
        self.statements = []

    def get_acl_entries(self, obj_type, schema, obj):
        return self.acl

    def get_role_oids(self, rolnames):
        return [{'PUBLIC': 0, 'reader': 10}[r] for r in rolnames]

    def get_table_acls(self, schema, tables):
        return []

    def execute(self, query, input_vars=None):
        self.statements.append(query)


def test_manipulate_exact_statements_and_order(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({10: {'SELECT': True, 'DELETE': False, 'UPDATE': False}})
    desired = {'books': (['SELECT', 'INSERT', 'UPDATE'], False)}
    conn.manipulate_exact('table', 'public', desired, ['reader'], ['"reader"'])
    assert conn.statements == [
        'REVOKE DELETE ON table "public"."books" FROM "reader";',
        'GRANT INSERT,SELECT ON table "public"."books" TO "reader";\n'
        'REVOKE GRANT OPTION FOR INSERT,SELECT ON table "public"."books" FROM "reader";',
    ]


def test_manipulate_exact_grant_option_and_public(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({})
    desired = {'books': (['SELECT'], True)}
    conn.manipulate_exact('table', 'public', desired, ['PUBLIC'], ['PUBLIC'])
    assert conn.statements == ['GRANT SELECT ON table "public"."books" TO PUBLIC WITH GRANT OPTION;']


def test_manipulate_exact_no_statements_when_equal(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({10: {'SELECT': False}})
    assert conn.manipulate_exact('table', 'public', {'books': (['SELECT'], False)}, ['reader'], ['"reader"']) is False
    assert conn.statements == []


def test_manipulate_exact_no_roles_skips_object_lookup(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({})

    def fail(*args):
        raise AssertionError('must not be called')
    conn.get_acl_entries = fail
    assert conn.manipulate_exact('table', 'public', {'missing': ([], False)}, [], []) is False


def test_manipulate_exact_maintain_needs_pg17(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({})
    conn.pg_version = 160000
    with pytest.raises(postgresql_privs.Error, match='MAINTAIN'):
        conn.manipulate_exact('table', 'public', {'books': (['MAINTAIN'], False)}, ['reader'], ['"reader"'])


def test_build_acl_query_parameter_lowercase():
    _, params = postgresql_privs.build_acl_query('parameter', None, 'Primary_Conninfo')
    assert params == ('primary_conninfo',)


def test_manipulate_exact_empty_desired_revokes(monkeypatch):
    monkeypatch.setattr(postgresql_privs, 'executed_queries', [])
    conn = FakeConnection({10: {'SELECT': False, 'INSERT': False}})
    conn.manipulate_exact('table', 'public', {'books': ([], False)}, ['reader'], ['"reader"'])
    assert conn.statements == ['REVOKE INSERT,SELECT ON table "public"."books" FROM "reader";']


def test_string_privs_behaviour_is_unchanged():
    # a string with present/absent is accepted as before and parsed by main() as before
    assert postgresql_privs.validate_privs_arg('present', 'SELECT,INSERT', 'table', True) is None
    assert postgresql_privs.validate_privs_arg('absent', 'SELECT', 'group', None) is None

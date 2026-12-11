# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_user_obj_stat_info
from ansible_collections.community.postgresql.plugins.modules.postgresql_user_obj_stat_info import (
    PgUserObjStatInfo,
)

QUOTED_NAMES = [
    ('public', 'acme', '"public"."acme"'),
    # Unquoted, these would be folded to lower case.
    ('public', 'MixedCase', '"public"."MixedCase"'),
    ('My Schema', 'my-table', '"My Schema"."my-table"'),
    # Unquoted, the dot would split the name.
    ('public', 'acme.v2', '"public"."acme.v2"'),
    ('public', 'say "hi"', '"public"."say ""hi"""'),
]


def mock_exec_sql(monkeypatch, stat_view, row):
    """Return row for the statistics view and record the size queries."""
    size_queries = []

    def exec_sql(obj, query, query_params=None, add_to_executed=True):
        if 'information_schema.schemata' in query:
            return [{'schema_exists': 1}]
        if query.startswith('SELECT * FROM %s' % stat_view):
            return [row]
        size_queries.append((query, query_params))
        if 'pg_total_relation_size' in query:
            return [{'pg_total_relation_size': 16384}]
        return [{'pg_relation_size': 8192}]

    monkeypatch.setattr(postgresql_user_obj_stat_info, 'exec_sql', exec_sql)
    return size_queries


@pytest.mark.parametrize('schema, name, quoted', QUOTED_NAMES)
def test_get_tbl_stat_quotes_names(monkeypatch, schema, name, quoted):
    row = {'relid': 16385, 'schemaname': schema, 'relname': name, 'seq_scan': 1}
    size_queries = mock_exec_sql(monkeypatch, 'pg_stat_user_tables', row)

    stat_info = PgUserObjStatInfo(None, None)
    stat_info.get_tbl_stat()

    assert size_queries == [
        ('SELECT pg_relation_size (%s)', (quoted,)),
        ('SELECT pg_total_relation_size (%s)', (quoted,)),
    ]
    assert stat_info.info['tables'] == {
        schema: {name: {'relid': 16385, 'seq_scan': 1, 'size': 8192, 'total_size': 16384}},
    }


@pytest.mark.parametrize('schema, name, quoted', QUOTED_NAMES)
def test_get_idx_stat_quotes_names(monkeypatch, schema, name, quoted):
    row = {'indexrelid': 16386, 'schemaname': schema, 'relname': 'acme', 'indexrelname': name, 'idx_scan': 0}
    size_queries = mock_exec_sql(monkeypatch, 'pg_stat_user_indexes', row)

    stat_info = PgUserObjStatInfo(None, None)
    stat_info.get_idx_stat()

    assert size_queries == [('SELECT pg_relation_size (%s)', (quoted,))]
    assert stat_info.info['indexes'] == {
        schema: {name: {'indexrelid': 16386, 'relname': 'acme', 'idx_scan': 0, 'size': 8192}},
    }


def test_collect_in_schema_quotes_names(monkeypatch):
    row = {'relid': 16385, 'schemaname': 'My Schema', 'relname': 'MixedCase', 'seq_scan': 1}
    size_queries = mock_exec_sql(monkeypatch, 'pg_stat_user_tables', row)

    stat_info = PgUserObjStatInfo(None, None)
    info = stat_info.collect(filter_=['tables'], schema='My Schema')

    assert size_queries == [
        ('SELECT pg_relation_size (%s)', ('"My Schema"."MixedCase"',)),
        ('SELECT pg_total_relation_size (%s)', ('"My Schema"."MixedCase"',)),
    ]
    assert info['tables']['My Schema']['MixedCase']['size'] == 8192
    assert info['tables']['My Schema']['MixedCase']['total_size'] == 16384

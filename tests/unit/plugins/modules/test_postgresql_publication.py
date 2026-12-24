# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_publication
from ansible_collections.community.postgresql.plugins.modules.postgresql_publication import (
    PgPublication,
    RowFilter,
)

T1 = '"public"."t1"'
T2 = '"public"."t2"'
PREFIX = 'ALTER PUBLICATION "test_pub" '


def make_publication(mocker, rowfilters):
    """Return a PgPublication object publishing the tables t1 and t2."""
    exec_sql = mocker.patch.object(postgresql_publication, 'exec_sql', return_value=[])
    module = mocker.MagicMock()
    module.params = {'rowfilters': {}}
    publication = PgPublication(module, mocker.MagicMock(), 'test_pub', 180000)
    publication.attrs['tables'] = [T1, T2]
    publication.attrs['columns'] = {T1: {'id'}, T2: {'id'}}
    publication.attrs['rowfilters'] = {T1: RowFilter(rowfilters)} if rowfilters else {}
    # The only query update() reads in check mode returns the columns of a table
    exec_sql.return_value = [{'column_name': 'id'}]
    return publication


def update(publication, tables=None, columns=None, rowfilter=None):
    rowfilters = {T1: RowFilter(rowfilter)} if rowfilter else {}
    return publication.update(tables, None, columns, rowfilters, None, None, None, check_mode=True)


@pytest.mark.parametrize('current, wanted, expected', [
    (None, None, []),
    ('(id > 5)', '(id > 5)', []),
    (None, '(id > 5)', ['DROP TABLE "public"."t1"', 'ADD TABLE "public"."t1" WHERE (id > 5)']),
    ('(id > 5)', '(id > 9)', ['DROP TABLE "public"."t1"', 'ADD TABLE "public"."t1" WHERE (id > 9)']),
    ('(id > 5)', None, ['DROP TABLE "public"."t1"', 'ADD TABLE "public"."t1"']),
])
def test_update_rowfilter_of_tables(mocker, current, wanted, expected):
    publication = make_publication(mocker, current)
    assert update(publication, tables=[T1, T2], rowfilter=wanted) is bool(expected)
    assert publication.executed_queries == [PREFIX + query for query in expected]


@pytest.mark.parametrize('current, wanted, expected', [
    (None, None, []),
    ('(id > 5)', '(id > 5)', []),
    (None, '(id > 5)', ['SET TABLE "public"."t1" ("id") WHERE (id > 5), "public"."t2" ("id")']),
    ('(id > 5)', '(id > 9)', ['SET TABLE "public"."t1" ("id") WHERE (id > 9), "public"."t2" ("id")']),
    ('(id > 5)', None, ['SET TABLE "public"."t1" ("id"), "public"."t2" ("id")']),
])
def test_update_rowfilter_of_columns(mocker, current, wanted, expected):
    publication = make_publication(mocker, current)
    assert update(publication, columns={T1: {'id'}, T2: {'id'}}, rowfilter=wanted) is bool(expected)
    assert publication.executed_queries == [PREFIX + query for query in expected]


def test_update_columns_without_rowfilters_keeps_the_filter(mocker):
    publication = make_publication(mocker, '(id > 5)')
    publication.module.params = {'rowfilters': None}
    assert update(publication, columns={T1: {'id'}, T2: {'id'}}) is False
    assert publication.executed_queries == []


def test_update_rowfilter_when_all_columns_are_published(mocker):
    publication = make_publication(mocker, None)
    assert update(publication, columns={T1: None, T2: None}, rowfilter='(id > 5)') is True
    assert publication.executed_queries == [PREFIX + 'SET TABLE "public"."t1" WHERE (id > 5), "public"."t2"']

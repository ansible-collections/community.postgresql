# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import sys

import pytest

if sys.version_info[0] == 3:
    from plugins.modules.postgresql_copy import PgCopyData
elif sys.version_info[0] == 2:
    from ansible_collections.community.postgresql.plugins.modules.postgresql_copy import PgCopyData


@pytest.mark.parametrize('method,params,query', [
    ('copy_from', dict(dst='acme', copy_from="awk -F, '{print $1}' /tmp/data.csv", program=True),
     "COPY \"acme\" FROM PROGRAM 'awk -F, ''{print $1}'' /tmp/data.csv'"),
    ('copy_to', dict(src='acme', copy_to="/tmp/o'brien.csv"),
     "COPY \"acme\" TO '/tmp/o''brien.csv'"),
    ('copy_from', dict(dst='acme', copy_from='/tmp/data.csv', options=dict(format='csv', quote="'")),
     "COPY \"acme\" FROM '/tmp/data.csv' (format csv, quote '''')"),
])
def test_single_quotes_are_doubled_in_string_literals(mocker, method, params, query):
    """Tests that a single quote in the file, the program or a quoted option does not end the string literal"""
    mocker.patch('%s.get_client_encoding' % PgCopyData.__module__, return_value='utf-8')
    module = mocker.MagicMock(check_mode=False)
    module.params = dict(copy_from=None, copy_to=None, src=None, dst=None, columns=None, options=None, program=False)
    module.params.update(params)
    cursor = mocker.MagicMock()
    # The cursors bind on the client side, so mogrify quotes a value as a string literal
    cursor.mogrify.side_effect = lambda query, params: "'%s'" % params[0].replace("'", "''")
    data = PgCopyData(module, cursor)

    getattr(data, method)()

    cursor.execute.assert_called_once_with(query)
    assert data.executed_queries == [query]
    module.fail_json.assert_not_called()


def test_quoted_literal_is_decoded_with_the_client_encoding(mocker):
    """Tests that a literal quoted by psycopg2, which returns bytes, is decoded with the client encoding"""
    mocker.patch('%s.get_client_encoding' % PgCopyData.__module__, return_value='iso8859_1')
    module = mocker.MagicMock(check_mode=False)
    module.params = dict(copy_from=None, copy_to=u'/tmp/\xe9t\xe9.csv', src='acme', dst=None, columns=None,
                         options=None, program=False)
    cursor = mocker.MagicMock()
    cursor.mogrify.side_effect = lambda query, params: (u"'%s'" % params[0]).encode('iso8859_1')
    data = PgCopyData(module, cursor)

    data.copy_to()

    query = u"COPY \"acme\" TO '/tmp/\xe9t\xe9.csv'"
    cursor.execute.assert_called_once_with(query)
    assert data.executed_queries == [query]

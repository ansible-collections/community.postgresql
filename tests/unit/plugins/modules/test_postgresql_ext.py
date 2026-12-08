# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules.postgresql_ext import (
    ext_get_control_comment,
)


class FakeCursor():
    """Cursor that records the executed query and returns a fixed row."""

    def __init__(self, row):
        self.row = row
        self.executed = []

    def execute(self, query, params=None):
        self.executed.append((query, params))

    def fetchone(self):
        return self.row


@pytest.mark.parametrize('row, expected', [
    ({'comment': 'data type for storing sets of (key, value) pairs'},
     'data type for storing sets of (key, value) pairs'),
    # The control file has no comment.
    ({'comment': None}, None),
    # The version is not available on the server.
    (None, None),
])
def test_ext_get_control_comment(row, expected):
    cursor = FakeCursor(row)

    assert ext_get_control_comment(cursor, 'hstore', '1.8') == expected
    assert len(cursor.executed) == 1
    query, params = cursor.executed[0]
    assert 'pg_catalog.pg_available_extension_versions' in query
    assert params == {'ext': 'hstore', 'ver': '1.8'}

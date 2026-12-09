# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_query


@pytest.mark.parametrize(
    "statusmessage, returns_rows, expected",
    [
        # Reads
        ("SELECT 3", True, False),
        ("SELECT 0", True, False),
        ("SHOW", True, False),
        # CREATE TABLE AS, SELECT INTO and CREATE MATERIALIZED VIEW: "SELECT <rows>" without rows
        ("SELECT 1", False, True),
        ("SELECT 0", False, True),
        # DML: changed when at least one row is affected
        ("INSERT 0 1", False, True),
        ("INSERT 0 0", False, False),
        ("INSERT 0 2", True, True),
        ("UPDATE 2", False, True),
        ("UPDATE 0", False, False),
        ("DELETE 1", False, True),
        ("DELETE 0", False, False),
        ("MERGE 1", False, True),
        ("MERGE 0", False, False),
        ("MERGE 0", True, False),
        # Any other command
        ("CREATE TABLE AS", False, True),
        ("CREATE TABLE", False, True),
        ("ANALYZE", False, True),
        ("TRUNCATE TABLE", False, True),
        ("EXPLAIN", True, True),
    ],
)
def test_is_changed(statusmessage, returns_rows, expected):
    """Test is_changed() for each kind of command tag."""
    assert postgresql_query.is_changed(statusmessage, returns_rows) is expected

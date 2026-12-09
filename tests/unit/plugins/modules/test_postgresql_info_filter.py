# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules.postgresql_info import (
    get_subsets_to_collect,
)

SUBSETS = [
    "version",
    "in_recovery",
    "tablespaces",
    "databases",
    "replications",
    "repl_slots",
    "settings",
    "roles",
]


@pytest.mark.parametrize(
    "filter_items, expected",
    [
        (None, SUBSETS),
        ([], SUBSETS),
        # Empty items, as produced by 'version,' or '', are ignored.
        ([""], SUBSETS),
        (["version", ""], ["version"]),
        (["  "], SUBSETS),
        ([" ", ""], SUBSETS),
        # Including patterns.
        (["ver*", "rol*"], ["version", "roles"]),
        (["ver*", " rol*"], ["version", "roles"]),
        (["repl*"], ["replications", "repl_slots"]),
        (["unknown"], []),
        # Excluding patterns.
        (["!settings", "!roles"], [s for s in SUBSETS if s not in ("settings", "roles")]),
        (["!settings", " !roles"], [s for s in SUBSETS if s not in ("settings", "roles")]),
        # Only whitespace around an item is ignored: ' roles' matches no subset.
        (["! roles"], SUBSETS),
        (["!"], SUBSETS),
        # Including patterns take precedence over excluding ones.
        (["!settings", "ver*"], ["version"]),
    ],
)
def test_get_subsets_to_collect(filter_items, expected):
    assert get_subsets_to_collect(SUBSETS, filter_items) == expected

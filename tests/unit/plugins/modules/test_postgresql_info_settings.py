# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules.postgresql_info import (
    get_val_in_bytes,
)


@pytest.mark.parametrize(
    "setting, unit, expected",
    [
        # Memory units that pg_settings shows.
        ("1024", "B", 1024),
        ("16777216", "B", 16777216),
        ("4096", "kB", 4194304),
        ("1024", "MB", 1073741824),
        # Block sizes: 8kB by default, other sizes with a non-default build.
        ("16384", "8kB", 134217728),
        ("4096", "16kB", 67108864),
        ("2048", "32kB", 67108864),
        # Negative values mean disabled or unlimited.
        ("-1", "B", 0),
        ("-1", "kB", 0),
        ("0", "MB", 0),
        # Not memory parameters.
        ("100", "", None),
        ("200", "ms", None),
        ("60", "s", None),
        ("1", "min", None),
    ],
)
def test_get_val_in_bytes(setting, unit, expected):
    assert get_val_in_bytes(setting, unit) == expected

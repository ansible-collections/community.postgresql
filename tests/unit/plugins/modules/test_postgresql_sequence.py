# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules import postgresql_sequence
from ansible_collections.community.postgresql.plugins.modules.postgresql_sequence import Sequence


def make_sequence(mocker, **params):
    """Return a Sequence object for a sequence that does not exist yet."""
    module = mocker.MagicMock()
    module.params = {
        'sequence': 'test_seq',
        'schema': 'public',
        'data_type': None,
        'increment': None,
        'minvalue': None,
        'maxvalue': None,
        'start': None,
        'cache': None,
        'cycle': False,
    }
    module.params.update(params)
    exec_sql = mocker.patch.object(postgresql_sequence, 'exec_sql', return_value=[])
    sequence = Sequence(module, mocker.MagicMock())
    exec_sql.reset_mock()
    exec_sql.return_value = True
    return sequence, exec_sql


@pytest.mark.parametrize('params, expected', [
    ({},
     'CREATE SEQUENCE "public"."test_seq"'),
    ({'increment': 0},
     'CREATE SEQUENCE "public"."test_seq" INCREMENT BY 0'),
    ({'cache': 0},
     'CREATE SEQUENCE "public"."test_seq" CACHE 0'),
    ({'increment': -1, 'minvalue': 1, 'maxvalue': 1000, 'start': 101, 'cycle': True},
     'CREATE SEQUENCE "public"."test_seq" INCREMENT BY -1 MINVALUE 1 MAXVALUE 1000 START WITH 101 CYCLE'),
    ({'minvalue': 0, 'start': 0},
     'CREATE SEQUENCE "public"."test_seq" MINVALUE 0 START WITH 0'),
    ({'increment': -1, 'maxvalue': 0, 'start': 0},
     'CREATE SEQUENCE "public"."test_seq" INCREMENT BY -1 MAXVALUE 0 START WITH 0'),
    ({'minvalue': -10, 'maxvalue': 10, 'start': 0, 'cycle': True},
     'CREATE SEQUENCE "public"."test_seq" MINVALUE -10 MAXVALUE 10 START WITH 0 CYCLE'),
])
def test_create(mocker, params, expected):
    sequence, exec_sql = make_sequence(mocker, **params)
    assert sequence.exists is False
    assert sequence.create() is True
    exec_sql.assert_called_once_with(sequence, expected, return_bool=True)

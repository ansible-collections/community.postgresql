# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest
from ansible_collections.community.postgresql.plugins.modules import postgresql_subscription
from ansible_collections.community.postgresql.plugins.modules.postgresql_subscription import (
    PgSubscription,
    normalize_synccommit,
)


@pytest.mark.parametrize('value, expected', [
    (True, True),
    ('on', True),
    ('true', True),
    ('YES', True),
    (1, True),
    (False, False),
    ('off', False),
    ('false', False),
    ('no', False),
    ('0', False),
    ('local', 'local'),
    ('remote_write', 'remote_write'),
    ('Remote_Apply', 'remote_apply'),
])
def test_normalize_synccommit(value, expected):
    assert normalize_synccommit(value) == expected


def _get_subscription(mocker, **columns):
    """Return an enabled subscription with the given pg_subscription columns."""
    row = dict(rolname='postgres', subenabled=True, subslotname='test', subpublications=['pub'], **columns)
    mocker.patch.object(postgresql_subscription, 'exec_sql', side_effect=[[], [row]])
    return PgSubscription(mocker.MagicMock(), mocker.MagicMock(), 'test', 'db')


@pytest.mark.parametrize('current, wanted, expected', [
    ('off', True, 'true'),
    ('off', 'on', 'on'),
    ('off', 'remote_apply', 'remote_apply'),
    ('remote_apply', False, 'false'),
    ('off', False, None),
    ('on', True, None),
    ('remote_apply', 'remote_apply', None),
])
def test_update_synchronous_commit(mocker, current, wanted, expected):
    subscription = _get_subscription(mocker, subsynccommit=current)
    changed = subscription.update(None, None, {'synchronous_commit': wanted}, check_mode=True)

    assert changed is (expected is not None)
    assert subscription.executed_queries == (
        ['ALTER SUBSCRIPTION "test" SET (synchronous_commit = %s)' % expected] if expected else [])


def test_update_synchronous_commit_not_accessible(mocker):
    subscription = _get_subscription(mocker)
    assert subscription.attrs['synccommit'] is None
    assert subscription.update(None, None, {'synchronous_commit': True}, check_mode=True) is False
    assert subscription.executed_queries == []
    subscription.module.warn.assert_called_once()

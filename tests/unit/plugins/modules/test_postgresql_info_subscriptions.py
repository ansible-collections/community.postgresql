# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest

from ansible_collections.community.postgresql.plugins.modules.postgresql_info import (
    mask_conninfo_password,
)


@pytest.mark.parametrize(
    "conninfo, expected",
    [
        # Keyword/value pairs.
        ("host=db port=5432 user=repl password=secret dbname=acme",
         "host=db port=5432 user=repl password=******** dbname=acme"),
        ("password=secret host=db", "password=******** host=db"),
        ("host=db password = secret", "host=db password = ********"),
        ("host=db password='se cret' dbname=acme", "host=db password=******** dbname=acme"),
        ("host=db password='it\\'s' dbname=acme", "host=db password=******** dbname=acme"),
        ("host=db password=a\\ b dbname=acme", "host=db password=******** dbname=acme"),
        ("host=db\tpassword=secret\nuser=repl", "host=db\tpassword=********\nuser=repl"),
        # An empty password is kept: there is nothing to hide.
        ("host=db password='' user=repl", "host=db password='' user=repl"),
        # libpq skips blanks after '=', so here the password is 'user=repl'.
        ("host=db password= user=repl", "host=db password= ********"),
        # A value that only contains the word password is kept.
        ("host=db options='-c password=x' application_name=password",
         "host=db options='-c password=x' application_name=password"),
        ("host=db passfile=/tmp/pgpass", "host=db passfile=/tmp/pgpass"),
        ("host=db user=repl", "host=db user=repl"),
        ("", ""),
        # URIs.
        ("postgresql://repl:secret@db:5432/acme", "postgresql://repl:********@db:5432/acme"),
        ("postgres://repl:se?cr#et@db/acme", "postgres://repl:********@db/acme"),
        ("postgresql://repl@db/acme?password=secret&sslmode=require",
         "postgresql://repl@db/acme?password=********&sslmode=require"),
        ("postgresql://db/acme?sslmode=require&password=secret",
         "postgresql://db/acme?sslmode=require&password=********"),
        ("postgresql://repl:secret@db1,db2/acme", "postgresql://repl:********@db1,db2/acme"),
        ("postgresql://repl@db/acme", "postgresql://repl@db/acme"),
        ("postgresql://repl:@db/acme?password=", "postgresql://repl:@db/acme?password="),
        ("postgresql://db", "postgresql://db"),
    ],
)
def test_mask_conninfo_password(conninfo, expected):
    assert mask_conninfo_password(conninfo) == expected

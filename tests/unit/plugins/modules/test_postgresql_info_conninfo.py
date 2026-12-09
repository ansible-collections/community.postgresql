# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import time

import pytest

from ansible_collections.community.postgresql.plugins.modules.postgresql_info import (
    mask_conninfo_secrets,
)


@pytest.mark.parametrize(
    "conninfo, expected",
    [
        # Keyword/value pairs: every secret keyword.
        ("host=db port=5432 user=repl password=secret dbname=acme",
         "host=db port=5432 user=repl password=******** dbname=acme"),
        ("host=db sslpassword=keysecret", "host=db sslpassword=********"),
        ("host=db oauth_client_secret=s3cr3t", "host=db oauth_client_secret=********"),
        ("password=secret host=db", "password=******** host=db"),
        # Whitespace around '=' and as separator: ASCII only, as libpq reads it.
        ("host=db password = secret", "host=db password = ********"),
        ("host=db\tpassword=secret\nuser=repl", "host=db\tpassword=********\nuser=repl"),
        ("host=db password=a\x0bb", "host=db password=********\x0bb"),
        # Non-ASCII and control characters other than ASCII whitespace belong to the value.
        ("host=db password=abc\x1cdef", "host=db password=********"),
        ("host=db password=abc\xa0def", "host=db password=********"),
        ("host=db password=abc def user=repl", "host=db password=******** user=repl"),
        # Quoted values and escapes; a masked quoted value stays quoted.
        ("host=db password='se cret' dbname=acme", "host=db password='********' dbname=acme"),
        ("host=db password='it\\'s' dbname=acme", "host=db password='********' dbname=acme"),
        ("host=db password=a\\ b dbname=acme", "host=db password=******** dbname=acme"),
        ("host=db password='s3cr3t'host=evil", "host=db password='********'host=evil"),
        # libpq skips blanks after '=', so here the password is 'user=repl'.
        ("host=db password= user=repl", "host=db password= ********"),
        # An empty password is kept: there is nothing to hide.
        ("host=db password='' user=repl", "host=db password='' user=repl"),
        ("host=db password=", "host=db password="),
        # Other parameters, even when their value contains 'password=', are kept.
        ("host=db options='-c password=x' application_name=password",
         "host=db options='-c password=x' application_name=password"),
        ("host=db passfile=/tmp/pgpass", "host=db passfile=/tmp/pgpass"),
        ("host=db user=repl", "host=db user=repl"),
        ("", ""),
        # A string that libpq rejects is kept from where it stops making sense.
        ("host=db password", "host=db password"),
        # URIs: user information.
        ("postgresql://repl:secret@db:5432/acme", "postgresql://repl:********@db:5432/acme"),
        ("postgres://repl:se?cr#et@db/acme", "postgres://repl:********@db/acme"),
        ("postgresql://repl:secret@db1,db2/acme", "postgresql://repl:********@db1,db2/acme"),
        ("postgresql://repl:@db/acme", "postgresql://repl:@db/acme"),
        ("postgresql://repl@db/acme", "postgresql://repl@db/acme"),
        ("postgresql://db", "postgresql://db"),
        # URIs: query parameters, with percent-encoded keywords.
        ("postgresql://repl@db/acme?password=secret&sslmode=require",
         "postgresql://repl@db/acme?password=********&sslmode=require"),
        ("postgresql://db/acme?sslmode=require&sslpassword=keysecret",
         "postgresql://db/acme?sslmode=require&sslpassword=********"),
        ("postgresql://db/acme?pass%77ord=secret", "postgresql://db/acme?pass%77ord=********"),
        ("postgresql://db/acme?oauth_client_secret=s3cr3t",
         "postgresql://db/acme?oauth_client_secret=********"),
        ("postgresql://db/acme?password=", "postgresql://db/acme?password="),
        # URIs: the path is not a query parameter.
        ("postgresql://repl@db/a&password=b?sslmode=disable",
         "postgresql://repl@db/a&password=b?sslmode=disable"),
    ],
)
def test_mask_conninfo_secrets(conninfo, expected):
    assert mask_conninfo_secrets(conninfo) == expected


def test_mask_conninfo_secrets_takes_linear_time():
    # A quadratic scan takes minutes on this string; a linear one, milliseconds.
    conninfo = 'host=a password=x' + ' ' * 200000

    start = time.time()
    masked = mask_conninfo_secrets(conninfo)

    assert time.time() - start < 5
    assert masked == 'host=a password=********' + ' ' * 200000

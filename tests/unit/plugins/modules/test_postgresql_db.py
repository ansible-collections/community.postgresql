# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import shlex
import sys

import pytest

try:
    from shutil import which as find_executable
except ImportError:
    from distutils.spawn import find_executable

if sys.version_info[0] == 3:
    from plugins.modules import postgresql_db
elif sys.version_info[0] == 2:
    from ansible_collections.community.postgresql.plugins.modules import postgresql_db


def _dump_file(tmp_path):
    target = tmp_path / "dump.sql.gz"
    target.write_bytes(b"compressed")
    return str(target)


def _run_compressed_restore(mocker, monkeypatch, tmp_path, password):
    monkeypatch.setenv("PGSSLMODE", "verify-full")
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name

    proc = mocker.MagicMock()
    proc.communicate.return_value = (b"", b"")
    proc.returncode = 0
    popen = mocker.patch.object(postgresql_db.subprocess, "Popen", return_value=proc)

    rc = postgresql_db.db_restore(module, _dump_file(tmp_path), db="test",
                                  user="postgres", password=password)[0]
    assert rc == 0

    # The second Popen call runs psql/pg_restore and receives the env.
    return popen.call_args_list[1][1]["env"]


def test_db_restore_compressed_keeps_environment_with_password(mocker, monkeypatch, tmp_path):
    env = _run_compressed_restore(mocker, monkeypatch, tmp_path, password="secret")
    assert env["PGPASSWORD"] == "secret"
    assert env["PGSSLMODE"] == "verify-full"


def test_db_restore_compressed_keeps_environment_without_password(mocker, monkeypatch, tmp_path):
    env = _run_compressed_restore(mocker, monkeypatch, tmp_path, password=None)
    assert "PGPASSWORD" not in env
    assert env["PGSSLMODE"] == "verify-full"


def _run_failed_compressed_restore(mocker, tmp_path, decompressor_rc, decompressor_err, restore_rc, restore_err):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name

    def popen(args, **kwargs):
        proc = mocker.MagicMock()
        if args == ["/usr/bin/zcat"]:
            kwargs["stderr"].write(decompressor_err)
            proc.returncode = decompressor_rc
        else:
            proc.communicate.return_value = (b"", restore_err)
            proc.returncode = restore_rc
        return proc

    mocker.patch.object(postgresql_db.subprocess, "Popen", side_effect=popen)

    target = _dump_file(tmp_path)
    rc, dummy, stderr, dummy = postgresql_db.db_restore(module, target, db="test")
    return rc, stderr, target


def test_db_restore_compressed_reports_restore_error_over_sigpipe(mocker, tmp_path):
    # psql exits before reading stdin, so zcat is killed by SIGPIPE (-13)
    # with an empty stderr. The psql error is the one to report.
    rc, stderr, dummy = _run_failed_compressed_restore(
        mocker, tmp_path, -13, b"", 1, b"psql: error: unrecognized option '--verbose'\n")
    assert rc == 1
    assert stderr == b"psql: error: unrecognized option '--verbose'\n"


def test_db_restore_compressed_reports_decompressor_error(mocker, tmp_path):
    # The decompressor reads stdin, so a real one can only name "stdin".
    # The error must name the dump file.
    rc, stderr, target = _run_failed_compressed_restore(
        mocker, tmp_path, 1, b"gzip: stdin: not in gzip format\n", 0, b"")
    assert rc == 1
    assert stderr == "Failed to decompress {0}: gzip: stdin: not in gzip format".format(target)


@pytest.mark.parametrize("ext, prog", [(".gz", "zcat"), (".bz2", "bzcat"), (".xz", "xzcat")])
def test_db_restore_compressed_reads_dump_from_stdin(mocker, tmp_path, ext, prog):
    # zcat on macOS looks for "<name>.Z" when given a file name, so every
    # decompressor gets the dump on stdin.
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    target = tmp_path / ("dump.sql" + ext)
    target.write_bytes(b"compressed")

    stdin_data = []

    def popen(args, **kwargs):
        if args == ["/usr/bin/" + prog]:
            stdin_data.append(kwargs["stdin"].read())
        proc = mocker.MagicMock()
        proc.communicate.return_value = (b"", b"")
        proc.returncode = 0
        return proc

    popen_mock = mocker.patch.object(postgresql_db.subprocess, "Popen", side_effect=popen)

    rc = postgresql_db.db_restore(module, str(target), db="test")[0]
    assert rc == 0
    assert popen_mock.call_args_list[0][0][0] == ["/usr/bin/" + prog]
    assert stdin_data == [b"compressed"]


@pytest.mark.parametrize("ext, prog, module_name", [
    (".gz", "zcat", "gzip"), (".bz2", "bzcat", "bz2"), (".xz", "xzcat", "lzma")])
def test_db_restore_compressed_real_decompressor(mocker, tmp_path, ext, prog, module_name):
    # Run the real decompressor, with a stub in place of psql that
    # records what it reads.
    prog_path = find_executable(prog)
    if not prog_path:
        pytest.skip("{0} is not installed".format(prog))
    compress = __import__(module_name).compress
    restored = tmp_path / "restored.sql"
    psql = tmp_path / "psql"
    psql.write_text(u"#!/bin/sh\ncat > {0}\n".format(restored))
    psql.chmod(0o755)
    paths = {prog: prog_path, "psql": str(psql)}
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: paths[name]

    target = tmp_path / ("dump.sql" + ext)
    target.write_bytes(compress(b"SELECT 1;\n"))
    rc, dummy, stderr, dummy = postgresql_db.db_restore(module, str(target))
    assert rc == 0, stderr
    assert restored.read_bytes() == b"SELECT 1;\n"

    target.write_bytes(b"not compressed")
    rc, dummy, stderr, dummy = postgresql_db.db_restore(module, str(target))
    assert rc != 0
    assert stderr.startswith("Failed to decompress {0}: ".format(target))


def test_db_restore_compressed_missing_dump(mocker, tmp_path):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    popen_mock = mocker.patch.object(postgresql_db.subprocess, "Popen")

    rc, dummy, stderr, dummy = postgresql_db.db_restore(module, str(tmp_path / "missing.sql.gz"), db="test")
    assert rc == 1
    assert "missing.sql.gz" in stderr
    assert popen_mock.call_count == 0


def test_db_restore_sql_quotes_target(mocker):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (0, "", "")

    postgresql_db.db_restore(module, "/tmp/my dump.sql", db="test")

    cmd = module.run_command.call_args[0][0]
    assert shlex.split(cmd) == ["/usr/bin/psql", "--dbname=test", "--file=/tmp/my dump.sql"]


PLAIN_DUMP_HEADER = (
    b"--\n"
    b"-- PostgreSQL database dump\n"
    b"--\n"
    b"\n"
    b"\\restrict abc123\n"
    b"\n"
    b"-- Dumped from database version 14.12\n"
    b"-- Dumped by pg_dump version 17.4 (Debian 17.4-1.pgdg120+2)\n"
    b"\n"
    b"SET statement_timeout = 0;\n"
)

PG_RESTORE_LIST = (
    ";\n"
    "; Archive created at 2026-12-13 22:43:29 UTC\n"
    ";     dbname: acme\n"
    ";     Format: CUSTOM\n"
    ";     Dumped from database version: 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)\n"
    ";     Dumped by pg_dump version: 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)\n"
    ";\n"
)


@pytest.mark.parametrize("version, expected", [
    ("17.4", (17,)),
    ("18beta1", (18,)),
    ("10.23", (10,)),
    ("9.6.24", (9, 6)),
    ("9", None),
    ("unknown", None),
])
def test_pg_major_version_from_str(version, expected):
    assert postgresql_db.pg_major_version_from_str(version) == expected


@pytest.mark.parametrize("version_num, expected", [
    (170004, (17,)),
    (100000, (10,)),
    (90624, (9, 6)),
])
def test_pg_major_version_from_num(version_num, expected):
    assert postgresql_db.pg_major_version_from_num(version_num) == expected


@pytest.mark.parametrize("ext, module_name", [
    (".sql", None), (".sql.gz", "gzip"), (".sql.bz2", "bz2"), (".sql.xz", "lzma")])
def test_get_dump_pg_dump_version_plain(mocker, tmp_path, ext, module_name):
    data = PLAIN_DUMP_HEADER
    if module_name:
        data = __import__(module_name).compress(data)
    target = tmp_path / ("dump" + ext)
    target.write_bytes(data)
    module = mocker.MagicMock()

    assert postgresql_db.get_dump_pg_dump_version(module, str(target)) == "17.4"
    assert module.run_command.call_count == 0


def test_get_dump_pg_dump_version_plain_without_header(mocker, tmp_path):
    target = tmp_path / "dump.sql"
    target.write_bytes(b"CREATE TABLE t (i int);\n")
    module = mocker.MagicMock()

    assert postgresql_db.get_dump_pg_dump_version(module, str(target)) is None


def test_get_dump_pg_dump_version_unreadable(mocker, tmp_path):
    module = mocker.MagicMock()
    assert postgresql_db.get_dump_pg_dump_version(module, str(tmp_path / "missing.sql")) is None

    target = tmp_path / "dump.sql.gz"
    target.write_bytes(b"not compressed")
    assert postgresql_db.get_dump_pg_dump_version(module, str(target)) is None


def _damage(data, start):
    """Flip every byte of data from start on, leaving the format header."""
    return data[:start] + bytes(bytearray(b ^ 0xFF for b in bytearray(data[start:])))


@pytest.mark.parametrize("ext, module_name, error_module, error_class", [
    (".sql.gz", "gzip", "zlib", "error"), (".sql.xz", "lzma", "lzma", "LZMAError")])
def test_get_dump_pg_dump_version_damaged(mocker, tmp_path, ext, module_name, error_module, error_class):
    compressor = pytest.importorskip(module_name)
    data = compressor.compress(PLAIN_DUMP_HEADER)
    # Keep the gzip header (10 bytes) or the xz stream header (12 bytes) and
    # damage one compressed block, so the error comes from decompressing.
    if module_name == "gzip":
        data = _damage(data, 10)
    else:
        data = data[:20] + _damage(data[20:21], 0) + data[21:]
    target = tmp_path / ("dump" + ext)
    target.write_bytes(data)

    # The damaged file raises an error that does not inherit OSError.
    with pytest.raises(getattr(__import__(error_module), error_class)):
        with compressor.open(str(target), "rb") as dump:
            dump.readline(4096)

    module = mocker.MagicMock()
    assert postgresql_db.get_dump_pg_dump_version(module, str(target)) is None


@pytest.mark.parametrize("ext", [".pgc", ".tar", ".dir"])
def test_get_dump_pg_dump_version_archive(mocker, ext):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (0, PG_RESTORE_LIST, "")

    target = "/backups/acme" + ext
    assert postgresql_db.get_dump_pg_dump_version(module, target) == "16.15"
    # No shell, and no connection options: pg_restore only reads the file.
    module.run_command.assert_called_once_with(["/usr/bin/pg_restore", "--list", target])


def test_get_dump_pg_dump_version_archive_unreadable(mocker):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (1, "", "pg_restore: error: unsupported version (1.16) in file header")

    assert postgresql_db.get_dump_pg_dump_version(module, "/backups/acme.pgc") is None


def test_get_restore_server_version(mocker):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (0, "170004\n", "")

    version = postgresql_db.get_restore_server_version(
        module, db="acme", user="admin", password="secret", host="db1", port=5433, sslmode="require")
    assert version == 170004
    cmd = module.run_command.call_args[0][0]
    assert cmd == ["/usr/bin/psql", "--no-psqlrc", "--no-password", "--tuples-only", "--no-align",
                   "--command=SHOW server_version_num", "--dbname=acme",
                   "--host=db1", "--port=5433", "--username=admin"]
    assert module.run_command.call_args[1]["environ_update"] == {"PGPASSWORD": "secret"}


def test_get_restore_server_version_connection_fails(mocker):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (2, "", "psql: error: connection refused")

    assert postgresql_db.get_restore_server_version(module, db="acme") is None


def _warnings(mocker, dump_version, server_version):
    module = mocker.MagicMock()
    mocker.patch.object(postgresql_db, "get_dump_pg_dump_version", return_value=dump_version)
    server = mocker.patch.object(postgresql_db, "get_restore_server_version", return_value=server_version)
    postgresql_db.warn_on_dump_version_mismatch(module, "/backups/acme.sql", db="acme", user="admin")
    return [c[0][0] for c in module.warn.call_args_list], server


def test_warn_dump_newer_than_server(mocker):
    warnings, dummy = _warnings(mocker, "17.4", 150008)
    assert len(warnings) == 1
    assert "pg_dump 17.4, which is newer than the target server (PostgreSQL 15)" in warnings[0]


def test_warn_dump_older_than_server(mocker):
    warnings, dummy = _warnings(mocker, "9.6.24", 160015)
    assert len(warnings) == 1
    assert "pg_dump 9.6.24, which is older than the target server (PostgreSQL 16)" in warnings[0]


def test_no_warning_same_major_version(mocker):
    warnings, server = _warnings(mocker, "16.2", 160015)
    assert warnings == []
    server.assert_called_once_with(mocker.ANY, db="acme", user="admin")


@pytest.mark.parametrize("dump_version, server_version", [
    (None, 160015), ("unknown", 160015), ("17.4", None)])
def test_no_warning_when_version_unknown(mocker, dump_version, server_version):
    warnings, server = _warnings(mocker, dump_version, server_version)
    assert warnings == []
    if dump_version is None:
        # The server is not asked when the dump does not tell its version.
        assert server.call_count == 0

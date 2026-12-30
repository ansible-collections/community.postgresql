# -*- coding: utf-8 -*-

# Copyright: Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import shlex
import subprocess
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


@pytest.mark.parametrize("dump_rc, compressor_rc, expected_rc", [(0, 0, 0), (0, 1, 1), (3, 0, 3), (3, 1, 3)])
def test_db_dump_compressed_return_code(mocker, tmp_path, dump_rc, compressor_rc, expected_rc):
    # Run the generated command with a real shell. The gzip stub reads the
    # whole dump before it exits, so pg_dump never gets SIGPIPE.
    stubs = {
        "pg_dump": "echo 'SELECT 1;'\nexit {0}".format(dump_rc),
        "gzip": "cat\nexit {0}".format(compressor_rc),
    }
    for name, body in stubs.items():
        stub = tmp_path / name
        stub.write_text(u"#!/bin/sh\n{0}\n".format(body))
        stub.chmod(0o755)

    module = mocker.MagicMock()
    module.tmpdir = str(tmp_path)
    module.get_bin_path.side_effect = lambda name, required=False: str(tmp_path / name) if name in stubs else None
    module.run_command.side_effect = lambda cmd, **kwargs: (subprocess.call(cmd, shell=True), "", "")

    target = tmp_path / "dump.sql.gz"
    rc = postgresql_db.db_dump(module, str(target), db="test")[0]
    assert rc == expected_rc
    if dump_rc == 0:
        # The compressor is not waited for after an error of pg_dump
        assert target.read_bytes() == b"SELECT 1;\n"


def test_db_restore_sql_quotes_target(mocker):
    module = mocker.MagicMock()
    module.get_bin_path.side_effect = lambda name, required=False: "/usr/bin/" + name
    module.run_command.return_value = (0, "", "")

    postgresql_db.db_restore(module, "/tmp/my dump.sql", db="test")

    cmd = module.run_command.call_args[0][0]
    assert shlex.split(cmd) == ["/usr/bin/psql", "--dbname=test", "--file=/tmp/my dump.sql"]

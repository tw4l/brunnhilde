import logging
import subprocess

import pytest

import brunnhilde


@pytest.mark.parametrize("source", ['D:\\', '/files with spaces/quotes" and $HOME'])
@pytest.mark.parametrize("use_hash", [False, True])
def test_siegfried_arguments_and_output(tmp_path, monkeypatch, source, use_hash):
    output = tmp_path / 'report "with spaces".csv'
    monkeypatch.setattr(brunnhilde, 'sf_file', str(output), raising=False)
    monkeypatch.setattr(brunnhilde, 'logger', logging.getLogger(__name__), raising=False)
    args = brunnhilde._make_parser().parse_args(['-z', '-t', '-v', 'source', 'dest'])
    calls = []

    def scan(command, stdout, **kwargs):
        calls.append(command)
        assert not kwargs.get('shell', False)
        stdout.write(b'filename,filesize\r\nexample,7\r\n')

    monkeypatch.setattr(subprocess, 'check_call', scan)
    brunnhilde.run_siegfried(args, source, use_hash)
    assert len(calls) == 1
    command = calls[0]
    assert command[-1] == source
    assert command[0] == 'sf'
    assert '-csv' in command and '-z' in command
    assert command[command.index('-throttle') + 1] == '10ms'
    assert command[command.index('-log') + 1] == 'p,t'
    assert ('-hash' in command) == use_hash
    assert output.read_bytes() == b'filename,filesize\r\nexample,7\r\n'


@pytest.mark.parametrize('error', [OSError('scanner missing'), subprocess.CalledProcessError(2, ['sf'])])
def test_failed_scan_stops_processing(tmp_path, monkeypatch, caplog, error):
    monkeypatch.setattr(brunnhilde, 'sf_file', str(tmp_path / 'scan.csv'), raising=False)
    monkeypatch.setattr(brunnhilde, 'logger', logging.getLogger(__name__), raising=False)
    args = brunnhilde._make_parser().parse_args(['source', 'dest'])

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(subprocess, 'check_call', fail)
    with caplog.at_level(logging.INFO), pytest.raises(SystemExit) as caught:
        brunnhilde.run_siegfried(args, 'source', True)
    assert caught.value.code == 1
    assert 'Unable to run Siegfried' in caplog.text
    assert 'scan complete' not in caplog.text


def test_real_process_receives_literal_paths(tmp_path, monkeypatch):
    import json
    import os
    import sys

    if os.name == 'nt':
        pytest.skip('POSIX executable fixture')
    executable = tmp_path / 'sf'
    executable.write_text(
        '#!' + sys.executable + '\n'
        'import json, sys\n'
        'print(json.dumps(sys.argv[1:]))\n'
    )
    executable.chmod(0o755)
    monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
    output = tmp_path / 'output "quotes".csv'
    monkeypatch.setattr(brunnhilde, 'sf_file', str(output), raising=False)
    monkeypatch.setattr(brunnhilde, 'logger', logging.getLogger(__name__), raising=False)
    args = brunnhilde._make_parser().parse_args(['source', 'dest'])
    source = 'source with spaces, "quotes", $HOME and `literal`'
    brunnhilde.run_siegfried(args, source, False)
    assert json.loads(output.read_text()) == ['-csv', source]

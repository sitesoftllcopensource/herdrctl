#!/usr/bin/env python3
"""Export validated fixed schemas only. Raw output/ownership are never exported."""
import json
import os
from pathlib import Path
import stat
import sys
import diagnostic as d


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > d.MAX_JSON:
            raise ValueError('report file')
        data = bytearray()
        while len(data) <= d.MAX_JSON:
            chunk = os.read(fd, min(8192, d.MAX_JSON + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        return d.strict_json(bytes(data))
    finally:
        os.close(fd)


def validate(value, name, expected, token=None):
    if type(value) is not dict or any(value.get(k) != v for k, v in expected.items()):
        raise ValueError('report context')
    common = {'schema', 'source', 'run_id', 'run_attempt'}
    version = 1 if name in ('launch.json', 'outer.json') else 3
    if type(value.get('schema')) is not int or value['schema'] != version:
        raise ValueError('schema')
    if name == 'launch.json':
        if (set(value) != common | {'state', 'outer_exit'}
                or value['state'] != 'INCOMPLETE' or value['outer_exit'] is not None):
            raise ValueError('launch schema')
    elif name == 'outer.json':
        if (set(value) != common | {'outer_exit'} or type(value['outer_exit']) is not int
                or not 0 <= value['outer_exit'] <= 255):
            raise ValueError('outer schema')
    else:
        ctx = d.context(value['source'], value['run_id'], value['run_attempt'], value.get('token', ''))
        baseline = d.initial(ctx)
        if set(value) != set(baseline) or (token is not None and value['token'] != token):
            raise ValueError('fields/attempt token')
        if name == 'initial.json':
            if value != baseline:
                raise ValueError('initial must remain nonpass')
        elif name == 'final.json':
            d.validate_detail(value['phases'])
            if value['native_error'] not in d.NATIVE_ERRORS:
                raise ValueError('native stderr enum')
            if value['detail_status'] == 'VALID':
                d.validate_native_error(value['phases'], value['native_error'])
                invocation = d.invocation_outcome(value['phases'])
            elif value['detail_status'] == 'NOT_RUN':
                if value['native_error'] != 'NOT_RUN':
                    raise ValueError('unstarted stderr')
                if value['phases'] != d.empty_detail():
                    raise ValueError('unstarted phases')
                invocation = 'NOT_REACHED'
            else:
                if value['native_error'] != 'UNKNOWN':
                    raise ValueError('unvalidated stderr')
                invocation = 'UNKNOWN'
            if value['sandbox_invocation'] != invocation:
                raise ValueError('invocation outcome')
            if value['detail_status'] not in ('NOT_RUN', 'VALID', 'INVALID', 'EXIT_STATUS_MISMATCH'):
                raise ValueError('detail status')
            if (value['policy'] != 'engine-default' or value['external_run_observation'] != 'REQUIRED'
                    or value['internal_result'] not in ('NONPASS', 'PASS')
                    or value['stage'] not in ('initial', 'build', 'create', 'native', 'cleanup', 'complete')
                    or value['classification'] not in ('failed', 'unknown', 'complete')
                    or any(value[k] not in ('NOT_RUN', 'PASS', 'FAIL', 'UNKNOWN')
                           for k in ('build', 'native', 'container_absence', 'command_groups'))
                    or (value['image_id'] is not None and
                        (type(value['image_id']) is not str or not d.IMAGE.fullmatch(value['image_id'])))):
                raise ValueError('final enum')
            if value['internal_result'] == 'PASS' and not (
                    value['detail_status'] == 'VALID'
                    and all(v['outcome'] == 'PASS' for v in value['phases'].values())
                    and all(value[k] == 'PASS' for k in ('build', 'native', 'container_absence', 'command_groups'))
                    and value['stage'] == 'complete' and value['classification'] == 'complete'
                    and value['image_id'] is not None):
                raise ValueError('contradictory pass')
        else:
            raise ValueError('export allowlist')
    return value


def export(root, source, run_id, attempt):
    root = Path(root)
    expected = dict(source=source, run_id=run_id, run_attempt=attempt)
    d.context(source, run_id, attempt, '0'*32)
    out = root/'native-export'
    out.mkdir(mode=0o700)
    token = None
    reports = {}
    paths = [('launch.json', root/'native-launch-reports'),
             ('outer.json', root/'native-launch-reports'),
             ('initial.json', root/'native-reports'), ('final.json', root/'native-reports')]
    for name, parent in paths:
        try:
            value = read(parent/name)
        except FileNotFoundError:
            continue  # absent evidence remains absent, never synthesized as PASS
        if name == 'final.json' and token is None:
            raise ValueError('no matching initial')
        value = validate(value, name, expected, token)
        if name == 'initial.json':
            token = value['token']
        if name == 'final.json' and value['internal_result'] == 'PASS':
            if reports.get('outer.json', {}).get('outer_exit') != 0:
                raise ValueError('no matching zero exit')
        with (out/name).open('x') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        reports[name] = value
    # Caller must still check actual terminal run identity/conclusion OUTSIDE the
    # guest. These are not external process/VM destruction observations.
    return reports


if __name__ == '__main__':
    os.umask(0o077)
    try:
        export(*sys.argv[1:])
    except Exception:
        raise SystemExit(1)  # never print untrusted report bytes/errors

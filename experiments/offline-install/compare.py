"""Exact dpkg installed-state gate; no package execution."""
import json


def compare(expected, actual, audit, exit_code):
    if exit_code != 0 or audit.strip():
        raise ValueError('install_or_audit_failed')
    wanted = {(r['package'], r['architecture']): (r['version'], r['status']) for r in expected}
    if len(wanted) != len(expected):
        raise ValueError('duplicate_expected')
    found = {}
    for line in actual.splitlines():
        fields = line.split('\t')
        if len(fields) != 4:
            raise ValueError('invalid_status')
        name, version, architecture, status = fields
        key = (name, architecture)
        if key in found or status != 'install ok installed':
            raise ValueError('duplicate_or_incomplete_status')
        found[key] = (version, status)
    if found != wanted:
        raise ValueError('installed_state_differs')
    return {'installed_packages': len(found), 'status': 'pass'}

#!/usr/bin/env python3
"""Offline manifest renderer. JSON is native Kubernetes input; no cluster client."""
import argparse
import json
from pathlib import Path
import re


def name(value):
    if len(value) > 50 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', value):
        raise argparse.ArgumentTypeError('expected a DNS label, at most 50 characters')
    return value


def worker(value):
    # This is only syntactic eligibility; human approval remains mandatory.
    if not re.fullmatch(r'ss-ryz01-n0[1-5]', value):
        raise argparse.ArgumentTypeError('expected an explicitly approved Ryzen worker ss-ryz01-n01..n05')
    return value


def image(value):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[a-f0-9]{64}', value):
        raise argparse.ArgumentTypeError('image must use an immutable sha256 digest')
    return value


def size(value):
    if not re.fullmatch(r'[1-9][0-9]*(Mi|Gi|Ti)', value):
        raise argparse.ArgumentTypeError('size must be a positive Mi/Gi/Ti quantity')
    return value


def manifests(args):
    if args.auth_mode == 'api-key' and not args.credential_secret:
        raise ValueError('api-key mode requires an explicit credential Secret reference')
    if args.auth_mode not in ('disconnected', 'api-key', 'subscription'):
        raise ValueError('unsupported auth mode')
    if args.auth_mode != 'api-key' and args.credential_secret:
        raise ValueError('only api-key mode may mount agent credentials')
    labels = {'app.kubernetes.io/name': 'herdr', 'app.kubernetes.io/instance': args.instance}
    def meta(suffix=''):
        return {'name': args.instance + suffix, 'namespace': args.namespace, 'labels': labels.copy()}
    storage = []
    for suffix, capacity in (('-workspace', args.workspace_size), ('-private', args.private_size)):
        storage.append({'apiVersion': 'v1', 'kind': 'PersistentVolumeClaim', 'metadata': meta(suffix),
                        'spec': {'accessModes': ['ReadWriteOnce'], 'volumeMode': 'Filesystem',
                                 'storageClassName': 'longhorn', 'resources': {'requests': {'storage': capacity}}}})
    volumes = [
        {'name': 'workspace', 'persistentVolumeClaim': {'claimName': args.instance + '-workspace'}},
        {'name': 'private', 'persistentVolumeClaim': {'claimName': args.instance + '-private'}},
        {'name': 'tmp', 'emptyDir': {'sizeLimit': '256Mi'}},
        {'name': 'access', 'secret': {'secretName': args.ssh_secret, 'defaultMode': 0o440,
                                    'items': [{'key': 'authorized_keys', 'path': 'authorized_keys'}]}},
        {'name': 'auth', 'configMap': {'name': args.instance + '-auth-' + args.auth_mode}}
    ]
    mounts = [{'name': n, 'mountPath': p, 'readOnly': ro} for n, p, ro in (
        ('workspace', '/workspace', False), ('private', '/private', False), ('tmp', '/tmp', False),
        ('access', '/run/access', True))]
    mounts.append({'name': 'auth', 'mountPath': '/run/auth/mode', 'subPath': 'mode', 'readOnly': True})
    if args.auth_mode == 'api-key':
        volumes.append({'name': 'credentials', 'secret': {'secretName': args.credential_secret,
                        'defaultMode': 0o440, 'items': [{'key': 'api-key', 'path': 'api-key'}]}})
        mounts.append({'name': 'credentials', 'mountPath': '/run/credentials', 'readOnly': True})
    container = {
        'name': 'herdr', 'image': args.image, 'imagePullPolicy': 'IfNotPresent',
        'ports': [{'name': 'ssh', 'containerPort': 2222}],
        'resources': {'requests': {'cpu': '500m', 'memory': '1Gi'}, 'limits': {'cpu': '2', 'memory': '4Gi'}},
        'securityContext': {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True,
                            'capabilities': {'drop': ['ALL']}},
        'volumeMounts': mounts,
        'startupProbe': {'exec': {'command': ['python3', '/opt/herdr/readiness.py']},
                         'periodSeconds': 5, 'timeoutSeconds': 6, 'failureThreshold': 24},
        'readinessProbe': {'exec': {'command': ['python3', '/opt/herdr/readiness.py']},
                           'periodSeconds': 10, 'timeoutSeconds': 6, 'failureThreshold': 3}
    }
    # No liveness probe: a transient readiness failure must not kill live agent PTYs.
    pod = {'automountServiceAccountToken': False, 'enableServiceLinks': False,
           'terminationGracePeriodSeconds': 45, 'hostNetwork': False,
           'securityContext': {'runAsNonRoot': True, 'runAsUser': 10001, 'runAsGroup': 10001,
                               'fsGroup': 10001, 'fsGroupChangePolicy': 'OnRootMismatch',
                               'seccompProfile': {'type': 'RuntimeDefault'}},
           'nodeSelector': {'kubernetes.io/arch': 'amd64', 'kubernetes.io/hostname': args.worker},
           'containers': [container], 'volumes': volumes}
    deployment = {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': meta(),
                  'spec': {'replicas': 1, 'strategy': {'type': 'Recreate'},
                           'selector': {'matchLabels': labels},
                           'template': {'metadata': {'labels': labels, 'annotations': {'herdr.dev/auth-mode': args.auth_mode}}, 'spec': pod}}}
    service = {'apiVersion': 'v1', 'kind': 'Service', 'metadata': meta(),
               'spec': {'type': 'ClusterIP', 'selector': labels,
                        'ports': [{'name': 'ssh', 'port': 2222, 'targetPort': 'ssh'}]}}
    auth = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': meta('-auth-' + args.auth_mode), 'immutable': True,
            'data': {'mode': args.auth_mode}}
    return storage, [deployment, service, auth]


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--namespace', required=True, type=name)
    p.add_argument('--instance', required=True, type=name)
    p.add_argument('--worker', required=True, type=worker, help='human-approved compute worker; no default')
    p.add_argument('--image', required=True, type=image)
    p.add_argument('--ssh-secret', required=True, type=name)
    p.add_argument('--auth-mode', choices=('disconnected', 'api-key', 'subscription'), default='disconnected')
    p.add_argument('--credential-secret', type=name, help='only with explicitly approved api-key mode')
    p.add_argument('--workspace-size', required=True, type=size)
    p.add_argument('--private-size', required=True, type=size)
    p.add_argument('--output', required=True, type=Path)
    return p


def main():
    args = parser().parse_args()
    if args.namespace in ('default', 'kube-system', 'kube-public', 'kube-node-lease'):
        raise SystemExit('use a separately approved workload namespace')
    if args.ssh_secret == args.credential_secret:
        raise SystemExit('SSH access and agent credentials must use separate references')
    try:
        storage, compute = manifests(args)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    args.output.mkdir(parents=True, exist_ok=True)
    for filename, items in (('storage.json', storage), ('compute.json', compute)):
        # Refuse accidental overwrite of earlier reviewed output.
        with (args.output / filename).open('x') as handle:
            json.dump({'apiVersion': 'v1', 'kind': 'List', 'items': items}, handle, indent=2)
            handle.write('\n')


if __name__ == '__main__':
    main()

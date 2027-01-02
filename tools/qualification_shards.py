#!/usr/bin/env python3
"""Seal and aggregate explicitly versioned qualification artifact lanes."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

from qualification_bundle import hashes, CI_PYTHON_PROFILE, CI_PYTHON_VERSION
from qualify_installed import (BATCH_FORMATS, CORE_ONLY_SECONDS, PHASE_SECONDS, QUALIFICATION_SECONDS,
                               REVIEW_SHA256, batch_count, harness_inputs, is_sha,
                               json_digest, make_schedule, shard_phase_indices,
                               validate_batch_shard_accounting, validate_journey,
                               validate_test_accounting)

PROFILES = [(system, CI_PYTHON_PROFILE) for system in ('ubuntu-24.04', 'macos-15')]
LANES = {'wheel-core': ('wheel', 'core-only'), 'sdist': ('sdist',)}
SHARDED_LANES = {
    'wheel-core-1': (('wheel', (1, 2)), ('core-only', None)),
    'wheel-core-2': (('wheel', (2, 2)),),
    'sdist-1': (('sdist', (1, 2)),),
    'sdist-2': (('sdist', (2, 2)),),
}


def lanes_for_format(format_version: int) -> dict:
    if format_version == 6:
        return {lane: tuple(mode for mode, _shard in specs) for lane, specs in SHARDED_LANES.items()}
    return LANES


def expected_batch_shard(format_version: int, lane: str, mode: str) -> tuple[int, int] | None:
    if format_version != 6:
        return None
    for spec_mode, shard in SHARDED_LANES[lane]:
        if spec_mode == mode:
            return shard
    raise ValueError('unexpected mode for sharded lane')
ARTIFACTS = {'wheel': 'dist/code_sensei-0.1.0a1-py3-none-any.whl',
             'sdist': 'dist/code_sensei-0.1.0a1.tar.gz'}
JOURNEY_FIELDS = {'kind', 'format_version', 'ok', 'state', 'qualification', 'review',
    'publication', 'python', 'platform', 'machine', 'package_version', 'attempts', 'events',
    'source_import', 'real_sandbox_claim', 'installed_behavior_tests', 'skipped_platform_cases',
    'dependencies'}
EXTRA_FIELDS = {'artifact', 'artifact_sha256', 'behavior_test_ids', 'dependency_lock_sha256',
    'editable', 'elapsed_seconds', 'environment', 'package_snapshot_sha256', 'phases',
    'qualification_inputs_sha256', 'review_wheel_sha256', 'schedule', 'total_budget_seconds'}
PARENT_FIELDS = {'identity', 'ok', 'failure', 'budget_seconds', 'elapsed_seconds',
    'direct_child_exit', 'direct_child_reaped', 'descendant_cleanup_confirmed', 'stdout',
    'stderr', 'secondary_errors', 'receipt_persisted'}


def read_json(path: Path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('missing, linked or oversized shard input')
    return json.loads(path.read_bytes())


def source_binding(root: Path) -> dict:
    def git(*argv):
        return subprocess.check_output(['git', *argv], cwd=root).decode().strip()
    commit = git('rev-parse', 'HEAD')
    if commit != os.environ['GITHUB_SHA']:
        raise ValueError('aggregate checkout differs from event commit')
    return {'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
        'event': os.environ['GITHUB_EVENT_NAME'], 'source_commit': commit,
        'source_tree': git('rev-parse', 'HEAD^{tree}'),
        'source_files': hashes(root, git('ls-files', '-z').strip('\0').split('\0'))}


def validate_producer(value: dict, binding: dict, system: str, python: str):
    expected = binding | {'format_version': 1, 'os_profile': system, 'python_profile': python,
                         'producer_job_key': f'producer / {system} / Python {python}'}
    if (not isinstance(value, dict) or set(value) != set(expected) | {'artifacts'}
            or type(value['format_version']) is not int
            or any(value[k] != v for k, v in expected.items())
            or not isinstance(value['artifacts'], dict)
            or set(value['artifacts']) != set(ARTIFACTS.values())
            or any(not is_sha(v) for v in value['artifacts'].values())):
        raise ValueError('producer source, run, attempt, profile or artifact identity mismatch')


def harness_digest(producer):
    inputs = harness_inputs(producer['source_files'].keys())
    return json_digest([{'path': path, 'sha256': producer['source_files'][path]} for path in sorted(inputs)])


def result_name(binding, system, python, lane):
    return f"qualification-{lane_name(system, python, lane)}-{binding['source_commit']}-{binding['run_attempt']}"


def seconds(value, limit):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= limit


def inventory_receipt(binding, producer, ids):
    schedule = make_schedule(ids)
    return {'kind': 'installed_inventory', 'format_version': 1, 'binding': binding,
        'producer_identity_sha256': json_digest(producer), 'test_ids': sorted(ids),
        'inventory_sha256': schedule['inventory_sha256']}


def discover_inventory(root: Path):
    """Discover tests with corresponding installed harness cases."""
    def flatten(suite):
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item.id()
    loader = unittest.TestLoader()
    suite = loader.discover(str(root / 'tests'))
    if loader.errors:
        raise ValueError('producer inventory discovery failed')
    # Source-only evaluator suites run in the producer's behavior test step.
    # The installed harness copies tests, while evaluation/ stays in the sdist.
    source_only = (
        'test_distribution.', 'test_skills.', 'test_context_benchmark.', 'test_context_components.FrozenReplayTests.',
        'test_context_qualification.', 'test_context_qualification_dependencies.', 'test_context_semantic.',
        'test_context_w3_qualification.',
    )
    ids = [identifier for identifier in flatten(suite) if not identifier.startswith(source_only)]
    make_schedule(ids)
    return sorted(ids)


def validate_receipt(value: dict, producer: dict, mode: str, *, format_version: int = 2,
                     batch_shard: tuple[int, int] | None = None):
    """Recheck closed terminal receipts, phases and the complete skip inventory."""
    expected_fields = JOURNEY_FIELDS | EXTRA_FIELDS | (
        {'batch_shard', 'installed_payload_sha256'} if format_version == 6 else set()
    )
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise ValueError('invalid closed installed receipt')
    core = mode == 'core-only'
    artifact = 'wheel' if core else mode
    system = {'ubuntu-24.04': 'Linux', 'macos-15': 'Darwin'}[producer['os_profile']]
    phase_count = batch_count(format_version)
    if format_version == 6:
        shard_value = value['batch_shard']
        if batch_shard is None:
            if shard_value is not None:
                raise ValueError('installed receipt batch shard mismatch')
        elif (not isinstance(shard_value, dict)
              or set(shard_value) != {'index', 'total'}
              or type(shard_value['index']) is not int
              or type(shard_value['total']) is not int
              or (shard_value['index'], shard_value['total']) != batch_shard):
            raise ValueError('installed receipt batch shard mismatch')
    elif batch_shard is not None:
        raise ValueError('batch shard requires qualification format 6')
    expected_budget = CORE_ONLY_SECONDS if (core and format_version == 6) else QUALIFICATION_SECONDS
    fixed = {'format_version': format_version, 'artifact': artifact,
        'artifact_sha256': producer['artifacts'][ARTIFACTS[artifact]],
        'dependency_lock_sha256': producer['source_files']['requirements-dev.lock'],
        'review_wheel_sha256': None if core else REVIEW_SHA256,
        'environment': 'fresh-venv-external-cwd', 'editable': False, 'source_import': False,
        'total_budget_seconds': expected_budget, 'platform': system, 'ok': True}
    if any(type(value[k]) is not type(v) or value[k] != v for k, v in fixed.items()):
        raise ValueError('installed receipt identity or limits mismatch')
    if (not value['python'].startswith(producer['python_profile'] + '.')
            or (producer['python_profile'] == CI_PYTHON_PROFILE and value['python'] != CI_PYTHON_VERSION)
            or not seconds(value['elapsed_seconds'], expected_budget)
            or value['qualification_inputs_sha256'] != harness_digest(producer)
            or not is_sha(value['package_snapshot_sha256'])
            or (format_version == 6 and not is_sha(value['installed_payload_sha256']))):
        raise ValueError('invalid installed environment or elapsed budget')
    journey = {k: value[k] for k in JOURNEY_FIELDS}
    journey.update(format_version=1, installed_behavior_tests=0, skipped_platform_cases=[])
    validate_journey(journey, core_only=core)
    ids, schedule = value['behavior_test_ids'], value['schedule']
    selected_indices = shard_phase_indices(phase_count, batch_shard)
    if core:
        if ids != [] or schedule is not None or value['installed_behavior_tests'] != 0 or value['skipped_platform_cases'] != []:
            raise ValueError('core-only lane cannot substitute behavior coverage')
    else:
        if (not isinstance(schedule, dict)
                or not isinstance(schedule.get('batches'), list)
                or any(not isinstance(b, list) for b in schedule['batches'])
                or type(schedule.get('format_version')) is not int):
            raise ValueError('behavior inventory differs from the declared schedule format')
        full_ids = sorted(sum(schedule['batches'], []))
        if schedule != make_schedule(full_ids, format_version=format_version):
            raise ValueError('behavior inventory differs from the declared schedule format')
        expected_ids = sorted(sum((schedule['batches'][idx] for idx in selected_indices), []))
        if not isinstance(ids, list) or ids != expected_ids:
            raise ValueError('behavior inventory differs from the declared schedule format')
        skips = value['skipped_platform_cases']
        if not isinstance(skips, list) or any(not isinstance(r, dict) or set(r) != {'test', 'reason', 'required_platform'} for r in skips):
            raise ValueError('invalid skip inventory')
        skipped = {r['test'] for r in skips}
        if len(skipped) != len(skips):
            raise ValueError('duplicate skip record in receipt')
        if not skipped.issubset(set(expected_ids)):
            raise ValueError('skip outside selected shard batches')
        if batch_shard is None:
            results = [{'test_ids': batch, 'outcomes': {i: 'skipped' if i in skipped else 'passed' for i in batch},
                        'skipped_platform_cases': [r for r in skips if r['test'] in batch]}
                       for batch in schedule['batches']]
            count, validated_skips = validate_test_accounting(schedule, results, system.lower())
        else:
            results = [{'test_ids': schedule['batches'][idx],
                        'outcomes': {i: 'skipped' if i in skipped else 'passed' for i in schedule['batches'][idx]},
                        'skipped_platform_cases': [r for r in skips if r['test'] in schedule['batches'][idx]]}
                       for idx in selected_indices]
            count, validated_skips = validate_batch_shard_accounting(schedule, selected_indices, results, system.lower())
        if sorted(skips, key=lambda r: r['test']) != sorted(validated_skips, key=lambda r: r['test']):
            raise ValueError('skip inventory differs from validated shard skips')
        if type(value['installed_behavior_tests']) is not int or value['installed_behavior_tests'] != count:
            raise ValueError('behavior count differs from exact test accounting')
    phases = ['sample'] if core else ['inventory', 'sample', *(f'tests-{i}' for i in selected_indices)]
    if not isinstance(value['phases'], list) or len(value['phases']) != len(phases):
        raise ValueError('missing or duplicate terminal phases')
    for phase, receipt in zip(phases, value['phases']):
        identity = {'phase': phase, 'artifact_sha256': fixed['artifact_sha256'],
            'harness_sha256': value['qualification_inputs_sha256'],
            'lock_sha256': fixed['dependency_lock_sha256'],
            'schedule_sha256': None if core or phase == 'inventory' else json_digest(schedule)}
        limit = 60 if phase == 'inventory' else PHASE_SECONDS
        if (not isinstance(receipt, dict) or set(receipt) != PARENT_FIELDS
                or receipt['identity'] != identity or receipt['ok'] is not True
                or receipt['failure'] is not None or type(receipt['direct_child_exit']) is not int
                or receipt['direct_child_exit'] != 0 or receipt['direct_child_reaped'] is not True
                or receipt['descendant_cleanup_confirmed'] is not False
                or receipt['receipt_persisted'] is not True or receipt['secondary_errors'] != []
                or not seconds(receipt['budget_seconds'], limit) or receipt['budget_seconds'] <= 0
                or not seconds(receipt['elapsed_seconds'], receipt['budget_seconds'])):
            raise ValueError('invalid, failed or mismatched terminal phase')
        for stream in ('stdout', 'stderr'):
            observed = receipt[stream]
            if (not isinstance(observed, dict) or set(observed) != {'file', 'bytes', 'truncated', 'sha256'}
                    or observed['file'] != f'diagnostics/{phase}.{stream}'
                    or type(observed['bytes']) is not int or not 0 <= observed['bytes'] <= 4 * 1024 * 1024
                    or observed['truncated'] is not False or not is_sha(observed['sha256'])):
                raise ValueError('invalid or truncated phase stream')


def lane_name(system, python, lane):
    return f'{system}-py{python}-{lane}'


def validate_lane(directory: Path, binding: dict, system: str, python: str, lane: str, *, seal=False,
                  format_version: int = 2):
    batch_count(format_version)
    lane_map = lanes_for_format(format_version)
    if lane not in lane_map:
        raise ValueError('unknown lane for qualification format')
    producer_path = directory / 'producer-identity.json'
    producer = read_json(producer_path)
    validate_producer(producer, binding, system, python)
    canonical = read_json(directory / 'installed-inventory.json')
    if (not isinstance(canonical, dict) or 'test_ids' not in canonical
            or json_digest(canonical) != json_digest(inventory_receipt(binding, producer, canonical['test_ids']))):
        raise ValueError('producer inventory identity mismatch')
    files = ['producer-identity.json', 'installed-inventory.json', *(f'installed-{mode}.json' for mode in lane_map[lane])]
    receipts = {mode: read_json(directory / f'installed-{mode}.json') for mode in lane_map[lane]}
    for mode, value in receipts.items():
        validate_receipt(value, producer, mode, format_version=format_version,
                         batch_shard=expected_batch_shard(format_version, lane, mode))
        if mode != 'core-only' and sorted(sum(value['schedule']['batches'], [])) != canonical['test_ids']:
            raise ValueError('installed behavior differs from independent producer inventory')
    # All modes in this lane use the same immutable source harness and lock.
    if len({r['qualification_inputs_sha256'] for r in receipts.values()}) != 1:
        raise ValueError('lane harness identities differ')
    expected = {'kind': 'qualification_shard', 'format_version': 1, 'lane': lane,
        'os_profile': system, 'python_profile': python, 'binding': binding,
        'files': hashes(directory, files), 'producer_identity_sha256': json_digest(producer)}
    if format_version in (3, 4, 5, 6):
        expected.update(format_version=2, qualification_format_version=format_version)
    path = directory / 'shard.json'
    if seal:
        with path.open('x', encoding='utf-8') as output:
            json.dump(expected, output, sort_keys=True)
            output.write('\n')
    elif json_digest(read_json(path)) != json_digest(expected):
        raise ValueError('missing, stale or mismatched shard envelope')
    return producer, receipts


def aggregate(root: Path, binding: dict, profiles=PROFILES, *, format_version: int = 2):
    batch_count(format_version)
    lane_map = lanes_for_format(format_version)
    expected = {result_name(binding, system, python, lane) for system, python in profiles for lane in lane_map}
    if root.is_symlink() or not root.is_dir() or {p.name for p in root.iterdir()} != expected:
        raise ValueError('missing, duplicate or extra shard results')
    summaries = []
    for system, python in profiles:
        lanes = {}
        sharded_artifacts = {'wheel': [], 'sdist': []}
        producers = []
        for lane in lane_map:
            directory = root / result_name(binding, system, python, lane)
            if directory.is_symlink() or not directory.is_dir():
                raise ValueError('invalid shard result directory')
            allowed = {'shard.json', 'producer-identity.json', 'installed-inventory.json', *(f'installed-{m}.json' for m in lane_map[lane])}
            if {p.name for p in directory.iterdir()} != allowed:
                raise ValueError('extra or missing lane files')
            producer, receipts = validate_lane(directory, binding, system, python, lane,
                                               format_version=format_version)
            producers.append(producer)
            if format_version == 6:
                for mode, receipt in receipts.items():
                    if mode in sharded_artifacts:
                        sharded_artifacts[mode].append((expected_batch_shard(format_version, lane, mode), receipt))
                    else:
                        lanes[mode] = receipt
            else:
                lanes.update(receipts)
        if any(p != producers[0] for p in producers[1:]):
            raise ValueError('shards used different producer artifacts')
        if format_version == 6:
            system_name = {'ubuntu-24.04': 'linux', 'macos-15': 'darwin'}[system]
            elapsed = {'core-only': lanes['core-only']['elapsed_seconds']}
            merged = {}
            for mode in ('wheel', 'sdist'):
                parts = sharded_artifacts[mode]
                if len(parts) != 2:
                    raise ValueError('missing shard for artifact')
                first_receipt = parts[0][1]
                for field in ('schedule', 'qualification_inputs_sha256',
                              'dependency_lock_sha256', 'installed_payload_sha256'):
                    if any(r[field] != first_receipt[field] for _s, r in parts[1:]):
                        raise ValueError('artifact shards disagree on schedule, harness or installed payload')
                schedule = first_receipt['schedule']
                full_ids = sorted(sum(schedule['batches'], []))
                seen_behavior_ids: list[str] = []
                phase_map = {}
                skipped_all = []
                for shard_spec, receipt in parts:
                    for idx in shard_phase_indices(batch_count(format_version), shard_spec):
                        pname = f'tests-{idx}'
                        if pname in phase_map:
                            raise ValueError('duplicate batch across shards')
                        phase_map[pname] = idx
                    seen_behavior_ids.extend(receipt['behavior_test_ids'])
                    skipped_all.extend(receipt['skipped_platform_cases'])
                if len(seen_behavior_ids) != len(set(seen_behavior_ids)) or sorted(seen_behavior_ids) != full_ids:
                    raise ValueError('shard behavior_test_ids do not partition schedule inventory')
                if set(phase_map.values()) != set(range(batch_count(format_version))):
                    raise ValueError('shards do not cover every batch')
                skipped_ids = {r['test'] for r in skipped_all}
                if len(skipped_ids) != len(skipped_all):
                    raise ValueError('duplicate skip across shards')
                full_results = [
                    {'test_ids': batch,
                     'outcomes': {i: 'skipped' if i in skipped_ids else 'passed' for i in batch},
                     'skipped_platform_cases': [r for r in skipped_all if r['test'] in batch]}
                    for batch in schedule['batches']
                ]
                count, canonical_skips = validate_test_accounting(schedule, full_results, system_name)
                if sum(r['installed_behavior_tests'] for _s, r in parts) != count:
                    raise ValueError('merged shard pass count mismatch')
                merged[mode] = dict(first_receipt, behavior_test_ids=full_ids,
                                    skipped_platform_cases=canonical_skips, installed_behavior_tests=count)
                elapsed[mode] = max(r['elapsed_seconds'] for _s, r in parts)
            wheel, sdist = merged['wheel'], merged['sdist']
            for field in ('schedule', 'behavior_test_ids', 'skipped_platform_cases', 'installed_behavior_tests',
                          'qualification_inputs_sha256', 'dependency_lock_sha256'):
                if wheel[field] != sdist[field]:
                    raise ValueError('wheel and sdist coverage or harness mismatch')
            summaries.append({'os_profile': system, 'python_profile': python,
                'inventory_sha256': wheel['schedule']['inventory_sha256'],
                'tests_per_artifact': len(wheel['behavior_test_ids']),
                'passed_per_artifact': wheel['installed_behavior_tests'],
                'skips_per_artifact': len(wheel['skipped_platform_cases']),
                'qualification_seconds': elapsed})
        else:
            wheel, sdist = lanes['wheel'], lanes['sdist']
            for field in ('schedule', 'behavior_test_ids', 'skipped_platform_cases', 'installed_behavior_tests',
                          'qualification_inputs_sha256', 'dependency_lock_sha256'):
                if wheel[field] != sdist[field]:
                    raise ValueError('wheel and sdist coverage or harness mismatch')
            summaries.append({'os_profile': system, 'python_profile': python,
                'inventory_sha256': wheel['schedule']['inventory_sha256'],
                'tests_per_artifact': len(wheel['behavior_test_ids']),
                'passed_per_artifact': wheel['installed_behavior_tests'],
                'skips_per_artifact': len(wheel['skipped_platform_cases']),
                'qualification_seconds': {m: r['elapsed_seconds'] for m, r in lanes.items()}})
    result = {'kind': 'qualification_aggregate', 'format_version': 1, 'ok': True,
              'binding': binding, 'shards': len(expected), 'profiles': summaries}
    if format_version in (3, 4, 5, 6):
        result.update(format_version=2, qualification_format_version=format_version)
    return result


def _run_test_file(directory: Path, filename: str) -> tuple[str, int, float, int, str]:
    """Run one top-level test module via standard ``unittest discover`` into a temp file.

    Writing combined output to a regular temporary file (never ``subprocess.PIPE``)
    prevents detached child processes that inherit stdout/stderr from stalling exit.
    """
    started = time.monotonic()
    argv = [sys.executable, '-m', 'unittest', 'discover', '-s', str(directory), '-p', filename, '-v']
    with tempfile.TemporaryFile(mode='w+b') as log:
        proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT)
        code = proc.wait()
        log.seek(0)
        output = log.read().decode('utf-8', errors='replace')
    elapsed = time.monotonic() - started
    counts = re.findall(r'^Ran (\d+) tests? in ', output, flags=re.MULTILINE)
    test_count = int(counts[-1]) if counts else 0
    if code == 5 and counts and test_count == 0 and 'NO TESTS RAN' in output and 'FAILED' not in output:
        # Python 3.12+ exits 5 for alias modules (e.g. test_steps.py) that return an empty suite during discover.
        code = 0
    elif code == 0 and not counts:
        code = 1
        output += f'\n[ERROR] missing unittest summary count for {filename}\n'
    return filename, code, elapsed, test_count, output


def run_producer_tests(directory: Path, *, workers: int = 3) -> dict:
    """Run flat top-level ``test*.py`` files concurrently across isolated subprocesses."""
    resolved = directory.resolve()
    if not resolved.is_dir():
        raise ValueError(f'test directory does not exist: {directory}')
    if (resolved / '__init__.py').is_file() or any(p.is_file() for p in resolved.rglob('__init__.py')):
        started = time.monotonic()
        completed = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(directory), '-v'])
        return {
            'kind': 'parallel_producer_run',
            'mode': 'serial-package-fallback',
            'ok': completed.returncode == 0,
            'workers': 1,
            'files': 0,
            'tests': None,
            'elapsed_seconds': round(time.monotonic() - started, 3),
            'failures': [] if completed.returncode == 0 else [{'file': '<discover>', 'returncode': completed.returncode}],
            'slowest': [],
        }
    files = sorted(
        (p.name for p in resolved.glob('test*.py') if p.is_file()),
        key=lambda name: (-(resolved / name).stat().st_size, name),
    )
    if not files:
        raise ValueError(f'no test*.py files found in {directory}')
    pool_size = max(1, workers)
    started = time.monotonic()
    results: list[tuple[str, int, float, int, str]] = []
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = [pool.submit(_run_test_file, directory, name) for name in files]
        for future in as_completed(futures):
            row = future.result()
            filename, code, elapsed, count, output = row
            results.append(row)
            status = 'ok' if code == 0 else f'FAIL(exit={code})'
            print(f'[{status}] {filename} ({count} tests, {elapsed:.1f}s)', flush=True)
            if code != 0:
                print(output, flush=True)
    executed = {row[0] for row in results}
    if executed != set(files):
        raise ValueError('executed test file set differs from discovered files')
    failures = sorted((row[0], row[1], row[2]) for row in results if row[1] != 0)
    total_tests = sum(row[3] for row in results)
    total_elapsed = time.monotonic() - started
    failure_records = [{'file': f, 'returncode': c, 'elapsed_seconds': round(e, 3)} for f, c, e in failures]
    if total_tests == 0 and not failure_records:
        failure_records.append({'file': '<discover>', 'returncode': 5, 'elapsed_seconds': round(total_elapsed, 3)})
    summary = {
        'kind': 'parallel_producer_run',
        'mode': 'parallel-files',
        'ok': not failure_records and total_tests > 0,
        'workers': pool_size,
        'files': len(files),
        'tests': total_tests,
        'elapsed_seconds': round(total_elapsed, 3),
        'failures': failure_records,
        'slowest': [
            {'file': row[0], 'tests': row[3], 'elapsed_seconds': round(row[2], 3)}
            for row in sorted(results, key=lambda r: -r[2])[:10]
        ],
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('inventory', 'seal', 'aggregate', 'run-tests'))
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--os-profile', choices=sorted({s for s, _ in PROFILES}))
    parser.add_argument('--python-profile', choices=sorted({p for _, p in PROFILES}))
    parser.add_argument('--portable-receipt', type=Path)
    parser.add_argument('--lane', choices=sorted(set(LANES) | set(SHARDED_LANES)))
    parser.add_argument('--format-version', type=int, choices=tuple(BATCH_FORMATS), default=2,
                        help='Explicit qualification format expected by seal/aggregate')
    parser.add_argument('--workers', type=int, default=3, help='Concurrent test file workers for run-tests')
    args = parser.parse_args()
    if args.operation == 'run-tests':
        summary = run_producer_tests(args.directory, workers=args.workers)
        raise SystemExit(0 if summary['ok'] else 1)
    binding = source_binding(Path(__file__).resolve().parents[1])
    if args.operation == 'inventory':
        if not all((args.os_profile, args.python_profile)) or args.lane:
            parser.error('inventory requires profile arguments')
        producer = read_json(args.directory / 'producer-identity.json')
        validate_producer(producer, binding, args.os_profile, args.python_profile)
        result = inventory_receipt(binding, producer, discover_inventory(Path(__file__).resolve().parents[1]))
    elif args.operation == 'seal':
        if not all((args.os_profile, args.python_profile, args.lane)):
            parser.error('seal requires profile and lane')
        validate_lane(args.directory, binding, args.os_profile, args.python_profile, args.lane,
                      seal=True, format_version=args.format_version)
        result = {'kind': 'qualification_shard_sealed', 'ok': True}
    else:
        if args.lane or bool(args.os_profile) != bool(args.python_profile):
            parser.error('aggregate requires either both profile arguments or neither')
        profiles = [(args.os_profile, args.python_profile)] if args.os_profile else PROFILES
        result = aggregate(args.directory, binding, profiles, format_version=args.format_version)
        if not args.os_profile:
            if args.portable_receipt is None:
                parser.error('full qualification requires the Windows portable receipt')
            from qualify_portable import validate_receipt, verify_artifacts
            portable_directory = args.portable_receipt.parent
            if (portable_directory.is_symlink() or
                    {p.name for p in portable_directory.iterdir()} != {'windows-portable.json', 'dist', 'portable-rebuilt'}):
                raise ValueError('Windows result file inventory incomplete or unexpected')
            value = read_json(args.portable_receipt)
            result['windows_portable'] = validate_receipt(value, binding)
            result['windows_portable'].update(verify_artifacts(value, portable_directory, Path(__file__).resolve().parents[1]))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

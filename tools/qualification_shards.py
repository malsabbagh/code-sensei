#!/usr/bin/env python3
"""Seal and aggregate explicitly versioned qualification artifact lanes."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from qualification_bundle import hashes, CI_PYTHON_PROFILE, CI_PYTHON_VERSION
from qualify_installed import (BATCH_FORMATS, CORE_ONLY_SECONDS, PHASE_SECONDS, QUALIFICATION_SECONDS,
                               REVIEW_SHA256, batch_count, format6_max_workers, harness_inputs, is_sha,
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
    )
    ids = [identifier for identifier in flatten(suite) if not identifier.startswith(source_only)]
    make_schedule(ids)
    return sorted(ids)


def validate_receipt(value: dict, producer: dict, mode: str, *, format_version: int = 2,
                     batch_shard: tuple[int, int] | None = None):
    """Recheck closed terminal receipts, phases and the complete skip inventory."""
    expected_fields = JOURNEY_FIELDS | EXTRA_FIELDS | ({'batch_shard'} if format_version == 6 else set())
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
            or not is_sha(value['package_snapshot_sha256'])):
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
        if batch_shard is None:
            results = [{'test_ids': batch, 'outcomes': {i: 'skipped' if i in skipped else 'passed' for i in batch},
                        'skipped_platform_cases': [r for r in skips if r['test'] in batch]}
                       for batch in schedule['batches']]
            count, _ = validate_test_accounting(schedule, results, system.lower())
        else:
            selected_set = set(sum((schedule['batches'][idx] for idx in selected_indices), []))
            if not skipped.issubset(selected_set):
                raise ValueError('skip outside selected shard batches')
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
                              'dependency_lock_sha256', 'package_snapshot_sha256'):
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


def _discover_work_units(directory: Path, pattern: str = 'test*.py') -> list[tuple[str, list[str], str]]:
    """Discover test work units, exact IDs, and safe worker load mode.

    Ordinary modules use ``direct`` loading so each worker avoids repeating full
    discovery. Custom ``unittest.TestSuite`` subclasses returned by ``load_tests``
    hooks stay atomic and use ``discover`` (or ``serial`` when overlapping).
    """
    def flatten(suite):
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item

    def defining_module(item, identifier: str) -> str:
        module = type(item).__module__
        if not module or module == 'builtins':
            module = '.'.join(identifier.split('.')[:-2]) or identifier.split('.')[0]
        return module

    loader = unittest.TestLoader()
    suite = loader.discover(str(directory), pattern=pattern)
    if loader.errors:
        raise ValueError('test discovery failed:\n' + '\n'.join(loader.errors))
    plain_by_module: dict[str, list[str]] = {}
    custom_groups: list[tuple[list[str], set[str]]] = []
    seen_ids: set[str] = set()
    force_serial = False

    def record_leaf(item) -> tuple[str, str]:
        identifier = item.id()
        if '._FailedTest.' in identifier:
            raise ValueError(f'failed test discovery for {identifier}')
        if identifier in seen_ids:
            raise ValueError(f'duplicate test id discovered: {identifier}')
        seen_ids.add(identifier)
        return identifier, defining_module(item, identifier)

    def walk(node):
        nonlocal force_serial
        if isinstance(node, unittest.TestSuite) and type(node) is not unittest.TestSuite:
            leaves = list(flatten(node))
            if not leaves:
                force_serial = True
                return
            leaf_ids: list[str] = []
            leaf_mods: set[str] = set()
            for leaf in leaves:
                identifier, module = record_leaf(leaf)
                leaf_ids.append(identifier)
                leaf_mods.add(module)
            custom_groups.append((leaf_ids, leaf_mods))
            return
        if isinstance(node, unittest.TestSuite):
            for child in node:
                walk(child)
            return
        identifier, module = record_leaf(node)
        plain_by_module.setdefault(module, []).append(identifier)

    walk(suite)
    if not seen_ids:
        raise ValueError(f'no test modules discovered in {directory} with pattern {pattern}')
    overlap = force_serial
    used_modules = set(plain_by_module)
    for _leaf_ids, leaf_mods in custom_groups:
        if leaf_mods & used_modules:
            overlap = True
            break
        used_modules.update(leaf_mods)
    if overlap:
        return [('<serial>', sorted(seen_ids), 'serial')]
    groups: list[tuple[str, list[str]]] = [
        (module, sorted(ids)) for module, ids in plain_by_module.items()
    ]
    for leaf_ids, leaf_mods in custom_groups:
        label = next(iter(leaf_mods)) if len(leaf_mods) == 1 else '+'.join(sorted(leaf_mods))
        groups.append((label, sorted(leaf_ids)))
    pkg_hooks = {
        name for name, mod in list(sys.modules.items())
        if mod is not None and hasattr(mod, '__path__') and getattr(mod, 'load_tests', None) is not None
    }

    def has_pkg_hook(label: str) -> bool:
        parts = label.split('.')
        return any('.'.join(parts[:idx]) in pkg_hooks for idx in range(1, len(parts)))

    work_units: list[tuple[str, list[str], str]] = []
    for label, ids in sorted(groups, key=lambda item: (-len(item[1]), item[0])):
        mode = 'discover'
        if '+' not in label and label not in pkg_hooks and not has_pkg_hook(label):
            mod = sys.modules.get(label)
            if mod is not None:
                check_loader = unittest.TestLoader()
                loaded = check_loader.loadTestsFromModule(mod, pattern=pattern)
                if not check_loader.errors and sorted(leaf.id() for leaf in flatten(loaded)) == ids:
                    mode = 'direct'
        work_units.append((label, ids, mode))
    return work_units


def discover_modules(directory: Path, pattern: str = 'test*.py') -> list[tuple[str, list[str]]]:
    """Discover test modules and exact test IDs matching ``unittest discover``."""
    return [(module, ids) for module, ids, _mode in _discover_work_units(directory, pattern=pattern)]


def _run_module(
    directory: Path,
    module: str,
    expected_ids: list[str],
    *,
    pattern: str = 'test*.py',
    mode: str = 'discover',
) -> tuple[str, int, float, str, list[str], bool]:
    started = time.monotonic()
    runner_code = (
        "import importlib, json, sys, unittest\n"
        "root, pattern, mode, module_name, targets = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]\n"
        "module_tests = {}\n"
        "class_tests = {}\n"
        "class RecordingResult(unittest.TextTestResult):\n"
        "    def __init__(self, *args, **kwargs):\n"
        "        super().__init__(*args, **kwargs)\n"
        "        self.executed_ids = []\n"
        "        self.fixture_skipped_ids = []\n"
        "        self._started = set()\n"
        "    def startTest(self, test):\n"
        "        tid = test.id()\n"
        "        self._started.add(tid)\n"
        "        self.executed_ids.append(tid)\n"
        "        super().startTest(test)\n"
        "    def addSkip(self, test, reason):\n"
        "        tid = test.id()\n"
        "        if tid.startswith('setUpModule (') and tid.endswith(')'):\n"
        "            affected = module_tests.get(tid[len('setUpModule ('):-1], ())\n"
        "            for candidate in affected:\n"
        "                if candidate not in self._started and candidate not in self.fixture_skipped_ids:\n"
        "                    self.fixture_skipped_ids.append(candidate)\n"
        "        elif tid.startswith('setUpClass (') and tid.endswith(')'):\n"
        "            affected = class_tests.get(tid[len('setUpClass ('):-1], ())\n"
        "            for candidate in affected:\n"
        "                if candidate not in self._started and candidate not in self.fixture_skipped_ids:\n"
        "                    self.fixture_skipped_ids.append(candidate)\n"
        "        elif tid not in self._started and tid not in self.fixture_skipped_ids:\n"
        "            self.fixture_skipped_ids.append(tid)\n"
        "        super().addSkip(test, reason)\n"
        "def flatten(suite):\n"
        "    for item in suite:\n"
        "        if isinstance(item, unittest.TestSuite):\n"
        "            yield from flatten(item)\n"
        "        else:\n"
        "            yield item\n"
        "target_set = set(targets)\n"
        "seen_ids = set()\n"
        "duplicates = []\n"
        "partial_custom = []\n"
        "def prune(suite):\n"
        "    kept = []\n"
        "    for item in suite:\n"
        "        if isinstance(item, unittest.TestSuite) and type(item) is not unittest.TestSuite:\n"
        "            leaf_ids = []\n"
        "            for leaf in flatten(item):\n"
        "                tid = leaf.id()\n"
        "                if tid in seen_ids:\n"
        "                    duplicates.append(tid)\n"
        "                else:\n"
        "                    seen_ids.add(tid)\n"
        "                leaf_ids.append(tid)\n"
        "            if leaf_ids and all(tid in target_set for tid in leaf_ids):\n"
        "                kept.append(item)\n"
        "            elif any(tid in target_set for tid in leaf_ids):\n"
        "                partial_custom.append(type(item).__name__)\n"
        "        elif isinstance(item, unittest.TestSuite):\n"
        "            if prune(item):\n"
        "                kept.append(item)\n"
        "        else:\n"
        "            tid = item.id()\n"
        "            if tid in seen_ids:\n"
        "                duplicates.append(tid)\n"
        "                continue\n"
        "            seen_ids.add(tid)\n"
        "            if tid in target_set:\n"
        "                kept.append(item)\n"
        "    suite._tests = kept\n"
        "    return bool(kept)\n"
        "loader = unittest.TestLoader()\n"
        "if mode == 'direct':\n"
        "    if root not in sys.path:\n"
        "        sys.path.insert(0, root)\n"
        "    try:\n"
        "        mod = importlib.import_module(module_name)\n"
        "        discovered = loader.loadTestsFromModule(mod, pattern=pattern)\n"
        "    except Exception:\n"
        "        import traceback\n"
        "        traceback.print_exc(file=sys.stderr)\n"
        "        print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "        raise SystemExit(2)\n"
        "else:\n"
        "    discovered = loader.discover(root, pattern=pattern)\n"
        "if loader.errors:\n"
        "    sys.stderr.write('\\n'.join(loader.errors) + '\\n')\n"
        "    print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "    raise SystemExit(2)\n"
        "if mode in ('direct', 'serial'):\n"
        "    for leaf in flatten(discovered):\n"
        "        tid = leaf.id()\n"
        "        if tid in seen_ids:\n"
        "            duplicates.append(tid)\n"
        "        else:\n"
        "            seen_ids.add(tid)\n"
        "else:\n"
        "    prune(discovered)\n"
        "if partial_custom:\n"
        "    sys.stderr.write(f'Custom TestSuite partially matched target ids: {partial_custom}\\n')\n"
        "    print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "    raise SystemExit(2)\n"
        "if duplicates:\n"
        "    sys.stderr.write(f'Duplicate discovered test id: {duplicates[0]}\\n')\n"
        "    print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "    raise SystemExit(2)\n"
        "if mode == 'direct' and seen_ids != target_set:\n"
        "    missing = sorted(target_set - seen_ids)\n"
        "    extra = sorted(seen_ids - target_set)\n"
        "    sys.stderr.write(f'Direct load test mismatch: missing={missing} extra={extra}\\n')\n"
        "    print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "    raise SystemExit(2)\n"
        "missing = [tid for tid in targets if tid not in seen_ids]\n"
        "if missing:\n"
        "    sys.stderr.write(f'Missing discovered tests: {missing}\\n')\n"
        "    print(json.dumps({'ok': False, 'executed_ids': [], 'fixture_skipped_ids': []}))\n"
        "    raise SystemExit(2)\n"
        "for leaf in flatten(discovered):\n"
        "    tid = leaf.id()\n"
        "    if tid in target_set:\n"
        "        cls = type(leaf)\n"
        "        module_tests.setdefault(cls.__module__, []).append(tid)\n"
        "        class_tests.setdefault(f'{cls.__module__}.{cls.__qualname__}', []).append(tid)\n"
        "result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=RecordingResult).run(discovered)\n"
        "print(json.dumps({'ok': result.wasSuccessful(), 'executed_ids': result.executed_ids, "
        "'fixture_skipped_ids': result.fixture_skipped_ids}))\n"
        "raise SystemExit(0 if result.wasSuccessful() else 1)\n"
    )
    cmd = [sys.executable, '-c', runner_code, str(directory.resolve()), pattern, mode, module, *expected_ids]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    elapsed = time.monotonic() - started
    executed_ids: list[str] = []
    fixture_skipped_ids: list[str] = []
    payload_ok = False
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if lines:
        try:
            payload = json.loads(lines[-1])
            if (isinstance(payload, dict)
                    and isinstance(payload.get('executed_ids'), list)
                    and isinstance(payload.get('fixture_skipped_ids'), list)):
                executed_ids = payload['executed_ids']
                fixture_skipped_ids = payload['fixture_skipped_ids']
                payload_ok = payload.get('ok') is True
        except json.JSONDecodeError:
            payload_ok = False
    accounted_ids = executed_ids + fixture_skipped_ids
    exact_match = (
        len(accounted_ids) == len(expected_ids)
        and sorted(accounted_ids) == sorted(expected_ids)
        and not (set(executed_ids) & set(fixture_skipped_ids))
        and all('._FailedTest.' not in tid for tid in accounted_ids)
    )
    ok = proc.returncode == 0 and payload_ok and exact_match
    combined = proc.stderr + (
        ''
        if exact_match
        else f'\n[ERROR] accounted test IDs mismatch for {module}: '
             f'executed={len(executed_ids)} fixture_skipped={len(fixture_skipped_ids)} '
             f'expected={len(expected_ids)}\n'
    )
    code = 0 if ok else (proc.returncode if proc.returncode != 0 else 1)
    return module, code, elapsed, combined, accounted_ids, exact_match


def run_tests(directory: Path, *, pattern: str = 'test*.py', workers: int | None = None) -> dict:
    """Run discovered unittest modules concurrently in isolated subprocesses."""
    modules = _discover_work_units(directory, pattern=pattern)
    pool_size = format6_max_workers() if workers is None else max(1, workers)
    started = time.monotonic()
    results: list[tuple[str, int, float, str, list[str], bool]] = []
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = {
            pool.submit(_run_module, directory, module, expected_ids, pattern=pattern, mode=mode): (module, expected_ids)
            for module, expected_ids, mode in modules
        }
        for future in as_completed(futures):
            row = future.result()
            module, code, elapsed, output, _executed, _matched = row
            results.append(row)
            status = 'ok' if code == 0 else f'FAIL(exit={code})'
            print(f'[{status}] {module} ({elapsed:.1f}s)', flush=True)
            if code != 0:
                print(output, flush=True)
    executed_modules = {row[0] for row in results}
    expected_modules = {module for module, _ids, _mode in modules}
    if executed_modules != expected_modules:
        raise ValueError('executed module set differs from discovered modules')
    all_expected_ids = sorted(tid for _m, ids, _mode in modules for tid in ids)
    all_executed_ids = sorted(tid for row in results for tid in row[4])
    ids_verified = (
        len(all_executed_ids) == len(all_expected_ids)
        and all_executed_ids == all_expected_ids
    )
    failures = sorted((row[0], row[1], row[2]) for row in results if row[1] != 0)
    total_elapsed = time.monotonic() - started
    total_tests = len(all_expected_ids)
    summary = {
        'kind': 'parallel_unittest_run',
        'ok': not failures and ids_verified,
        'workers': pool_size,
        'modules': len(modules),
        'tests': total_tests,
        'executed_tests': len(all_executed_ids),
        'ids_verified': ids_verified,
        'elapsed_seconds': round(total_elapsed, 3),
        'failures': [{'module': m, 'returncode': c, 'elapsed_seconds': round(e, 3)} for m, c, e in failures],
        'slowest': [
            {'module': row[0], 'elapsed_seconds': round(row[2], 3)}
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
    parser.add_argument('--pattern', default='test*.py', help='Discovery glob for run-tests')
    parser.add_argument('--workers', type=int, default=None, help='Worker subprocess count for run-tests')
    args = parser.parse_args()
    if args.operation == 'run-tests':
        summary = run_tests(args.directory, pattern=args.pattern, workers=args.workers)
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

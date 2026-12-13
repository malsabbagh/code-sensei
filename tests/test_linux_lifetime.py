"""Kernel-backed lifetime contract, exercised only on Linux hosts."""

from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Callable
from contextlib import contextmanager
from code_sensei.process import _LinuxTracker
import code_sensei
import code_sensei.process as boundary
from unittest.mock import patch
from code_sensei.errors import CodeSenseiError
from code_sensei.process import ProcessBoundaryError, run_bounded


HELPER = Path(code_sensei.__file__).resolve().parent / "_linux_lifetime.py"


class LifetimeArgumentValidationTests(unittest.TestCase):
    def test_empty_nonfirst_arguments_pass_validation_without_releasing_closed_gate(self):
        from code_sensei import _linux_lifetime as lifetime
        with patch.object(lifetime, '_become_subreaper', return_value=True), \
                patch.object(lifetime.signal, 'signal'), patch.object(lifetime.os, 'read', return_value=b'') as gate, \
                patch.object(lifetime.os, 'close'), patch.object(lifetime, '_descendants_stopped', return_value=True), \
                patch.object(lifetime, '_write_status') as status, patch.object(lifetime.os, 'fork') as fork:
            result = lifetime.main(['10', '11', sys.executable, '--tools', '', '--following', 'value', ''])
        self.assertEqual(result, 0)
        gate.assert_called_once_with(10, 1)
        fork.assert_not_called()
        self.assertEqual(status.call_args_list[0].args, (11, {'ready': True}))
        self.assertEqual(status.call_args_list[-1].args[1]['dispatch_state'], 'not_released')

    def test_invalid_target_arguments_never_read_gate_or_initialize_subreaper(self):
        from code_sensei import _linux_lifetime as lifetime
        for target in ([], [''], ['relative'], [None], [sys.executable, None], [sys.executable, b''],
                       [sys.executable, 'nul\0byte'], [sys.executable, '\ud800'], [sys.executable, '\udcff']):
            with self.subTest(target=repr(target)), patch.object(lifetime, '_become_subreaper') as initialize, \
                    patch.object(lifetime.os, 'read') as gate, patch.object(lifetime.os, 'fork') as fork, \
                    patch.object(lifetime, '_write_status'):
                self.assertEqual(lifetime.main(['10', '11', *target]), 125)
                initialize.assert_not_called(); gate.assert_not_called(); fork.assert_not_called()


class LifetimeChild:
    def __init__(self, target: list[str] | Callable[[int, int], list[str]]):
        self.gate_read, self.gate_write = os.pipe()
        status_read, status_write = os.pipe()
        self.status_read = status_read
        self.pending = bytearray()
        if callable(target):
            target = target(self.gate_read, status_write)
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-S", str(HELPER), str(self.gate_read), str(status_write), *target],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=(self.gate_read, status_write), start_new_session=True,
        )
        os.close(self.gate_read)
        os.close(status_write)

    def read_status(self, timeout: float = 3.0) -> dict:
        deadline = time.monotonic() + timeout
        while b"\n" not in self.pending:
            available, _, _ = select.select([self.status_read], [], [], max(0, deadline - time.monotonic()))
            if not available:
                raise AssertionError("lifetime status timed out")
            chunk = os.read(self.status_read, 4096)
            if not chunk:
                raise AssertionError("lifetime status ended without a complete receipt")
            self.pending.extend(chunk)
        value, _, rest = self.pending.partition(b"\n")
        self.pending = bytearray(rest)
        return json.loads(value)

    def release(self) -> None:
        os.write(self.gate_write, b"1")
        os.close(self.gate_write)
        self.gate_write = -1

    def close(self) -> None:
        if self.gate_write != -1:
            os.close(self.gate_write)
            self.gate_write = -1
        if self.process.poll() is None:
            # A live handle created here owns this wrapper; never use a PID file.
            self.process.kill()
        self.process.communicate(timeout=3)
        os.close(self.status_read)


@unittest.skipUnless(sys.platform == "linux", "Linux prctl/subreaper kernel qualification")
class LinuxLifetimeTests(unittest.TestCase):
    def invoke(self, script: str) -> LifetimeChild:
        child = LifetimeChild([sys.executable, "-I", "-S", "-c", script])
        self.addCleanup(child.close)
        self.assertEqual(child.read_status(), {"protocol_version": 2, "ready": True})
        return child

    def assert_final(self, child: LifetimeChild, code: int, stopped: bool) -> dict:
        final = child.read_status()
        self.assertEqual(final["protocol_version"], 2)
        self.assertEqual(final["dispatch_state"], "started")
        self.assertEqual(final["root_exit_code"], code)
        self.assertEqual(final["descendants_stopped"], stopped)
        self.assertIs(type(final["root_pid"]), int)
        self.assertGreater(final["root_pid"], 1)
        self.assertEqual(final["root_pgid"], final["root_pid"])
        return final

    def test_gate_prevents_target_before_ready_receipt_and_release(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "executed"
            child = self.invoke(f"import pathlib;pathlib.Path({str(marker)!r}).write_text('synthetic')")
            self.assertFalse(marker.exists())
            child.release()
            self.assert_final(child, 0, True)
            child.process.wait(timeout=3)
            self.assertTrue(marker.exists())

    def test_real_linux_helper_preserves_empty_arguments_and_following_positions(self):
        expected = ['--tools', '', '--following', 'value', '', '雪', '']
        child = LifetimeChild([sys.executable, '-I', '-S', '-c',
            'import json,sys;print(json.dumps(sys.argv[1:],ensure_ascii=False))', *expected])
        self.addCleanup(child.close)
        self.assertEqual(child.read_status(), {'protocol_version': 2, 'ready': True})
        child.release()
        self.assert_final(child, 0, True)
        output, error = child.process.communicate(timeout=3)
        self.assertEqual(json.loads(output), expected)
        self.assertEqual(error, b'')

    def test_gate_eof_reports_no_target_only_after_complete_owned_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-execute"
            child = self.invoke(f"import pathlib;pathlib.Path({str(marker)!r}).touch()")
            os.close(child.gate_write)
            child.gate_write = -1
            self.assertEqual(child.read_status(), {
                "protocol_version": 2, "dispatch_state": "not_released", "root_exit_code": None,
                "descendants_stopped": True, "root_pid": None, "root_pgid": None})
            self.assertEqual(child.process.wait(timeout=3), 0)
            self.assertEqual(child.pending, b"")
            self.assertEqual(os.read(child.status_read, 1), b"")
            self.assertFalse(marker.exists())

    def test_invalid_gate_token_cannot_supply_no_target_success(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-execute"
            child = self.invoke(f"import pathlib;pathlib.Path({str(marker)!r}).touch()")
            os.write(child.gate_write, b"x")
            os.close(child.gate_write)
            child.gate_write = -1
            self.assertEqual(child.read_status(), {"protocol_version": 2, "error": "invalid_gate_release"})
            self.assertEqual(child.process.wait(timeout=3), 125)
            self.assertFalse(marker.exists())

    def test_real_closed_gate_driver_callbacks_pass_predetermined_repetitions(self):
        from test_executor_contract import CodexFixtureContractTests
        from test_claude_driver import ClaudeFixtureContractTests
        outcomes = []
        for fixture in (CodexFixtureContractTests, ClaudeFixtureContractTests):
            for iteration in range(1,4):
                started = time.monotonic()
                case = fixture('test_cancel_before_owned_gate_release_is_acknowledged_without_dispatch')
                result = unittest.TestResult()
                case.run(result)
                row = {'driver':fixture.__name__, 'iteration':iteration,
                    'ok':result.wasSuccessful() and not result.skipped,
                    'tests_run':result.testsRun, 'elapsed_ms':int((time.monotonic()-started)*1000)}
                row['boundary'] = getattr(case,'_closed_gate_diagnostic',{'owned_boundary':'unobserved'})
                if result.failures or result.errors:
                    failure = (result.failures+result.errors)[0][1]
                    row['first_failure'] = {'category':'assertion' if result.failures else 'error',
                        'traceback_sha256':hashlib.sha256(failure.encode()).hexdigest()}
                outcomes.append(row)
                # Qualifier stdout is one machine-readable JSON receipt; retain
                # bounded synthetic observations on the test's stderr stream.
                print(json.dumps({'kind':'synthetic_actual_linux_callback_repetitions','outcome':row}),file=sys.stderr,flush=True)
                self.assertEqual(result.testsRun,1,outcomes)
                self.assertTrue(row['ok'],outcomes)

    def test_exact_nonzero_root_exit_is_reported(self):
        child = self.invoke("raise SystemExit(23)")
        child.release()
        self.assert_final(child, 23, True)

    def test_all_exited_grandchildren_are_reaped(self):
        # Root deliberately leaves an exited child unreaped for subreaper adoption.
        child = self.invoke("import os,time;pid=os.fork();os._exit(0) if pid==0 else time.sleep(0.05)")
        child.release()
        self.assert_final(child, 0, True)

    def test_live_detached_descendant_is_uncertain(self):
        script = (
            "import os,time\n"
            "r,w=os.pipe();pid=os.fork()\n"
            "if pid==0:\n"
            " os.close(r);os.setsid();os.write(w,b'1');os.close(w);time.sleep(0.3);os._exit(0)\n"
            "else:\n"
            " os.close(w);assert os.read(r,1)==b'1';os.close(r);os._exit(0)\n"
        )
        child = self.invoke(script)
        child.release()
        self.assert_final(child, 0, False)
        self.assertEqual(child.process.wait(timeout=3), 125)
        # The fixture ends by itself. The helper must not guess a detached PID.
        time.sleep(0.35)

    def test_live_same_group_descendant_is_uncertain(self):
        child = self.invoke("import os,time;pid=os.fork();time.sleep(0.3) if pid==0 else None;os._exit(0)")
        child.release()
        final = self.assert_final(child, 0, False)
        # Read-only group presence confirms why a wrapper-only group check fails.
        os.killpg(final["root_pgid"], 0)
        self.assertEqual(child.process.wait(timeout=3), 125)
        time.sleep(0.35)

    def test_control_descriptors_are_closed_before_exec(self):
        def target(gate_fd: int, status_fd: int) -> list[str]:
            script = (
                "import os,errno\n"
                f"for fd in ({gate_fd},{status_fd}):\n"
                " try: os.fstat(fd)\n"
                " except OSError as exc: assert exc.errno==errno.EBADF\n"
                " else: raise SystemExit(44)\n"
            )
            return [sys.executable, "-I", "-S", "-c", script]
        child = LifetimeChild(target)
        self.addCleanup(child.close)
        self.assertEqual(child.read_status(), {"protocol_version": 2, "ready": True})
        child.release()
        self.assert_final(child, 0, True)

    def test_same_uid_target_cannot_reopen_wrapper_status_descriptor(self):
        def target(_gate_fd: int, status_fd: int) -> list[str]:
            script = (
                "import os,errno\n"
                f"path='/proc/'+str(os.getppid())+'/fd/{status_fd}'\n"
                "try: fd=os.open(path,os.O_WRONLY|os.O_NONBLOCK)\n"
                "except PermissionError: pass\n"
                "else: os.close(fd);raise SystemExit(45)\n"
            )
            return [sys.executable, "-I", "-S", "-c", script]
        child = LifetimeChild(target)
        self.addCleanup(child.close)
        self.assertEqual(child.read_status(), {"protocol_version": 2, "ready": True})
        child.release()
        self.assert_final(child, 0, True)

    def test_target_killing_wrapper_cannot_supply_final_receipt(self):
        # The target can signal its same-UID parent. A missing trusted final must
        # remain unknown even when the target subsequently exits by itself.
        child = self.invoke("import os,signal,time;os.kill(os.getppid(),signal.SIGKILL);time.sleep(0.1)")
        child.release()
        self.assertEqual(child.process.wait(timeout=3), -signal.SIGKILL)
        with self.assertRaisesRegex(AssertionError, "without a complete receipt"):
            child.read_status()

    def test_signal_forwarding_preserves_wrapper_final_receipt(self):
        script = "import signal,time;signal.signal(signal.SIGINT,signal.SIG_IGN);signal.signal(signal.SIGTERM,signal.SIG_IGN);print('ready',flush=True);time.sleep(30)"
        child = self.invoke(script)
        child.release()
        self.assertEqual(child.process.stdout.readline(), b"ready\n")
        child.process.send_signal(signal.SIGINT)
        child.process.send_signal(signal.SIGTERM)
        self.assertIsNone(child.process.poll())
        child.process.send_signal(signal.SIGUSR1)
        self.assert_final(child, -signal.SIGKILL, True)
        self.assertEqual(child.process.wait(timeout=3), 0)

    def test_cancel_reaches_owned_root_after_it_joins_wrapper_group(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "joined-wrapper-group"
            script = (
                "import os,pathlib,signal,time\n"
                "for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGUSR1):\n"
                " signal.signal(sig,signal.SIG_IGN)\n"
                "os.setpgid(0,os.getppid())\n"
                "os.close(1);os.close(2)\n"
                f"pathlib.Path({str(marker)!r}).write_text('joined')\n"
                # A finite rescue lifetime makes the pre-fix failure bounded.
                "time.sleep(3)\n"
                "raise SystemExit(42)\n"
            )
            started = time.monotonic()
            result = run_bounded(
                [sys.executable, "-I", "-S", "-c", script], cwd=directory,
                timeout_seconds=4, signal_grace_seconds=0.05,
                cancel_requested=marker.exists,
            )
            self.assertTrue(marker.exists(), "target did not enter the adversarial group")
            self.assertTrue(result.cancelled)
            self.assertEqual(result.exit_code, -signal.SIGKILL)
            self.assertTrue(result.termination_confirmed)
            self.assertFalse(result.unaccounted_descendants)
            self.assertLess(time.monotonic() - started, 2)

    def test_stopped_wrapper_cannot_hold_cancellation_open(self):
        for close_output in (False, True):
            with self.subTest(close_output=close_output), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                ready, release, finished = [root / name for name in ("ready", "release", "finished")]
                script = (
                    "import os,pathlib,signal,time\n"
                    "for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGUSR1):\n"
                    " signal.signal(sig,signal.SIG_IGN)\n"
                    # A pidfd makes the finite rescue safe even after the
                    # original helper has died and its numeric PID was reused.
                    "parent=os.pidfd_open(os.getppid())\n"
                    "signal.pidfd_send_signal(parent,signal.SIGSTOP)\n"
                    + ("os.close(1);os.close(2)\n" if close_output else "")
                    + f"pathlib.Path({str(ready)!r}).write_text('stopped')\n"
                    + f"release=pathlib.Path({str(release)!r})\n"
                    "deadline=time.monotonic()+3\n"
                    "while not release.exists() and time.monotonic()<deadline: time.sleep(.01)\n"
                    + f"pathlib.Path({str(finished)!r}).write_text('finished')\n"
                    "try: signal.pidfd_send_signal(parent,signal.SIGCONT)\n"
                    "except ProcessLookupError: pass\n"
                    "os.close(parent)\n"
                )
                started = time.monotonic()
                try:
                    result = run_bounded(
                        [sys.executable, "-I", "-S", "-c", script], cwd=directory,
                        timeout_seconds=4, signal_grace_seconds=.05,
                        cancel_requested=ready.exists,
                    )
                    self.assertTrue(ready.exists())
                    self.assertTrue(result.cancelled)
                    self.assertFalse(result.termination_confirmed)
                    self.assertTrue(result.unaccounted_descendants)
                    self.assertIsNone(result.exit_code)
                    self.assertFalse(finished.exists(), "runner waited for the fixture rescue")
                    self.assertLess(time.monotonic() - started, 2)
                finally:
                    release.touch()
                    deadline = time.monotonic() + 5
                    while not finished.exists() and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertTrue(finished.exists(), "synthetic target did not finish")


class CallbackOutcomeTests(unittest.TestCase):
    def test_invalid_timing_never_releases_a_target(self):
        for field in ("timeout_seconds", "signal_grace_seconds"):
            for value in (float("nan"), float("inf"), -1, True):
                with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as directory:
                    marker = Path(directory) / "must-not-run"
                    with self.assertRaises(ProcessBoundaryError):
                        run_bounded([sys.executable, "-I", "-S", "-c",
                            f"from pathlib import Path;Path({str(marker)!r}).touch()"],
                            cwd=directory, **{field: value})
                    self.assertFalse(marker.exists())

    def test_predispatch_callback_failure_keeps_not_sent(self):
        for code in ("fixture_callback", "cancel_pending"):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "must-not-run"

                def fail(_receipt):
                    raise CodeSenseiError(code, "Synthetic callback failure")

                with self.assertRaises(ProcessBoundaryError) as caught:
                    run_bounded([sys.executable, "-I", "-S", "-c",
                        f"from pathlib import Path;Path({str(marker)!r}).touch()"],
                        cwd=directory, on_spawn=fail, signal_grace_seconds=.05)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(caught.exception.effect_outcome, "not_sent")
                result = caught.exception.process_result
                self.assertIsNotNone(result)
                self.assertTrue(result.termination_confirmed)
                self.assertTrue(result.group_termination_confirmed)
                self.assertFalse(result.unaccounted_descendants)
                self.assertIsNone(result.exit_code)
                self.assertFalse(marker.exists())

    def test_callback_after_dispatch_cannot_claim_not_sent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release, finished = root / "release", root / "finished"
            script = (
                "import os,pathlib,time\n"
                "r,w=os.pipe();pid=os.fork()\n"
                "if pid==0:\n"
                " os.close(r);os.setsid()\n"
                " null=os.open(os.devnull,os.O_RDWR)\n"
                " for fd in (0,1,2): os.dup2(null,fd)\n"
                " os.close(null);os.write(w,b'1');os.close(w)\n"
                + f" release=pathlib.Path({str(release)!r})\n"
                " deadline=time.monotonic()+5\n"
                " while not release.exists() and time.monotonic()<deadline: time.sleep(.01)\n"
                + f" pathlib.Path({str(finished)!r}).write_text('finished')\n"
                " os._exit(0)\n"
                "os.close(w);assert os.read(r,1)==b'1';os.close(r)\n"
                "print('callback',flush=True);time.sleep(5)\n"
            )

            def fail(_line):
                raise CodeSenseiError("fixture_callback", "Synthetic callback failure")

            try:
                with self.assertRaises(ProcessBoundaryError) as caught:
                    run_bounded([sys.executable, "-I", "-S", "-c", script],
                        cwd=directory, on_stdout_line=fail, timeout_seconds=3,
                        signal_grace_seconds=.05)
                self.assertEqual(caught.exception.effect_outcome, "uncertain")
                self.assertFalse(finished.exists())
            finally:
                release.touch()
                deadline = time.monotonic() + 5
                while not finished.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(finished.exists())


@unittest.skipIf(sys.platform == "linux", "non-Linux refusal")
class UnsupportedLifetimeTests(unittest.TestCase):
    def test_non_linux_helper_never_releases_target(self):
        child = LifetimeChild([sys.executable, "-I", "-S", "-c", "raise SystemExit(99)"])
        self.addCleanup(child.close)
        self.assertEqual(child.read_status(), {"protocol_version": 2, "ready": False, "error": "lifetime_unsupported"})
        self.assertEqual(child.process.wait(timeout=3), 125)


READY = {"protocol_version":2,"ready":True}
CLOSED = {"protocol_version":2,"dispatch_state":"not_released","root_exit_code":None,
          "descendants_stopped":True,"root_pid":None,"root_pgid":None}
STARTED = {"protocol_version":2,"dispatch_state":"started","root_exit_code":-2,
           "descendants_stopped":True,"root_pid":12345,"root_pgid":12345}

def frames(*values):
    return b''.join(json.dumps(x).encode()+b'\n' for x in values)

class LinuxStatusProtocolTests(unittest.TestCase):
    @contextmanager
    def tracker(self, raw, *, eof=True):
        reader,writer=os.pipe()
        tracker=_LinuxTracker(reader)
        try:
            os.write(writer,raw)
            if eof:
                os.close(writer);writer=-1
            tracker.poll()
            yield tracker
        finally:
            if writer!=-1:os.close(writer)
            tracker.close()

    def test_valid_closed_gate_needs_owned_release_wrapper_and_complete_channel(self):
        with self.tracker(frames(READY,CLOSED)) as tracker:
            self.assertFalse(tracker.failed)
            self.assertEqual(tracker.dispatch_state,'not_released')
            self.assertIsNone(tracker.root_exit_code)
            self.assertIsNone(tracker.root_pgid)
            self.assertTrue(tracker.not_released_confirmed(gate_release_attempted=False,wrapper_returncode=0,wrapper_group_ceased=True))
            for kwargs in ({'gate_release_attempted':True},{'gate_release_attempted':None},
                           {'wrapper_returncode':None},{'wrapper_returncode':-9},{'wrapper_returncode':125},
                           {'wrapper_returncode':False},{'wrapper_group_ceased':False}):
                base={'gate_release_attempted':False,'wrapper_returncode':0,'wrapper_group_ceased':True}
                self.assertFalse(tracker.not_released_confirmed(**(base|kwargs)))
        with self.tracker(frames(READY,CLOSED),eof=False) as tracker:
            self.assertFalse(tracker.not_released_confirmed(gate_release_attempted=False,wrapper_returncode=0,wrapper_group_ceased=True))

    def test_started_terminal_retains_exact_target_and_group_semantics(self):
        with self.tracker(frames(READY,STARTED)) as tracker:
            self.assertFalse(tracker.failed)
            self.assertEqual(tracker.dispatch_state,'started')
            self.assertEqual(tracker.root_exit_code,-2)
            self.assertEqual(tracker.root_pgid,12345)
            self.assertFalse(tracker.active)
            self.assertFalse(tracker.not_released_confirmed(gate_release_attempted=False,wrapper_returncode=0,wrapper_group_ceased=True))
        with self.tracker(frames(READY,STARTED|{'descendants_stopped':False})) as tracker:
            self.assertFalse(tracker.failed)
            self.assertTrue(tracker.active)

    def test_malformed_missing_mixed_or_postterminal_data_cannot_prove_cleanup(self):
        cases=[frames(CLOSED),frames(READY),frames(READY,READY,CLOSED),frames(READY,CLOSED,CLOSED),
            frames(READY,CLOSED,READY),frames({'ready':True},CLOSED),frames(READY|{'protocol_version':1},CLOSED),
            frames(READY,CLOSED|{'protocol_version':True}),frames(READY,CLOSED|{'unexpected':True}),
            frames(READY,CLOSED|{'error':'dispatch_failed'}),frames(READY,CLOSED|{'root_pid':12345}),
            frames(READY,CLOSED|{'root_exit_code':0}),frames(READY,CLOSED|{'descendants_stopped':1}),
            frames(READY,CLOSED|{'descendants_stopped':False}),frames(READY,STARTED|{'root_pid':None}),
            frames(READY,STARTED|{'root_pgid':54321}),frames(READY,STARTED|{'root_exit_code':True}),
            frames(READY,STARTED|{'root_pid':True}),frames(READY,STARTED|{'root_exit_code':256}),
            frames(READY,CLOSED)[:-1],frames(READY,CLOSED)+b'garbage',frames(READY)+b'['*4100,
            frames(READY)+b'{"protocol_version":2,"protocol_version":2,"ready":true}\n',
            frames(READY)+b'NaN\n',frames(READY)+b'\xff\n',frames(READY,[]),frames(READY,CLOSED|{'dispatch_state':[]})]
        for index,raw in enumerate(cases):
            with self.subTest(index=index),self.tracker(raw) as tracker:
                self.assertTrue(tracker.failed)
                self.assertFalse(tracker.not_released_confirmed(gate_release_attempted=False,wrapper_returncode=0,wrapper_group_ceased=True))


class ClosedGateShutdownTests(unittest.TestCase):
    def test_unreleased_helper_that_never_finishes_remains_unconfirmed_and_bounded(self):
        real_popen = subprocess.Popen
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target = root/'must-not-execute'
            helper = root/'stuck-helper.py'
            helper.write_text("import json,os,signal,sys,time\n"
                "for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGUSR1):signal.signal(sig,lambda *_:None)\n"
                "gate,status=map(int,sys.argv[1:3])\n"
                "os.write(status,b'{\"protocol_version\":2,\"ready\":true}\\n')\n"
                "assert os.read(gate,1)==b''\n"
                "os.close(gate)\n"
                "time.sleep(5)\n")
            def spawn(argv, **kwargs):
                argv = list(argv)
                self.assertEqual(Path(argv[3]).name, '_linux_lifetime.py')
                argv[3] = str(helper)
                return real_popen(argv, **kwargs)
            def veto(_receipt):
                raise CodeSenseiError('cancel_pending','Synthetic closed-gate cancellation')
            started = time.monotonic()
            with patch.object(sys,'platform','linux'), patch.object(boundary.subprocess,'Popen',spawn):
                with self.assertRaises(ProcessBoundaryError) as caught:
                    run_bounded([sys.executable,'-I','-S','-c',f'from pathlib import Path;Path({str(target)!r}).touch()'],
                                cwd=root,on_spawn=veto,timeout_seconds=3)
            self.assertEqual(caught.exception.effect_outcome,'not_sent')
            self.assertIsNotNone(caught.exception.process_result)
            self.assertFalse(caught.exception.process_result.termination_confirmed)
            self.assertTrue(caught.exception.process_result.unaccounted_descendants)
            self.assertLess(time.monotonic()-started,3)
            self.assertFalse(target.exists())

    def test_closed_gate_protocol_completion_is_not_interrupted_by_an_unneeded_signal(self):
        self.assertIs(run_bounded, boundary.run_bounded)
        real_popen = subprocess.Popen
        real_signal = boundary._signal_owned
        real_selector = boundary.selectors.DefaultSelector
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            marker, release = root/'finalizing', root/'release-finalizer'
            target = root/'must-not-execute'
            helper = root/'controlled-helper.py'
            # Exercise real owned Popen/group/EOF handling with a bounded
            # producer. Its already closed gate never executes target code.
            helper.write_text('''import json,os,signal,sys,time
from pathlib import Path
for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGUSR1):signal.signal(sig,lambda *_:None)
gate,status=map(int,sys.argv[1:3])
def emit(value):os.write(status,json.dumps(value).encode()+b'\\n')
emit({'protocol_version':2,'ready':True})
assert os.read(gate,1)==b''
os.close(gate)
assert not Path('''+repr(str(target))+''').exists()
emit({'protocol_version':2,'dispatch_state':'not_released','root_exit_code':None,'descendants_stopped':True,'root_pid':None,'root_pgid':None})
os.close(status)
signal.signal(signal.SIGINT,signal.SIG_DFL)
marker=Path('''+repr(str(marker))+''');release=Path('''+repr(str(release))+''')
marker.touch()
deadline=time.monotonic()+5
while not release.exists() and time.monotonic()<deadline:time.sleep(.005)
''')
            def spawn(argv, **kwargs):
                argv = list(argv)
                self.assertEqual(Path(argv[3]).name, '_linux_lifetime.py')
                argv[3] = str(helper)
                return real_popen(argv, **kwargs)
            signals = []
            def send(process, signum):
                deadline = time.monotonic()+2
                while not marker.exists() and time.monotonic()<deadline:time.sleep(.005)
                self.assertTrue(marker.exists(), 'Controlled finalizer was not reached')
                signals.append(signum)
                return real_signal(process, signum)
            def selector():
                selected = real_selector()
                select = selected.select
                def observe(timeout=None):
                    if marker.exists():release.touch()
                    return select(timeout)
                selected.select = observe
                return selected
            def veto(_receipt):
                raise CodeSenseiError('cancel_pending','Synthetic closed-gate cancellation')
            try:
                with patch.object(sys,'platform','linux'), patch.object(boundary.subprocess,'Popen',spawn), patch.object(boundary,'_signal_owned',send), patch.object(boundary.selectors,'DefaultSelector',selector):
                    with self.assertRaises(ProcessBoundaryError) as caught:
                        run_bounded([sys.executable,'-I','-S','-c',f'from pathlib import Path;Path({str(target)!r}).touch()'],cwd=root,on_spawn=veto,timeout_seconds=3)
                self.assertEqual(caught.exception.code,'cancel_pending')
                self.assertEqual(caught.exception.effect_outcome,'not_sent')
                self.assertIsNotNone(caught.exception.process_result)
                self.assertTrue(caught.exception.process_result.termination_confirmed,
                    {'signals':signals,'group':caught.exception.process_result.group_termination_confirmed,
                     'unaccounted':caught.exception.process_result.unaccounted_descendants})
                self.assertEqual(signals,[])
                self.assertIsNone(caught.exception.process_result.exit_code)
                self.assertFalse(target.exists())
            finally:release.touch()


if __name__ == "__main__":
    unittest.main()

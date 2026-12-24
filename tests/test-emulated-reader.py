#!/usr/bin/env python3
"""The driver through the installed fprintd, against the emulated reader.

  test-emulated-reader.py --library LIBFPRINT --reader EMULATED [--soak N [--seed S]] [--jobs N] [test ...]

Run by tools/test-emulated. A pass shows the software recovers; how the real
reader behaves over a sleep or an unplug is the emulated reader's assumption.
"""
import argparse
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from gi.repository import GLib

from emulated_session import Session

OPTIONS = None
ANY = GLib.Variant("(s)", ("any",))
SELF = GLib.Variant("(s)", ("",))
MATCH, NO_MATCH = ("verify-match", True), ("verify-no-match", True)


def commands(log):
    return [entry["op"] for entry in log if entry["event"] == "command"]


def lights(log):
    return [(entry["ms"], entry["name"]) for entry in log if entry["event"] == "light"]


class Emulated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = Path(__file__).resolve().parent.parent / ".work"
        cls.root = Path(tempfile.mkdtemp(prefix="emu-", dir=work))  # short: it holds sockets
        with cls.session("enrolled") as s:
            s.call("Claim", SELF)
            cls.enrollment = s.enroll(1)
            s.call("Release")
            cls.enrollment_lights = lights(s.log())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root)

    @classmethod
    def session(cls, home):
        return Session(cls.root / home, OPTIONS.library, OPTIONS.reader)

    def run(self, result=None):
        """Each test gets its own copy of the enrolled reader, and one fprintd."""
        self.home = self.root / "case"
        shutil.rmtree(self.home, ignore_errors=True)
        shutil.copytree(self.root / "enrolled", self.home,
                        ignore=shutil.ignore_patterns("bus", "control", "log.jsonl"))
        self.faults = lambda: len(result.failures) + len(result.errors)
        self.before = self.faults()
        return super().run(result)

    def setUp(self):
        self.s = self.session("case")
        self.s.__enter__()
        self.addCleanup(self.finish)

    def finish(self):
        s = self.s
        s.__exit__()
        self.assertEqual(s.daemon.returncode, 0, "fprintd did not stop cleanly")
        if self.faults() > self.before:
            # Kept for a look: .work/emulated-failure
            shutil.copytree(self.home, self.home.parent.parent / "emulated-failure", dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("bus", "control"))
            return  # a claim left open by a failed test says nothing more
        noise = [line for line in (self.home / "fprintd.log").read_text(errors="replace").splitlines()
                 if "CRITICAL" in line or "assertion" in line]
        self.assertEqual(noise, [])

    def claim_and_wait(self):
        """A claim whose verification waits for a finger. One still resting from
        the last touch would be captured, so its lift comes first."""
        self.s.quiet(self.s.lifts_at + 0.05 - time.monotonic())
        self.s.call("Claim", SELF)
        self.s.call("VerifyStart", ANY)
        self.s.armed()
        self.s.events.clear()

    def leave_removed_reader(self):
        """The client of a removed reader stops and releases it, and it is gone."""
        s = self.s
        s.until(s.post("VerifyStop"), "VerifyStop")
        s.until(s.post("Release"), "Release")
        s.until(lambda: len(s.readers()) == 1, "only the new reader to remain")

    def assert_usable(self):
        """A new client gets a clean verification from whatever reader is there."""
        s = self.s
        s.until(s.find_default, "a default reader")
        s.call("Claim", SELF)
        self.assertEqual(s.verify(1), MATCH)
        s.call("Release")

    # --- ordinary use ---

    def test_enroll_verify_and_reopen(self):
        self.assertEqual(self.enrollment[-1], "enroll-completed")
        s = self.s
        for _ in range(2):
            s.call("Claim", SELF)
            self.assertEqual(s.verify(1, x=8, y=-4), MATCH)
            self.assertEqual(s.verify(2), NO_MATCH)
            self.assertEqual(s.verify(1, x=-25), MATCH)
            s.call("Release")
        self.assertEqual(s.reader("state")["handshakes"], 2)

    # --- the light ---

    def shown(self):
        return [name for _ms, name in lights(self.s.log())]

    def test_light_of_a_verification(self):
        s = self.s
        s.call("Claim", SELF)
        s.verify(1)
        self.assertEqual(self.shown(), ["scan", "accepted"])
        s.verify(2)
        self.assertEqual(self.shown()[2:], ["scan", "refused"])
        s.call("VerifyStart", ANY)
        s.armed()
        s.call("VerifyStop")
        self.assertEqual(self.shown()[4:], ["scan", "off"])
        refused, scan = lights(s.log())[3:5]
        self.assertGreaterEqual(scan[0] - refused[0], 745, "the scan light cut the refusal short")
        s.call("Release")

    def test_light_of_an_enrollment(self):
        shown = [name for _ms, name in self.enrollment_lights]
        self.assertEqual(shown[-1], "accepted")
        self.assertEqual(shown.count("refused"), self.enrollment.count("enroll-remove-and-retry") +
                         self.enrollment.count("enroll-retry-scan"))
        self.assertLessEqual(set(shown), {"scan", "accepted", "refused"})

    # --- sleep ---

    def sleep_idle(self, mode):
        s = self.s
        s.call("Claim", SELF)
        self.assertEqual(s.verify(1), MATCH)
        for n in (2, 3):
            s.sleep(mode)
            self.assertEqual(s.verify(1), MATCH)
            self.assertEqual(s.verify(2), NO_MATCH)
            state = s.reader("state")
            self.assertEqual((state["handshakes"], state["stale_records"]), (n, 0))
        s.call("Release")

    def test_sleep_idle_session_kept(self):
        self.sleep_idle("keep")

    def test_sleep_idle_session_lost(self):
        self.sleep_idle("reset")

    def sleep_verifying(self, mode):
        s = self.s
        self.claim_and_wait()
        for n in (2, 3):
            s.sleep(mode)
            # Stopped the way Windows stops it, and nothing sent while asleep.
            self.assertEqual((s.asleep["capture"], s.asleep["pending"], s.asleep["light"]), ("idle", 0, "off"))
            log = s.log()
            at = max(i for i, e in enumerate(log) if e.get("line", "").startswith("sleep"))
            self.assertEqual(commands(log[:at])[-3:], ["04", "52", "39"])
            s.armed()
            self.assertEqual(s.reader("state")["handshakes"], n)
            self.assertEqual(list(s.events), [])
        s.touch(1, 300)
        self.assertEqual(s.status(), MATCH)
        s.call("VerifyStop")
        self.assertEqual(s.verify(2), NO_MATCH)
        s.call("Release")

    def test_sleep_verifying_session_kept(self):
        self.sleep_verifying("keep")

    def test_sleep_verifying_session_lost(self):
        self.sleep_verifying("reset")

    def test_sleep_enrolling_keeps_the_views(self):
        s = self.s
        s.call("Claim", SELF)
        s.call("EnrollStart", GLib.Variant("(s)", ("left-index-finger",)))
        s.touch(5, 650)  # the duplicate check
        spots = [(x, y) for y in (0, -16, 16) for x in (-15, 10, 35, -40)]
        for i in range(40):
            s.until(lambda: s.waiting() or any(done for _t, done in s.events), "the next touch")
            if i % 4 == 2 and s.waiting():
                s.sleep("reset")
                s.armed()
            if not any(done for _t, done in s.events):
                x, y = spots[i % len(spots)]
                s.reader(f"touch 5 650 {x} {y}")
            else:
                break
        tokens = [token for token, _done in s.results]
        passed = tokens.count("enroll-stage-passed")
        self.assertEqual(tokens[-1], "enroll-completed", tokens)
        self.assertGreaterEqual(s.reader("state")["handshakes"], 3)
        self.assertLessEqual(passed, 12)
        s.call("EnrollStop")
        self.assertEqual(s.verify(5), MATCH)
        self.assertEqual(s.verify(1), MATCH)
        self.assertEqual(s.verify(7), NO_MATCH)
        s.call("Release")

    def test_sleep_at_every_moment_of_a_touch(self):
        """The announcement falls anywhere from contact to the score."""
        s = self.s
        for delay in (0, 0.03, 0.09, 0.115, 0.145, 0.165, 0.17, 0.18, 0.2):
            with self.subTest(delay=delay):
                start = len(s.log())
                self.claim_and_wait()
                s.reader("touch 1 300")
                s.quiet(delay)
                s.sleep("reset")
                # A touch that ended before its image needs another one.
                s.until(lambda: s.events or s.waiting(), "a result or a new request")
                s.quiet(0.15)
                if not s.events and s.waiting():
                    # The interrupted touch must count for nothing.
                    s.touch(2, 300)
                    self.assertEqual(s.status(), NO_MATCH)
                else:
                    self.assertEqual(s.status(), MATCH)
                    self.assertIn("51", commands(s.log()[start:]), "a match without an image")
                s.call("VerifyStop")
                s.call("Release")

    def test_sleep_again_while_waking(self):
        s = self.s
        self.claim_and_wait()
        for delay in (0, 0.002, 0.01, 0.03):
            s.sleep("reset")
            s.quiet(delay)
        s.touch(1, 300)
        self.assertEqual(s.status(), MATCH)
        s.call("VerifyStop")
        s.call("Release")

    def asleep(self):
        s = self.s
        s.until(s.inhibiting, "fprintd's sleep lock")
        s.prepare_for_sleep(True)
        s.until(lambda: not s.inhibiting(), "fprintd to allow sleep")

    def test_cancel_while_asleep(self):
        s = self.s
        self.claim_and_wait()
        self.asleep()
        self.assertEqual(s.until(s.post("VerifyStop"), "VerifyStop")[1], None)
        s.reader("sleep reset 1000")
        s.prepare_for_sleep(False)
        s.until(s.inhibiting, "the sleep lock")
        self.assertEqual(s.verify(1), MATCH)
        s.call("Release")

    def test_released_while_asleep(self):
        s = self.s
        self.claim_and_wait()
        self.asleep()
        s.call("VerifyStop")
        s.call("Release")
        s.reader("sleep reset 1000")
        s.prepare_for_sleep(False)
        s.until(s.inhibiting, "the sleep lock")
        self.assert_usable()

    def test_retry_while_falling_asleep(self):
        """A resting finger's retry, decided while the machine goes to sleep,
        must not reach fprintd, whose new request would be refused."""
        s = self.s
        s.call("Claim", SELF)
        s.events.clear()
        s.call("VerifyStart", ANY)
        s.touch(2, 4000)
        self.assertEqual(s.status(), NO_MATCH)
        s.call("VerifyStop")
        s.call("VerifyStart", ANY)
        images = commands(s.log()).count("51")
        s.reader("slow 51 300")
        s.until(lambda: commands(s.log()).count("51") > images, "the resting finger's second image")
        s.sleep("reset")
        s.quiet(0.3)
        self.assertEqual(list(s.events), [])
        s.quiet(s.lifts_at + 0.05 - time.monotonic())
        s.until(s.waiting, "a new request", 10)
        s.touch(1, 300)
        # Still down after the wake, the finger may be asked to lift once more.
        while not (status := s.status())[1]:
            self.assertEqual(status, ("verify-remove-and-retry", False))
        self.assertEqual(status, MATCH)
        s.call("VerifyStop")
        s.call("Release")

    def test_short_idle_sleep(self):
        s = self.s
        s.call("Claim", SELF)
        s.sleep("reset", 250)
        self.assertEqual(s.verify(1), MATCH)
        self.assertEqual(s.reader("state")["stale_records"], 0)
        s.call("Release")

    def test_removed_while_asleep(self):
        s = self.s
        self.claim_and_wait()
        self.asleep()
        s.reader("unplug")
        self.assertEqual(s.status(), ("verify-disconnected", True))
        s.prepare_for_sleep(False)
        s.reader("plug")
        self.leave_removed_reader()
        self.assert_usable()

    def test_replugged_by_the_sleep(self):
        s = self.s
        self.claim_and_wait()
        s.sleep("replug")
        self.assertEqual(s.status(), ("verify-disconnected", True))
        self.leave_removed_reader()
        self.assert_usable()

    def test_replugged_by_an_idle_sleep(self):
        s = self.s
        s.call("Claim", SELF)
        s.sleep("replug")
        self.leave_removed_reader()
        self.assert_usable()

    def test_refused_stop(self):
        """A capture the reader would not stop must not be armed over."""
        s = self.s
        self.claim_and_wait()
        s.reader("refuse 04 1")
        s.call("VerifyStop")
        self.assertEqual(s.verify(1), MATCH)
        s.call("Release")

    def test_refused_stop_of_a_wait_for_the_lift(self):
        s = self.s
        self.claim_and_wait()
        s.touch(2, 200)
        self.assertEqual(s.status(), NO_MATCH)
        start = len(s.log())
        s.call("VerifyStop")
        s.reader("refuse 04 1")
        self.assertEqual(s.verify(1), MATCH)
        self.assertIn("17", commands(s.log()[start:]), "no wait for the lift")
        s.call("Release")

    def test_reader_lost_while_showing_a_match(self):
        s = self.s
        for how in ("fail", "cut"):
            with self.subTest(how=how):
                s.until(s.find_default, "a reader")
                self.claim_and_wait()
                s.reader(f"{how} 39 1")
                s.touch(1, 300)
                self.assertEqual(s.status(), ("verify-disconnected", True))
                self.leave_removed_reader()
                s.quiet(0.8)

    def test_reader_lost_at_every_command_of_a_verification(self):
        s = self.s
        for op in ("06", "02", "51"):
            with self.subTest(op=op):
                s.until(s.find_default, "a reader")
                s.call("Claim", SELF)
                s.reader(f"cut {op} 1")
                s.call("VerifyStart", ANY)
                if op == "51":
                    s.touch(1, 300)
                self.assertEqual(s.status(), ("verify-disconnected", True))
                self.leave_removed_reader()
                s.quiet(0.8)

    def test_failed_recovery_needs_a_new_claim(self):
        s = self.s
        self.claim_and_wait()
        s.reader("refuse 5b 1")
        s.sleep("reset")
        self.assertEqual(s.status(), ("verify-unknown-error", True))
        s.call("VerifyStop")
        s.call("Release")
        self.assert_usable()

    def lose_a_transfer(self):
        """A verification whose image read fails while the reader stays; the
        driver is now waiting to learn whether the reader has left."""
        s = self.s
        self.claim_and_wait()
        images = commands(s.log()).count("51")
        s.reader("break 51 1")
        s.touch(1, 300)
        s.until(lambda: commands(s.log()).count("51") > images, "the image read")
        return time.monotonic()

    def test_transfer_error_without_a_removal(self):
        s = self.s
        failed = self.lose_a_transfer()
        self.assertEqual(s.status(), ("verify-unknown-error", True))
        self.assertGreater(time.monotonic() - failed, 0.9, "did not wait for a removal")
        s.call("VerifyStop")
        s.call("Release")
        self.assert_usable()

    def test_cancel_while_waiting_for_a_removal(self):
        s = self.s
        self.lose_a_transfer()
        s.call("VerifyStop")
        s.call("Release")
        self.assertNotIn(MATCH, s.events)
        self.assert_usable()

    def test_sleep_while_waiting_for_a_removal(self):
        s = self.s
        self.lose_a_transfer()
        s.sleep("reset")
        self.assertEqual(s.status(), ("verify-unknown-error", True))
        s.call("VerifyStop")
        s.call("Release")
        self.assert_usable()

    # --- logging in through pam_fprintd ---

    def login_ends(self, login):
        code = self.s.until(lambda: login.poll() is not None and (login.returncode,), "the login to end", 40)[0]
        text = login.stdout.read()
        login.stdout.close()
        return code, text

    PAM_SUCCESS, PAM_AUTHINFO_UNAVAIL, PAM_MAXTRIES = 0, 9, 11

    def test_login(self):
        login = self.s.login()
        self.s.touch(1, 300)
        self.assertEqual(self.login_ends(login)[0], self.PAM_SUCCESS)

    def test_login_with_the_wrong_finger(self):
        login = self.s.login()
        for finger in (2, 3, 4):
            self.s.touch(finger, 300)
            self.s.status()
        code, text = self.login_ends(login)
        self.assertEqual(code, self.PAM_MAXTRIES)
        self.assertEqual(text.count("Failed to match fingerprint"), 3)

    def test_login_across_a_sleep(self):
        s = self.s
        login = s.login()
        s.armed()
        for _ in range(2):
            s.sleep("reset")
            s.armed()
        s.touch(2, 300)
        s.status()
        s.armed()
        s.sleep("keep")
        s.touch(1, 300)
        code, text = self.login_ends(login)
        self.assertEqual((code, text.count("Failed")), (self.PAM_SUCCESS, 1))

    def test_login_when_the_reader_leaves(self):
        login = self.s.login()
        self.s.armed()
        self.s.reader("unplug")
        self.assertEqual(self.login_ends(login)[0], self.PAM_AUTHINFO_UNAVAIL)

    # --- unplugging ---

    def test_unplug_while_verifying(self):
        s = self.s
        self.claim_and_wait()
        s.reader("unplug")
        unplugged = time.monotonic()
        self.assertEqual(s.status(), ("verify-disconnected", True))
        self.assertLess(time.monotonic() - unplugged, 0.9, "the removal did not end the wait")
        s.until(s.post("VerifyStop"), "VerifyStop")
        s.until(s.post("Release"), "Release")
        s.until(lambda: not s.find_default(), "the reader to go")
        s.reader("plug")
        self.assert_usable()

    def test_unplug_while_enrolling(self):
        s = self.s
        s.call("Claim", SELF)
        s.call("EnrollStart", GLib.Variant("(s)", ("left-index-finger",)))
        s.touch(6)
        s.touch(6, x=20)
        s.armed()
        s.reader("unplug")
        s.until(lambda: any(done for _t, done in s.events), "the enrollment to end")
        self.assertEqual(s.events[-1], ("enroll-disconnected", True))
        s.until(s.post("EnrollStop"), "EnrollStop")
        s.until(s.post("Release"), "Release")
        s.reader("plug")
        s.quiet(0.3)
        self.assert_usable()

    def test_unplug_while_idle(self):
        s = self.s
        s.call("Claim", SELF)
        s.reader("unplug")
        s.quiet(0.2)
        s.until(s.post("Release"), "Release")
        s.reader("plug")
        s.quiet(0.3)
        self.assert_usable()

    def test_lost_at_every_open_command(self):
        """The reader vanishes under any command of an OPEN; the next OPEN works."""
        s = self.s
        for op, nth in (("06", 1), ("5b", 1), ("01", 1), ("19", 1), ("1a", 1), ("06", 2), ("75", 1), ("6f", 1),
                        ("02", 1), ("02", 2)):
            with self.subTest(op=op, nth=nth):
                s.until(s.find_default, "a reader")
                s.reader(f"fail {op} {nth}")
                self.assertIsNotNone(s.until(s.post("Claim", SELF), "Claim")[1])
                s.quiet(0.8)
                self.assert_usable()

    # --- soak ---

    def test_soak(self):
        """Random touches, sleeps, cancels, faults and unplugs. Whatever happens,
        a wrong finger never matches and a new client can always verify."""
        s, rand, trail = self.s, random.Random(OPTIONS.seed), []

        def attempt(method, params=None):
            return s.until(s.post(method, params), method, 20)
        try:
            for _ in range(OPTIONS.soak):
                finger = rand.choice((1, 1, 2, 3))
                s.until(s.find_default, "a reader")
                s.events.clear()
                trail.append([finger])
                if attempt("Claim", SELF)[1] is None and attempt("VerifyStart", ANY)[1] is None:
                    for _ in range(rand.randint(1, 5)):
                        act = rand.choice(("touch", "touch", "tap", "sleep keep", "sleep reset", "sleep replug",
                                           "unplug", "fail", "cut", "break", "refuse", "wait", "stop"))
                        trail[-1].append(act)
                        if act in ("touch", "tap"):
                            s.reader(f"touch {finger} {300 if act == 'touch' else rand.randint(5, 80)} "
                                     f"{rand.randint(-30, 30)} {rand.randint(-12, 12)}")
                        elif act.startswith("sleep"):
                            s.sleep(act.split()[1])
                        elif act == "unplug":
                            s.reader("unplug")
                            s.quiet(rand.random() / 5)
                            s.reader("plug")
                        elif act in ("fail", "cut", "break", "refuse"):
                            s.reader(f"{act} {rand.choice(('02', '39', '04', '51', '06', '5b', '52'))} 1")
                        elif act == "stop":
                            break
                        s.quiet(rand.choice((0, 0.05, 0.15, 0.3)))
                    attempt("VerifyStop")
                attempt("Release")
                s.quiet(0.1)
                if finger != 1:
                    self.assertNotIn(MATCH, s.events)
                s.reader("fail 00 0")
                s.reader("cut 00 0")
                s.reader("break 00 0")
                s.reader("refuse 00 0")
                s.reader("plug")
                s.quiet(0.75)
                self.assert_usable()
        except BaseException:
            print("soak seed", OPTIONS.seed, "round", len(trail), trail[-1:], file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--library", required=True)
    parser.add_argument("--reader", required=True)
    parser.add_argument("--soak", type=int, default=10)
    parser.add_argument("--seed", type=int, default=88)
    parser.add_argument("--jobs", type=int, default=6, help="processes to share the tests between")
    OPTIONS, rest = parser.parse_known_args()
    names = unittest.TestLoader().getTestCaseNames(Emulated)
    if not rest and OPTIONS.jobs > 1:
        # The soak is the longest test, so it gets a process to itself.
        others = [name for name in names if name != "test_soak"]
        shares = [["test_soak"], *(others[i::OPTIONS.jobs - 1] for i in range(OPTIONS.jobs - 1))]
        running = [subprocess.Popen([sys.executable, *sys.argv, *(f"Emulated.{name}" for name in share)])
                   for share in shares if share]
        sys.exit(any([process.wait() for process in running]))
    unittest.main(argv=[sys.argv[0], *rest], warnings="ignore")

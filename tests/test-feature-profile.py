"""Fixed producer certification and non-writing check behavior; no private inputs."""
import importlib.util
from fractions import Fraction as F
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools/generate-feature-profile.py'
HEADER = Path('drivers/validity-0088/validity-feature-profile-data.h')
spec = importlib.util.spec_from_file_location('feature_profile', SCRIPT)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def refused(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('ambiguous rounding interval accepted')


# Once imported, the mathematical producer must not read even the checked-in data.
active = False


def no_inputs(event, args):
    if active and event == 'open':
        raise AssertionError('producer tried to open a file')


sys.addaudithook(no_inputs)
active = True
a, b = p.generate(), p.generate()
active = False
assert a == b
x = a['arrays']
assert [len(x[k]) for k in ('orientation_weights', 'cos', 'sin', 'regions', 'pairs')] == [49, 360, 360, 29, 128]
assert a['profile_id'] == 'independent-gaussian-sigma5over2-lcg1024-v1'
assert x['orientation_weights'][48] == 5
assert p.negative_exp_bounds(F(0)) == (F(1), F(1))
assert p.pi_bounds()[1] - p.pi_bounds()[0] < F(1, 10**45)
assert [x['cos'][i] for i in (0, 90, 180, 270)] == [65536, 0, -65536, 0]
assert [x['sin'][i] for i in (0, 90, 180, 270)] == [0, 65536, 0, -65536]
assert x['sin'][30] == x['cos'][60] == 32768
assert all(x['sin'][i] == x['cos'][(90-i) % 360] for i in range(360))
assert a['seed64'][0] == 221680323 >> 16
assert len(set(map(tuple, x['regions']))) == 29
assert all(x['pairs'][i+1] == [v+1 for v in x['pairs'][i]] for i in range(0, 128, 2))
assert p.integer_cell(F(-2), F(-2)) == -2
refused(p.integer_cell, F(1, 2), F(1, 2))
refused(p.integer_cell, F(-1, 2), F(-1, 2))
refused(p.integer_cell, F(0), F(1))
assert p.binary64_cell(F(1), F(1)) == 0x3ff0000000000000
refused(p.binary64_cell, F(1)+F(1, 1 << 53), F(1)+F(1, 1 << 53))
expected = p.render(a).encode('ascii')
assert expected == (ROOT / HEADER).read_bytes()

# An isolated copy proves the CLI needs no source arrays and check never repairs
# missing/stale data. Only the explicit write mode creates or replaces it.
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    script = root / 'tools/generate-feature-profile.py'
    script.parent.mkdir()
    script.write_bytes(SCRIPT.read_bytes())
    target = root / HEADER
    target.parent.mkdir(parents=True)

    def run(*args):
        return subprocess.run([sys.executable, '-I', '-B', str(script), *args],
                              cwd=root, capture_output=True, timeout=10)

    assert run('--check').returncode == 1 and not target.exists()
    assert run('--write').returncode == 0 and target.read_bytes() == expected
    assert run('--check').returncode == 0 and target.read_bytes() == expected
    target.write_bytes(b'stale\n')
    assert run('--check').returncode == 1 and target.read_bytes() == b'stale\n'
    assert run().returncode == 2 and target.read_bytes() == b'stale\n'
    assert run('--write', '--check').returncode == 2 and target.read_bytes() == b'stale\n'
    assert run('--write', '--unknown').returncode == 2 and target.read_bytes() == b'stale\n'
print('feature-profile: PASS')

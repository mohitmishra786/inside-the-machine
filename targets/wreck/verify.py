"""wreck must not start, and only its header may differ from the program before."""
import subprocess


def verify(out, spec, expect):
    try:
        subprocess.run([out / "wreck"], capture_output=True, input=b"", timeout=10)
        started = True
    except OSError:
        started = False
    expect("wreck does not start", started, False)
    a, b = (out / "wreck").read_bytes(), (out / "wreck.whole").read_bytes()
    expect("only the header differs", a[64:] == b[64:] and len(a) == len(b))

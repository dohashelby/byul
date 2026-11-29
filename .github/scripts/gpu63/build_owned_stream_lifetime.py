"""Emit a reproducible source image for the retained GPU audit launcher."""

from pathlib import Path
import hashlib


DIRECTORY = Path(__file__).resolve().parent
FILES = (
    "cloud_owned_stream_lifetime.py", "owned_tcp_diag.py", "owned_stream_poll.py",
    "owned_stream_observer.py", "owned_stream_probe_observer.py", "owned_stream_usercustomize.py",
    "owned_stream_result.py", "owned_lifetime_assessment.py",
)


def main():
    sources = {name: (DIRECTORY / name).read_bytes() for name in FILES}
    for name, raw in sources.items():
        compile(raw, name, "exec")
    print("SOURCES =", repr(sources))
    print("MANIFEST =", repr({name: hashlib.sha256(raw).hexdigest() for name, raw in sources.items()}))
    print("""import hashlib, runpy, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="byul-owned-stream-source-") as directory:
    root=Path(directory)
    for filename, raw in SOURCES.items():
        path=root/filename
        path.write_bytes(raw)
        if hashlib.sha256(path.read_bytes()).hexdigest()!=MANIFEST[filename]:
            raise ValueError("staged source digest changed")
    sys.path.insert(0,str(root))
    runpy.run_module("cloud_owned_stream_lifetime",run_name="__main__")
""")


if __name__ == "__main__":
    main()

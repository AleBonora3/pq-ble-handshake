"""Compare Central timings on the Windows Python/C mock ATT link at MTU 247."""

import argparse
from _ctypes import FreeLibrary
from ctypes import c_void_p
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from src.central.measurement import Recorder
from src.common.resume_store import TicketStore
from src.common.v13 import Credential
from tests import test_v12, test_v13


class BuildDirectory:
    def __init__(self, path):
        self.path = Path(path)

    def mktemp(self, name):
        directory = self.path / name
        directory.mkdir()
        return directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=20)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")

    with TemporaryDirectory(prefix="pqble-mock-") as directory:
        build = BuildDirectory(directory)
        libraries = []
        credential = Credential(test_v13.RECORD)
        try:
            baseline = test_v12.load_native(build, "v12")
            libraries.append(baseline)
            current = test_v12.load_native(build, "v13")
            libraries.append(current)
            current.test_credential.argtypes = [c_void_p]
            baseline.test_boot()
            current.test_boot()
            if current.test_credential(test_v13.RECORD):
                raise RuntimeError("native synthetic credential rejected")
            v12_link = test_v12.Link(baseline, 247)
            v13_link = test_v13.V13Link(current, 247)
            v12_store = TicketStore(build.path / "v12_tickets")
            v13_store = TicketStore(build.path / "v13_tickets")
            runs = {
                "v1.2": (v12_link, lambda full: test_v12.run(v12_link, v12_store, full=full)),
                "v1.3": (v13_link, lambda full: test_v13.run(v13_link, v13_store, credential, full=full)),
            }
            times = {(profile, path): [] for profile in runs for path in ("full", "resume")}
            for index in range(args.samples + 1):
                profiles = list(runs) if index % 2 == 0 else list(reversed(runs))
                for profile in profiles:
                    link, run = runs[profile]
                    for path in ("full", "resume"):
                        with Recorder().activate() as recorder:
                            result = run(path == "full")
                        if (result.path, result.app_secure, result.rounds) != (path, True, 2):
                            raise RuntimeError(f"unexpected {profile} {path} outcome")
                        if index:
                            marks = {entry["name"]: entry["offset_ns"] for entry in recorder.events}
                            times[profile, path].append(
                                (marks["app_secure"] - marks["security_ready_attested"]) / 1e6)
                        link.disconnect()
                        link.connect()
            for (profile, path), samples in times.items():
                print(f"{profile} {path} n={len(samples)} median={median(samples):.3f} ms "
                      f"min={min(samples):.3f} ms max={max(samples):.3f} ms")
        finally:
            credential.clear()
            for lib in libraries:
                lib.test_boot()
                FreeLibrary(lib._handle)


if __name__ == "__main__":
    main()

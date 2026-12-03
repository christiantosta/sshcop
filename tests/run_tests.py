import argparse
import sys
from pathlib import Path
import pytest

TESTS_DIR = Path(__file__).resolve().parent

SECURITY_TESTS = [
    TESTS_DIR / "test_sast.py",
    TESTS_DIR / "test_sca.py",
    TESTS_DIR / "test_sbom.py",
]

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run SAST, SCA, and PEP 770 SBOM generation security suite."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--online",
        action="store_false",
        dest="offline",
        help="Run all tests including online checks (default).",
    )
    group.add_argument(
        "--offline",
        action="store_true",
        dest="offline",
        help="Skip tests marked as 'online'.",
    )
    args = parser.parse_args()

    for test_file in SECURITY_TESTS:
        pytest_args = ["-v", str(test_file)]
        if args.offline:
            pytest_args.extend(["-m", "not online"])

        exit_code = pytest.main(pytest_args)

        if exit_code not in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
            return int(exit_code)

    return 0


if __name__ == "__main__":
    sys.exit(main())

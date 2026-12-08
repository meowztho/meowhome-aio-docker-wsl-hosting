"""Run the Linux release checks from the repository root."""

import argparse
import os
import sys
import unittest
from pathlib import Path


class OperatorLoader(unittest.TestLoader):
    """Omit only declared full-suite fixtures unavailable to this operator."""

    def __init__(self):
        super().__init__()
        self.full_profile_only = 0

    @staticmethod
    def requires_full_profile(test):
        return (getattr(test, "__unittest_skip__", False)
                and getattr(test, "__unittest_skip_why__", "").startswith("full profile: "))

    def getTestCaseNames(self, test_case_class):
        names = super().getTestCaseNames(test_case_class)
        if self.requires_full_profile(test_case_class):
            self.full_profile_only += len(names)
            return []
        selected = [name for name in names
                    if not self.requires_full_profile(getattr(test_case_class, name))]
        self.full_profile_only += len(names) - len(selected)
        return selected


def run_suite(suite):
    collected = suite.countTestCases()
    if collected == 0:
        print("No regression tests collected.", file=sys.stderr)
        return False
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"Collected {collected}, ran {result.testsRun}, skipped {len(result.skipped)}.", file=sys.stderr)
    if result.testsRun != collected or result.skipped or result.expectedFailures:
        print("Incomplete regression run. Every collected case must execute and pass.", file=sys.stderr)
        return False
    return result.wasSuccessful()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("operator", "full"))
    profile = parser.parse_args().profile
    if sys.platform != "linux":
        parser.error("use a Linux or WSL checkout with POSIX permissions")
    if profile == "operator":
        if os.geteuid() == 0:
            parser.error("run the operator checks as a normal Linux user")
        os.environ.pop("MEOWHOME_DOCKER_TESTS", None)
        loader = OperatorLoader()
    else:
        if os.geteuid() != 0:
            parser.error("run the full suite as root for ownership and mount namespace checks")
        os.environ["MEOWHOME_DOCKER_TESTS"] = "1"
        loader = unittest.TestLoader()
    root = Path(__file__).resolve().parents[1]
    suite = loader.discover(str(root / "tests"), top_level_dir=str(root))
    if profile == "operator":
        print(f"Assigned to the full profile only: {loader.full_profile_only}.", file=sys.stderr)
    return 0 if run_suite(suite) else 1


if __name__ == "__main__":
    sys.exit(main())

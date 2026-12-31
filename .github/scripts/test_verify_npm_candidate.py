"""Unit tests for verify-npm-candidate.py VERIFICATION.txt validation."""

import importlib.util
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).with_name("verify-npm-candidate.py")


def load_verify_module():
    spec = importlib.util.spec_from_file_location("verify_npm_candidate", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify_npm_candidate = load_verify_module()

VALID_REVISION = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
OTHER_REVISION = "0123456789abcdef0123456789abcdef01234567"


class VerificationRecordTests(unittest.TestCase):
    def test_module_imports_without_running_main(self):
        self.assertTrue(callable(verify_npm_candidate.is_valid_full_verification))
        self.assertTrue(callable(verify_npm_candidate.main))

    def test_accepts_legacy_full_format(self):
        content = (
            f"Verification mode: full\n"
            f"Git revision: {VALID_REVISION}\n"
            "Installed package consumer: passed\n"
            "Installed example suites: all\n"
        ).encode()
        self.assertTrue(
            verify_npm_candidate.is_valid_full_verification(content, VALID_REVISION)
        )

    def test_accepts_current_full_format(self):
        content = (
            f"Verification mode: full\n"
            f"Git revision: {VALID_REVISION}\n"
            "Installed package consumer: passed (npm + pnpm)\n"
            "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
        ).encode()
        self.assertTrue(
            verify_npm_candidate.is_valid_full_verification(content, VALID_REVISION)
        )

    def test_rejects_mixed_legacy_and_current_formats(self):
        cases = [
            (
                "legacy consumer with current suites",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
            (
                "current consumer with legacy suites",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all\n"
                ).encode(),
            ),
        ]
        for label, content in cases:
            with self.subTest(label=label):
                self.assertFalse(
                    verify_npm_candidate.is_valid_full_verification(
                        content, VALID_REVISION
                    )
                )

    def test_rejects_non_full_modes_and_wrong_revisions(self):
        cases = [
            (
                "scoped mode legacy",
                (
                    f"Verification mode: scoped\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed\n"
                    "Installed example suites: all\n"
                ).encode(),
            ),
            (
                "scoped mode current",
                (
                    f"Verification mode: scoped\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
            (
                "wrong revision legacy",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {OTHER_REVISION}\n"
                    "Installed package consumer: passed\n"
                    "Installed example suites: all\n"
                ).encode(),
            ),
            (
                "wrong revision current",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {OTHER_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
        ]
        for label, content in cases:
            with self.subTest(label=label):
                self.assertFalse(
                    verify_npm_candidate.is_valid_full_verification(
                        content, VALID_REVISION
                    )
                )

    def test_rejects_partial_suites_and_altered_lines(self):
        cases = [
            (
                "deferred suites",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: deferred\n"
                ).encode(),
            ),
            (
                "single suite subset",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: create-order\n"
                ).encode(),
            ),
            (
                "incomplete current suites",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd)\n"
                ).encode(),
            ),
            (
                "npm-only consumer",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
            (
                "failed consumer",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: failed\n"
                    "Installed example suites: all\n"
                ).encode(),
            ),
            (
                "extra line appended",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                    "Extra: unexpected\n"
                ).encode(),
            ),
            (
                "missing trailing newline",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)"
                ).encode(),
            ),
            (
                "extra trailing newline",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n\n"
                ).encode(),
            ),
            (
                "crlf line endings",
                (
                    f"Verification mode: full\r\n"
                    f"Git revision: {VALID_REVISION}\r\n"
                    "Installed package consumer: passed (npm + pnpm)\r\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\r\n"
                ).encode(),
            ),
            (
                "trailing whitespace on line",
                (
                    f"Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed (npm + pnpm) \n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
            (
                "leading whitespace",
                (
                    f" Verification mode: full\n"
                    f"Git revision: {VALID_REVISION}\n"
                    "Installed package consumer: passed\n"
                    "Installed example suites: all\n"
                ).encode(),
            ),
            (
                "reordered lines",
                (
                    f"Git revision: {VALID_REVISION}\n"
                    "Verification mode: full\n"
                    "Installed package consumer: passed (npm + pnpm)\n"
                    "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
                ).encode(),
            ),
            ("empty bytes", b""),
            ("invalid utf-8", b"\xff\xfe"),
        ]
        for label, content in cases:
            with self.subTest(label=label):
                self.assertFalse(
                    verify_npm_candidate.is_valid_full_verification(
                        content, VALID_REVISION
                    )
                )

    def test_rejects_invalid_types_and_revisions(self):
        valid_text = (
            f"Verification mode: full\n"
            f"Git revision: {VALID_REVISION}\n"
            "Installed package consumer: passed (npm + pnpm)\n"
            "Installed example suites: all (starter npm/pnpm Node+workerd, create-order)\n"
        )
        self.assertFalse(
            verify_npm_candidate.is_valid_full_verification(valid_text, VALID_REVISION)
        )
        self.assertFalse(
            verify_npm_candidate.is_valid_full_verification(None, VALID_REVISION)
        )
        for bad_revision in (
            "",
            "abc123",
            VALID_REVISION.upper(),
            f"{VALID_REVISION}\n",
            None,
        ):
            with self.subTest(bad_revision=bad_revision):
                content = (
                    f"Verification mode: full\n"
                    f"Git revision: {bad_revision}\n"
                    "Installed package consumer: passed\n"
                    "Installed example suites: all\n"
                ).encode()
                self.assertFalse(
                    verify_npm_candidate.is_valid_full_verification(
                        content, bad_revision
                    )
                )


if __name__ == "__main__":
    unittest.main()

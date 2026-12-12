# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 The GLASSCAGE Authors
"""Defects found by the first mypy run that actually checked the package.

Until the bundled labs were excluded, `mypy glasscage` stopped at "Duplicate module named
app" and checked nothing. Its first real run reported 51 errors. Most were annotations;
two were behaviour defects, pinned here, and the Driver protocol was tightened so the
REST and chat drivers satisfy it as written.
"""

from __future__ import annotations

import pathlib
import unittest

from glasscage.config import validate_target_config
from glasscage.errors import ConfigError
from glasscage.target import HTTPChatTarget
from glasscage.targets.chat import ChatDriver
from glasscage.targets.driver import Driver
from glasscage.targets.rest import RestDriver, RestTarget

ROOT = pathlib.Path(__file__).resolve().parent.parent


class RetrySettingsTest(unittest.TestCase):
    """`max_retries: -1` passed validation; `send()` then made no attempt and failed with
    UnboundLocalError instead of reporting a configuration error."""

    def test_negative_max_retries_is_refused(self):
        with self.assertRaises(ConfigError):
            validate_target_config({"url": "mock://target", "max_retries": -1})

    def test_negative_backoff_base_is_refused(self):
        with self.assertRaises(ConfigError):
            validate_target_config({"url": "mock://target", "backoff_base": -2})

    def test_zero_is_still_accepted(self):
        cfg = {"url": "mock://target", "max_retries": 0, "backoff_base": 0}
        self.assertEqual(validate_target_config(dict(cfg)), cfg)


class CalibratedSeverityRenderingTest(unittest.TestCase):
    """kb.enrich stores the calibrated severity as a string such as "CRITICAL"
    (tests/test_kb_enrichment.py), but the HTML report read `.severity` off that string,
    so the Knowledge Base tab always rendered "Bounty-calibrated severity:" with no value."""

    def test_html_report_renders_the_string(self):
        source = (ROOT / "glasscage" / "report.py").read_text(encoding="utf-8")
        self.assertNotIn("cbh_severity_calibration.severity", source)
        self.assertIn("String(f.cbh_severity_calibration)", source)


class DriverProtocolTest(unittest.TestCase):
    """ADR 0005: every driver declares the target it drives. The drivers expose it as a
    read-only property, so the protocol now declares it read-only too."""

    def test_chat_and_rest_drivers_conform(self):
        chat = ChatDriver(HTTPChatTarget({"url": "mock://chat"}))
        rest = RestDriver(RestTarget("https://api.example.test"))
        self.assertIsInstance(chat, Driver)
        self.assertIsInstance(rest, Driver)
        self.assertIsNotNone(chat.target)
        self.assertIsNotNone(rest.target)


if __name__ == "__main__":
    unittest.main()

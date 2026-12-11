import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Pattern


@dataclass
class DLPResult:
    """Structured audit record returned by Layer 1 & Layer 4."""
    original_text: str
    sanitized_text: str
    violations_detected: List[str] = field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def is_compliant(self) -> bool:
        """True if no sensitive PII or secrets were exposed."""
        return len(self.violations_detected) == 0


class POPIAScrubber:
    """
    Layer 1 (Input) & Layer 4 (Output) Data Loss Prevention (DLP) Engine.
    Detects and masks South African PII and system credentials in microseconds.
    """

    def __init__(self) -> None:
        # Pre-compile regex rules once at startup for sub-millisecond performance.
        # Ordered from longest/most specific patterns to shorter patterns to avoid overlaps.
        self._dlp_rules: Dict[str, Pattern[str]] = {
            "INTERNAL_API_OR_BOT_TOKEN": re.compile(
                r"\b(?:sk-[a-zA-Z0-9]{20,}|\d{8,10}:[a-zA-Z0-9_-]{35}|ghp_[a-zA-Z0-9]{36})\b"
            ),
            "PAYMENT_CARD_NUMBER": re.compile(
                r"\b(?:\d{4}[-\s]?){3}\d{4}\b"
            ),
                       "SA_ID_NUMBER": re.compile(
                r"\b\d{6}[-\s]?\d{4}[-\s]?[01]8\d\b"
            ),
            "SA_PHONE_NUMBER": re.compile(
                r"(?:\+27|0)[-\s]?[678]\d[-\s]?\d{3}[-\s]?\d{4}\b"
            ),

        }

    def scan_and_mask(self, text: str) -> DLPResult:
        """Scans text for POPIA-protected PII and secrets, masking any matches."""
        start_clock = time.perf_counter()

        sanitized = text
        triggered_rules: List[str] = []

        for rule_name, compiled_pattern in self._dlp_rules.items():
            if compiled_pattern.search(sanitized):
                triggered_rules.append(rule_name)
                sanitized = compiled_pattern.sub(f"[MASKED_{rule_name}]", sanitized)

        elapsed_ms = (time.perf_counter() - start_clock) * 1000

        return DLPResult(
            original_text=text,
            sanitized_text=sanitized,
            violations_detected=triggered_rules,
            latency_ms=round(elapsed_ms, 4),
        )


# Run a quick test when executing this file directly
if __name__ == "__main__":
    dlp_engine = POPIAScrubber()

    test_ticket = (
        "Hi IT Support, please update client profile for ID 9208155094087 "
        "and call them on 082 555 1234. Their corporate card is 4532-0151-1283-0366 "
        "and the webhook token is 7123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw."
    )


    audit = dlp_engine.scan_and_mask(test_ticket)

    print("=== LAYER 1: POPIA & DLP AUDIT LOG ===")
    print(f"Compliant:   {audit.is_compliant}")
    print(f"Violations:  {audit.violations_detected}")
    print(f"Scan Speed:  {audit.latency_ms} ms")
    print(f"Clean Text:  {audit.sanitized_text}")


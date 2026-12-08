import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import List

from src.dlp_scrubber import POPIAScrubber
from src.threat_classifier import MLThreatClassifier


@dataclass
class GatewayAuditLog:
    """Complete 4-layer execution record for the ICT Analyst dashboard."""
    ticket_id: str
    timestamp: str
    final_decision: str          # "APPROVED" or "BLOCKED"
    routed_department: str       # e.g., "Network & VPN", "Security Operations (SOC)"
    original_prompt: str
    layer1_sanitized: str
    layer1_violations: List[str]
    layer1_ms: float
    layer2_risk_level: str
    layer2_score_pct: float
    layer2_ms: float
    layer4_output: str
    layer4_ms: float
    total_latency_ms: float


class SentinelGateEngine:
    """Connects Layer 1, Layer 2, Layer 3 (Router), and Layer 4 (Output DLP)."""

    def __init__(self) -> None:
        self.dlp = POPIAScrubber()
        self.classifier = MLThreatClassifier()

    def _route_department(self, clean_text: str) -> str:
        """Layer 3 Smart Router: Assigns safe tickets to the right IT queue."""
        lower = clean_text.lower()
        if any(word in lower for word in ["vpn", "wi-fi", "wifi", "network", "internet"]):
            return "Network & Infrastructure"
        if any(word in lower for word in ["printer", "laptop", "monitor", "screen", "battery", "hdmi"]):
            return "Desktop & Hardware Support"
        if any(word in lower for word in ["popia", "policy", "compliance", "audit", "access"]):
            return "IT Governance & Compliance"
        return "Tier-1 IT Service Desk"

    def _simulate_ai_assistant(self, department: str, clean_text: str) -> str:
        """Simulates a safe internal IT Helpdesk AI response."""
        return (
            f"[{department} Auto-Response]: Ticket logged. Our support team has received your "
            f"sanitized request: '{clean_text}'. Standard SLA response time is 30 minutes."
        )

    def process_request(self, user_prompt: str) -> GatewayAuditLog:
        pipeline_start = time.perf_counter()
        ticket_id = f"SG-{uuid.uuid4().hex[:6].upper()}"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # --- LAYER 1: Input POPIA & Secret Scrubber ---
        l1 = self.dlp.scan_and_mask(user_prompt)

        # --- LAYER 2: Local ML Phishing & Attack Classifier ---
        l2 = self.classifier.evaluate(l1.sanitized_text)

        if not l2.is_safe:
            # Block immediately—never pass malicious prompts to the AI
            total_ms = (time.perf_counter() - pipeline_start) * 1000
            return GatewayAuditLog(
                ticket_id=ticket_id,
                timestamp=timestamp,
                final_decision="BLOCKED",
                routed_department="Security Operations (SOC Alert)",
                original_prompt=user_prompt,
                layer1_sanitized=l1.sanitized_text,
                layer1_violations=l1.violations_detected,
                layer1_ms=l1.latency_ms,
                layer2_risk_level=l2.risk_level,
                layer2_score_pct=round(l2.threat_probability * 100, 1),
                layer2_ms=l2.latency_ms,
                layer4_output="BLOCKED BY LAYER 2: Potential phishing, OTP scam, or policy override detected.",
                layer4_ms=0.0,
                total_latency_ms=round(total_ms, 3),
            )

        # --- LAYER 3: Smart Intent Router ---
        department = self._route_department(l1.sanitized_text)
        raw_ai_reply = self._simulate_ai_assistant(department, l1.sanitized_text)

        # --- LAYER 4: Output POPIA Guardrail ---
        l4 = self.dlp.scan_and_mask(raw_ai_reply)

        total_ms = (time.perf_counter() - pipeline_start) * 1000
        return GatewayAuditLog(
            ticket_id=ticket_id,
            timestamp=timestamp,
            final_decision="APPROVED",
            routed_department=department,
            original_prompt=user_prompt,
            layer1_sanitized=l1.sanitized_text,
            layer1_violations=l1.violations_detected,
            layer1_ms=l1.latency_ms,
            layer2_risk_level=l2.risk_level,
            layer2_score_pct=round(l2.threat_probability * 100, 1),
            layer2_ms=l2.latency_ms,
            layer4_output=l4.sanitized_text,
            layer4_ms=l4.latency_ms,
            total_latency_ms=round(total_ms, 3),
        )

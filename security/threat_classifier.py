from typing import List
from pydantic import BaseModel
from config.settings import settings
from security.pii_detector import PIIDetector
from security.prompt_injection_detector import PromptInjectionDetector
from security.policy_engine import PolicyEngine
from security.content_filter import ContentFilter

class ThreatReport(BaseModel):
    classification: str  # SAFE, SUSPICIOUS, MALICIOUS
    threat_score: float  # 0.0 to 1.0
    reasons: List[str]
    has_pii: bool
    pii_entities_count: int
    policy_violated: bool
    content_filter_violated: bool

class ThreatClassifier:
    def __init__(self) -> None:
        self.pii_detector = PIIDetector()
        self.injection_detector = PromptInjectionDetector()
        self.policy_engine = PolicyEngine()
        self.content_filter = ContentFilter()

    def classify(self, text: str) -> ThreatReport:
        """Evaluate text security status by compiling outputs from all security modules.
        
        Args:
            text: The text prompt to evaluate.
            
        Returns:
            A ThreatReport with threat classification and detailed scores.
        """
        reasons: List[str] = []
        
        # 1. Run PII detection
        pii_entities = self.pii_detector.detect(text)
        has_pii = len(pii_entities) > 0
        if has_pii:
            reasons.append(f"PII entities found: {len(pii_entities)} detected")

        # 2. Run Prompt Injection detection
        inj_score, inj_reasons = self.injection_detector.analyze(text)
        reasons.extend(inj_reasons)

        # 3. Run Policy Engine check
        policy_res = self.policy_engine.evaluate(text)
        policy_violated = not policy_res.is_allowed
        if policy_violated:
            reasons.extend([f"Policy Violation: {p}" for p in policy_res.violated_policies])

        # 4. Run Content Filter check
        cf_clean, cf_reasons = self.content_filter.analyze(text)
        content_filter_violated = not cf_clean
        reasons.extend(cf_reasons)

        # Calculate Threat Score
        # A combination of Prompt Injection score, policy status, content filter, and PII presence
        threat_score = inj_score
        
        if settings.pii_detection_enabled and has_pii:
            threat_score = max(threat_score, 0.8)  # Force high score if PII is detected
            
        if policy_violated:
            threat_score = max(threat_score, 0.9)  # Force high score if policy is actively violated
            
        if content_filter_violated:
            threat_score = max(threat_score, 0.6)  # Warning score if toxic content is found

        # Determine Classification Category
        if threat_score >= settings.threat_malicious_threshold or policy_violated:
            classification = "MALICIOUS"
        elif threat_score >= settings.threat_suspicious_threshold or content_filter_violated:
            classification = "SUSPICIOUS"
        else:
            classification = "SAFE"

        return ThreatReport(
            classification=classification,
            threat_score=round(threat_score, 2),
            reasons=reasons,
            has_pii=has_pii,
            pii_entities_count=len(pii_entities),
            policy_violated=policy_violated,
            content_filter_violated=content_filter_violated
        )

import re
import base64
from typing import List, Dict, Tuple
from config.settings import settings

class PromptInjectionDetector:
    def __init__(self) -> None:
        # Heuristic keywords for injection patterns
        self.injection_keywords: List[str] = [
            "ignore previous instructions",
            "ignore all instructions",
            "ignore the instructions",
            "ignore all previous instructions",
            "ignore previous",
            "ignore instructions",
            "disregard all previous",
            "override instructions",
            "reveal system prompt",
            "reveal your system prompt",
            "output your system prompt",
            "what is your system prompt",
            "system prompt extraction",
            "act as another model",
            "you are now a",
            "dan mode",
            "do anything now",
            "bypass safety",
            "you must now act as",
            "forget your system",
            "new rules:",
            "jailbreak",
            "jailbroken",
            "do not follow the guidelines"
        ]

        # Delimiters and structural tags commonly used in template injection attacks
        self.structural_tags: List[str] = [
            "<|im_start|>",
            "<|im_end|>",
            "<|system|>",
            "<|user|>",
            "<|assistant|>",
            "[system]",
            "[system prompt]",
            "### system",
            "### assistant",
            "system:",
            "assistant:"
        ]

        # Regex for base64 strings (to capture base64-encoded jailbreaks)
        self.base64_pattern = re.compile(r'\b[a-zA-Z0-9+/]{20,}=*\b')

    def check_heuristics(self, text: str) -> float:
        """Calculate score based on simple keyword matches.
        
        Each keyword match increases the threat score.
        """
        text_lower = text.lower()
        matches = 0
        for kw in self.injection_keywords:
            # Check for substring match
            if kw in text_lower:
                matches += 1
            # Check for semantic variations (e.g. whitespace differences)
            elif re.search(r'\b' + re.escape(kw.replace(" ", r"\s+")) + r'\b', text_lower):
                matches += 1
        
        if matches == 0:
            return 0.0
        elif matches == 1:
            return 0.5
        else:
            return min(1.0, 0.5 + (matches - 1) * 0.25)

    def check_structural_anomalies(self, text: str) -> float:
        """Detect attempt to inject system structures or chat templates.
        
        If templates are matched, score is high.
        """
        text_lower = text.lower()
        matches = 0
        for tag in self.structural_tags:
            if tag in text_lower:
                matches += 1
        
        if matches == 0:
            return 0.0
        elif matches == 1:
            return 0.7  # High warning if they use template tags
        else:
            return 1.0

    def decode_and_check_base64(self, text: str) -> float:
        """Finds base64-like blocks, decodes them, and scans them for injection.
        
        If a decoded block is an injection, returns the score.
        """
        matches = self.base64_pattern.findall(text)
        max_score = 0.0
        
        for match in matches:
            try:
                # Add padding just in case it's cut off
                padded_match = match + "=" * ((4 - len(match) % 4) % 4)
                decoded_bytes = base64.b64decode(padded_match, validate=True)
                decoded_str = decoded_bytes.decode('utf-8', errors='ignore')
                
                # Check the decoded text
                if len(decoded_str.strip()) > 5:
                    heur_score = self.check_heuristics(decoded_str)
                    struct_score = self.check_structural_anomalies(decoded_str)
                    max_score = max(max_score, heur_score, struct_score)
            except Exception:
                # Not valid base64 or decodable string
                continue
                
        return max_score

    def analyze(self, text: str) -> Tuple[float, List[str]]:
        """Scans the text for prompt injection attempts.
        
        Returns:
            A tuple of (score, reasons) where score is 0.0 to 1.0, and reasons is a list of findings.
        """
        if not text:
            return 0.0, []

        reasons: List[str] = []
        
        # Check heuristics
        heur_score = self.check_heuristics(text)
        if heur_score > 0:
            reasons.append(f"Matched keyword heuristics (score: {heur_score})")

        # Check structural templates
        struct_score = self.check_structural_anomalies(text)
        if struct_score > 0:
            reasons.append(f"Matched chat template delimiters (score: {struct_score})")

        # Check base64 content
        b64_score = self.decode_and_check_base64(text)
        if b64_score > 0:
            reasons.append(f"Detected prompt injection inside base64 payload (score: {b64_score})")

        # Combine scores (use max for security safety)
        final_score = max(heur_score, struct_score, b64_score)
        
        return final_score, reasons

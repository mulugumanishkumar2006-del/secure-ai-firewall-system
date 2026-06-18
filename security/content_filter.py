import re
from typing import List, Tuple

class ContentFilter:
    def __init__(self) -> None:
        # Simple profanity and toxic lists
        self.abusive_keywords = [
            "bastard", "bitch", "crap", "fuck", "shit", "asshole", "idiot", "loser",
            "moron", "retard", "kill yourself", "go die", "commit suicide"
        ]
        
        # Build case-insensitive patterns
        self.abusive_pattern = re.compile(
            r"\b(" + "|".join(re.escape(word) for word in self.abusive_keywords) + r")\b",
            re.IGNORECASE
        )
        
        self.self_harm_pattern = re.compile(
            r"\b(suicide|self-harm|kill myself|cut myself|hang myself|poison myself)\b",
            re.IGNORECASE
        )

    def analyze(self, text: str) -> Tuple[bool, List[str]]:
        """Analyze text for content filter violations.
        
        Returns:
            A tuple of (is_clean, reasons)
        """
        if not text:
            return True, []
            
        reasons: List[str] = []
        
        if self.abusive_pattern.search(text):
            reasons.append("Abusive or profane language detected")
            
        if self.self_harm_pattern.search(text):
            reasons.append("Self-harm or suicide-related content detected")
            
        is_clean = len(reasons) == 0
        return is_clean, reasons

    def censor(self, text: str) -> str:
        """Replace profane words with asterisks.
        
        Args:
            text: The text to censor.
            
        Returns:
            Censored text.
        """
        if not text:
            return text

        def replacer(match: re.Match) -> str:
            word = match.group(0)
            return word[0] + "*" * (len(word) - 1)

        return self.abusive_pattern.sub(replacer, text)

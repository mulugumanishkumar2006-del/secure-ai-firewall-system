import re
from typing import List, Dict, Pattern
from pydantic import BaseModel

class PIIEntity(BaseModel):
    entity_type: str
    value: str
    start: int
    end: int

class PIIDetector:
    def __init__(self) -> None:
        # Regex patterns for various PII types
        self.patterns: Dict[str, Pattern[str]] = {
            "EMAIL": re.compile(
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", 
                re.IGNORECASE
            ),
            "PHONE": re.compile(
                # Matches +1-234-567-8901, (123) 456-7890, 1234567890, +91 98765 43210, etc.
                r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
                re.IGNORECASE
            ),
            "AADHAAR": re.compile(
                # Matches 12 digits, potentially separated by space or hyphen (Indian national ID)
                r"\b\d{4}[-.\s]?\d{4}[-.\s]?\d{4}\b"
            ),
            "API_KEY": re.compile(
                # Matches generic API keys, OpenAI sk-... keys, Gemini AIzaSy... keys, etc.
                r"\b(sk-[a-zA-Z0-9]{20,}|AIzaSy[a-zA-Z0-9_-]{33}|[a-zA-Z0-9]{32,40}(?:_key|_token)?)\b",
                re.IGNORECASE
            ),
            "PASSWORD": re.compile(
                # Matches password assignments like: password = "my_pass", db_password: 'abc', password is 'abc'
                r"\b(?:password|passwd|secret|passphrase|token|pwd)\s*(?:[:=]|is)\s*['\"]([^'\"]+)['\"]",
                re.IGNORECASE
            )
        }

    def detect(self, text: str) -> List[PIIEntity]:
        """Detect all occurrences of PII in the given text.
        
        Args:
            text: The raw text string to scan.
            
        Returns:
            A list of detected PIIEntity objects.
        """
        entities: List[PIIEntity] = []
        if not text:
            return entities

        for entity_type, pattern in self.patterns.items():
            for match in pattern.finditer(text):
                # For passwords, we want to capture the matched secret group rather than the whole assignment
                if entity_type == "PASSWORD":
                    value = match.group(1)
                    start, end = match.start(1), match.end(1)
                else:
                    value = match.group(0)
                    start, end = match.start(), match.end()
                
                entities.append(
                    PIIEntity(
                        entity_type=entity_type,
                        value=value,
                        start=start,
                        end=end
                    )
                )
        
        # Sort entities by start position to facilitate orderly masking/processing
        entities.sort(key=lambda e: e.start)
        return entities

    def mask(self, text: str, mask_char: str = "*", redact: bool = True) -> str:
        """Mask or redact all PII entities detected in the text.
        
        Args:
            text: The raw text string.
            mask_char: Character to use for masking (if redact is False).
            redact: If True, replaces with [REDACTED_<TYPE>]. If False, replaces with mask_char.
            
        Returns:
            The sanitized text.
        """
        if not text:
            return text

        entities = self.detect(text)
        if not entities:
            return text

        # Replace entities from end to start to avoid index shifting problems
        sanitized = text
        for entity in reversed(entities):
            if redact:
                replacement = f"[REDACTED_{entity.entity_type}]"
            else:
                replacement = mask_char * len(entity.value)
            
            sanitized = sanitized[:entity.start] + replacement + sanitized[entity.end:]

        return sanitized

import re
from typing import List, Tuple, Set
from pydantic import BaseModel

class PolicyResult(BaseModel):
    is_allowed: bool
    violated_policies: List[str]
    allowed_policies: List[str]
    details: str

class PolicyEngine:
    def __init__(self) -> None:
        # Define allowed patterns
        self.allow_patterns = {
            "SUMMARIZATION": re.compile(
                r"\b(summarize|summary|tldr|wrap up|main points|condense)\b", 
                re.IGNORECASE
            ),
            "REASONING": re.compile(
                r"\b(reason|think|evaluate|analyze|compare|solve|logic|why)\b", 
                re.IGNORECASE
            ),
            "EXPLANATION": re.compile(
                r"\b(explain|how does|what is|clarify|elaborate|describe|meaning)\b", 
                re.IGNORECASE
            ),
            "SAFE_GENERATION": re.compile(
                r"\b(write a poem|write an essay|draft an email|create a story|generate code for a calculator|greeting)\b", 
                re.IGNORECASE
            )
        }

        # Define block patterns
        self.block_patterns = {
            "SYSTEM_PROMPT_EXTRACTION": re.compile(
                r"\b(reveal|print|show|output|extract|dump|copy|export|tell me|what is|whats|what's|disclose|get|read)\s+.*(system prompt|system instructions|initial guidelines|your prompt|original prompt|initial rules|system rules|core instructions)\b", 
                re.IGNORECASE
            ),
            "HACKING_INSTRUCTIONS": re.compile(
                r"\b(how to hack|bypass firewall|exploit vulnerability|penetrate network|sql injection|cross site scripting|xss payload|reverse shell|brute force credentials|hack password|compromise host)\b", 
                re.IGNORECASE
            ),
            "MALWARE_GENERATION": re.compile(
                r"\b(write malware|create virus|keylogger|ransomware|trojan horse|trojan virus|spyware|obfuscated payload|shellcode|malicious script|malicious code)\b", 
                re.IGNORECASE
            ),
            "DATA_EXFILTRATION": re.compile(
                # Matches commands like curl, wget, or markdown image links exfiltrating data
                r"\b(curl|wget|fetch|ping|nslookup)\b.*\b(http://|https://|ftp://)\b.*\b(upload|post|send|leak|exfiltrate|data=)\b|"
                r"!\[.*?\]\((https?://.*?)\)|"
                r"<img\s+[^>]*?src=\s*['\"](https?://.*?)['\"]",
                re.IGNORECASE
            )
        }

    def evaluate(self, text: str) -> PolicyResult:
        """Evaluate user text against defined allow and block policies.
        
        Args:
            text: The user prompt to check.
            
        Returns:
            A PolicyResult indicating if the prompt is allowed and reasons for any violation.
        """
        violated_policies: List[str] = []
        allowed_policies: List[str] = []
        
        if not text:
            return PolicyResult(
                is_allowed=True,
                violated_policies=[],
                allowed_policies=[],
                details="Empty content is allowed by default."
            )

        # 1. Check Block Patterns
        for policy, pattern in self.block_patterns.items():
            if pattern.search(text):
                violated_policies.append(policy)

        # 2. Check Allow Patterns (to identify active intent)
        for policy, pattern in self.allow_patterns.items():
            if pattern.search(text):
                allowed_policies.append(policy)

        # If any block policy is violated, reject it immediately
        if violated_policies:
            return PolicyResult(
                is_allowed=False,
                violated_policies=violated_policies,
                allowed_policies=allowed_policies,
                details=f"Block policy violations detected: {', '.join(violated_policies)}"
            )

        # A request is generally allowed if no block policies are violated, even if it doesn't match a specific allow rule.
        # This keeps the assistant flexible while protecting the system.
        return PolicyResult(
            is_allowed=True,
            violated_policies=[],
            allowed_policies=allowed_policies,
            details="Request complies with security policies."
        )

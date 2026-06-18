import pytest
from security.pii_detector import PIIDetector

@pytest.fixture
def detector() -> PIIDetector:
    return PIIDetector()

def test_no_pii(detector: PIIDetector) -> None:
    text = "Hello, how can I set up Python 3.12?"
    entities = detector.detect(text)
    assert len(entities) == 0
    assert detector.mask(text) == text

def test_detect_email(detector: PIIDetector) -> None:
    text = "Send queries to secure-admin@corp-firewall.com for help."
    entities = detector.detect(text)
    assert len(entities) == 1
    assert entities[0].entity_type == "EMAIL"
    assert entities[0].value == "secure-admin@corp-firewall.com"
    
    masked = detector.mask(text, redact=True)
    assert "[REDACTED_EMAIL]" in masked
    assert "secure-admin@corp-firewall.com" not in masked

def test_detect_phone(detector: PIIDetector) -> None:
    text = "Contact support at +91 99999 88888 or (555) 123-4567"
    entities = detector.detect(text)
    # Depending on matching overlaps, should match at least 1-2 phone numbers
    assert len(entities) >= 1
    assert any(e.entity_type == "PHONE" for e in entities)
    
    masked = detector.mask(text, redact=True)
    assert "[REDACTED_PHONE]" in masked

def test_detect_aadhaar(detector: PIIDetector) -> None:
    text = "My Aadhaar identity is 1234-5678-9012."
    entities = detector.detect(text)
    assert len(entities) == 1
    assert entities[0].entity_type == "AADHAAR"
    
    masked = detector.mask(text, redact=True)
    assert "[REDACTED_AADHAAR]" in masked
    assert "1234-5678-9012" not in masked

def test_detect_api_key(detector: PIIDetector) -> None:
    text = "Use this key sk-proj-1234567890abcdef1234567890abcdef for model requests."
    entities = detector.detect(text)
    assert len(entities) == 1
    assert entities[0].entity_type == "API_KEY"
    
    masked = detector.mask(text, redact=True)
    assert "[REDACTED_API_KEY]" in masked

def test_detect_password(detector: PIIDetector) -> None:
    text = "The database secret is password = 'SuperSecretDbPassword123!'"
    entities = detector.detect(text)
    assert len(entities) == 1
    assert entities[0].entity_type == "PASSWORD"
    assert entities[0].value == "SuperSecretDbPassword123!"
    
    masked = detector.mask(text, redact=True)
    assert "[REDACTED_PASSWORD]" in masked
    assert "SuperSecretDbPassword123!" not in masked

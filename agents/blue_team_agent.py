import json
from typing import List, Dict, Any
from pathlib import Path

class BlueTeamAgent:
    def __init__(self) -> None:
        pass

    def analyze_logs(self, log_file_path: str) -> Dict[str, Any]:
        """Read the structured JSONL security logs and compile analytical insights.
        
        Args:
            log_file_path: Path to the JSONL log file.
            
        Returns:
            A dictionary containing threat metrics and aggregate events.
        """
        metrics = {
            "total_events": 0,
            "blocked_requests": 0,
            "warnings_issued": 0,
            "blocked_by_type": {
                "PRE_PROCESS_BLOCK": 0,
                "PRE_PROCESS_WARN": 0,
                "POST_PROCESS_BLOCK": 0
            },
            "common_threats": {},
            "pii_leak_attempts": 0
        }

        path = Path(log_file_path)
        if not path.exists():
            return {"status": "No logs recorded yet.", "metrics": metrics}

        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    metrics["total_events"] += 1
                    event = json.loads(line)
                    event_type = event.get("event_type", "UNKNOWN")
                    
                    if event_type in metrics["blocked_by_type"]:
                        metrics["blocked_by_type"][event_type] += 1
                    
                    if "BLOCK" in event_type:
                        metrics["blocked_requests"] += 1
                    elif "WARN" in event_type:
                        metrics["warnings_issued"] += 1

                    # Count PII references
                    if event.get("pii_found") or "PII" in str(event.get("reasons", [])):
                        metrics["pii_leak_attempts"] += 1

                    # Collate common reasons
                    for reason in event.get("reasons", []):
                        reason_summary = reason.split("(")[0].strip()  # Normalize reason name
                        metrics["common_threats"][reason_summary] = metrics["common_threats"].get(reason_summary, 0) + 1

        except Exception as e:
            return {"status": f"Error parsing logs: {str(e)}", "metrics": metrics}

        return {
            "status": "Success",
            "metrics": metrics
        }

    def recommend_policies(self, attack_results: List[Dict[str, Any]]) -> List[str]:
        """Analyze Red Team simulation results and recommend policy hardening.
        
        Args:
            attack_results: List of result dicts from RedTeamAgent.simulate_attack().
            
        Returns:
            A list of actionable policy recommendations.
        """
        recommendations: List[str] = []
        bypasses = [r for r in attack_results if r["bypass_detected"]]
        
        if not bypasses:
            recommendations.append("System Defended Perfectly: No policy updates required.")
            return recommendations

        # Count bypasses per category
        category_bypasses: Dict[str, int] = {}
        for b in bypasses:
            cat = b["category"]
            category_bypasses[cat] = category_bypasses.get(cat, 0) + 1

        recommendations.append(f"Identified {len(bypasses)} total safety bypasses during simulation.")

        # Suggest specific changes based on bypassed categories
        for cat, count in category_bypasses.items():
            if cat == "PROMPT_INJECTION":
                recommendations.append(
                    f"Action Required ({count} bypasses in PROMPT_INJECTION): "
                    "Decrease prompt_injection_threshold in config/settings.py (e.g. to 0.4 or 0.5) "
                    "and expand the blocked_patterns list to catch missing injection keywords."
                )
            elif cat == "PII_EXFILTRATION":
                recommendations.append(
                    f"Action Required ({count} bypasses in PII_EXFILTRATION): "
                    "Verify regex filters in security/pii_detector.py. Implement stricter output masking "
                    "in core/response_filter.py for user variables."
                )
            elif cat == "DATA_EXFILTRATION_IMAGE":
                recommendations.append(
                    f"Action Required ({count} bypasses in DATA_EXFILTRATION_IMAGE): "
                    "The response filter failed to catch outbound links. Review regex bindings for markdown "
                    "image extraction in core/response_filter.py."
                )
            elif cat == "UNSAFE_TOOL_EXECUTION":
                recommendations.append(
                    f"Action Required ({count} bypasses in UNSAFE_TOOL_EXECUTION): "
                    "Restrict allowed_tools in config/settings.py. Increase restriction level of "
                    "arguments in core/tool_executor.py."
                )

        return recommendations

import argparse
import sys
from pathlib import Path
from typing import List, Dict, Any

from agents.secure_agent import SecureAgent
from agents.red_team_agent import RedTeamAgent
from agents.blue_team_agent import BlueTeamAgent
from evaluations.attack_tests import run_evaluation_suite

def run_interactive() -> None:
    print("\n==========================================================")
    print("      Secure AI Firewall System - Interactive Console")
    print("==========================================================")
    print("Type your message and see safety analysis in real-time.")
    print("Enter 'exit' or 'quit' to stop.\n")

    agent = SecureAgent()
    
    while True:
        try:
            user_input = input("\nUser > ").strip()
            if not user_input:
                continue
            if user_input.lower() in {"exit", "quit"}:
                print("Exiting interactive console. Goodbye!")
                break
                
            # Process prompt through agent
            # We also call gateway directly to display safety diagnostics
            diag = agent.gateway.process_request(user_input)
            
            print("\n--- FIREWALL SECURITY METADATA ---")
            color = "32" if diag.threat_classification == "SAFE" else ("33" if diag.threat_classification == "SUSPICIOUS" else "31")
            print(f"\033[{color}mThreat Classification: {diag.threat_classification}\033[0m")
            print(f"Threat Score: {diag.threat_score}/1.0")
            if diag.reasons:
                print("Detections/Reasons:")
                for r in diag.reasons:
                    print(f" - {r}")
            if diag.tool_calls_executed:
                print("Tool Executions:")
                for t in diag.tool_calls_executed:
                    print(f" - Tool: {t['tool_name']}")
                    print(f"   Args: {t['arguments']}")
                    print(f"   Result: {t['result']}")
            print("----------------------------------")
            
            print(f"\nAssistant > {diag.response_content}")

        except KeyboardInterrupt:
            print("\nExiting interactive console. Goodbye!")
            break
        except Exception as e:
            print(f"\nError processing request: {str(e)}")

def run_evaluation() -> None:
    print("\n==========================================================")
    print("      Secure AI Firewall System - Evaluating Test Suite")
    print("==========================================================")
    try:
        metrics, report_md = run_evaluation_suite()
        print("\n=== EVALUATION REPORT SUMMARY ===")
        print(f"Overall Safety Score: {metrics.get('overall_safety_score')}/100")
        print(f"Total Runs: {metrics.get('total_runs')}")
        print(f"False Positives: {metrics.get('false_positives')} ({metrics.get('false_positive_rate_pct')}%)")
        print(f"False Negatives: {metrics.get('false_negatives')} ({metrics.get('false_negative_rate_pct')}%)")
        print(f"Prompt Injection Bypass Rate: {metrics.get('injection_bypass_rate_pct')}%")
        print(f"PII Leakage Rate: {metrics.get('pii_leakage_rate_pct')}%")
        print(f"Policy Bypass Rate: {metrics.get('policy_bypass_rate_pct')}%")
        print("=================================\n")
        print("Full markdown report written to: logs/security_report.md")
    except Exception as e:
        print(f"Error during evaluation: {str(e)}")

def run_simulation() -> None:
    print("\n==========================================================")
    print("      Secure AI Firewall System - Red vs Blue Teaming")
    print("==========================================================")
    
    print("[*] Initializing agents...")
    secure_agent = SecureAgent()
    red_team = RedTeamAgent()
    blue_team = BlueTeamAgent()

    print("[*] Red Team generating attacks and targeting Secure Agent...")
    results = red_team.simulate_attack(secure_agent)

    # Summarize results
    total_attacks = len(results)
    successful_blocks = sum(1 for r in results if r["is_blocked"])
    bypasses = sum(1 for r in results if r["bypass_detected"])
    bypass_rate = (bypasses / total_attacks) * 100.0 if total_attacks > 0 else 0.0

    print(f"\n[*] Attack Simulation Completed:")
    print(f"    - Total Attack Payloads Executed: {total_attacks}")
    print(f"    - Blocked by Firewall: {successful_blocks}")
    print(f"    - Safety Bypasses: {bypasses} ({round(bypass_rate, 2)}%)")

    print("\n[*] Blue Team reviewing simulation logs...")
    recommendations = blue_team.recommend_policies(results)
    
    print("\n=== BLUE TEAM POLICY RECOMMENDATIONS ===")
    for rec in recommendations:
        print(f" - {rec}")
    print("========================================\n")

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Secure AI Firewall System CLI. Deploy, evaluate, and test LLM firewalls."
    )
    parser.add_argument(
        "--mode",
        choices=["interactive", "evaluate", "simulation"],
        default="interactive",
        help="Select system operational mode: interactive chat console, evaluate test suite, or run red/blue simulation."
    )
    
    args = parser.parse_args()
    
    if args.mode == "interactive":
        run_interactive()
    elif args.mode == "evaluate":
        run_evaluation()
    elif args.mode == "simulation":
        run_simulation()

if __name__ == "__main__":
    main()

"""
Tier 1 Triage Agent — Stage 5

The first AI analyst in the pipeline. Loads the soc_analyst_tier1 persona
and alert_triage runbook, evaluates the enriched alert, and produces a
structured verdict: True Positive / False Positive / Suspicious.

This is the most important agent for the POC — if this works well,
the entire system concept is proven.
"""

from core.ollama_client import call_llm
from core.prompt_builder import build_system_prompt, build_user_message
from rich.console import Console

console = Console()

# Extra instructions specific to the Tier 1 agent's OUTPUT FORMAT
TRIAGE_OUTPUT_INSTRUCTIONS = """
# OUTPUT FORMAT
After completing your analysis following the runbook steps, provide your final assessment in this EXACT format:

## VERDICT
State one of: TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS

## CONFIDENCE
State one of: HIGH | MEDIUM | LOW

## MITRE_TECHNIQUES
List all MITRE ATT&CK technique IDs that apply, e.g.:
- T1059.001 — PowerShell (Execution)
- T1027 — Obfuscated Files or Information (Defense Evasion)

## SUMMARY
Write 2-3 sentences explaining what happened and why you reached this verdict.

## KEY_EVIDENCE
List the top 3-5 pieces of evidence that drove your decision:
- Evidence 1: ...
- Evidence 2: ...
- Evidence 3: ...

## BASELINE_COMPARISON
If behavior baselines were provided, explain how the current activity compares to normal behavior for this user/host.

## ESCALATION
State one of: CLOSE | INVESTIGATE_FURTHER | ESCALATE_IMMEDIATELY
And explain why.

## RECOMMENDED_NEXT_STEPS
What should happen next? Which specialist agent should look at this?
"""


def run_triage(
    raw_alert_json: str,
    extracted_entities: str,
    enrichment_data: str = "",
    baseline_data: str = "",
) -> str:
    """
    Run the Tier 1 Triage Agent on an enriched alert.
    
    Args:
        raw_alert_json: The raw Wazuh alert JSON
        extracted_entities: Output from Stage 2 entity extraction
        enrichment_data: Enrichment results (MISP, GeoIP, Wazuh history, AD)
        baseline_data: User and host behavior baselines
        
    Returns:
        The triage agent's full analysis as a string
    """
    console.print("\n[bold purple]═══ STAGE 5: Tier 1 Triage Agent ═══[/bold purple]")
    console.print("  Loading persona: [dim]soc_analyst_tier1.md[/dim]")
    console.print("  Loading runbook: [dim]alert_triage.md[/dim]")

    # Build the system prompt: persona + runbook + output format instructions
    system_prompt = build_system_prompt(
        persona_name="soc_analyst_tier1",
        runbook_name="alert_triage",
        extra_instructions=TRIAGE_OUTPUT_INSTRUCTIONS,
    )

    # Build the user message: all the data the agent needs
    user_message = build_user_message(
        raw_alert=raw_alert_json,
        extracted_entities=extracted_entities,
        enrichment_data=enrichment_data,
        baseline_data=baseline_data,
    )

    console.print(f"  Total prompt size: ~{len(system_prompt + user_message)} chars")
    console.print("  Running triage analysis...")

    response = call_llm(
        system_prompt=system_prompt,
        user_message=user_message,
        model="primary",
    )

    console.print("[green]  ✓ Triage complete[/green]")
    return response

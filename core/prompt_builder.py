"""
Prompt Builder — loads persona + runbook files and combines them with alert data
to create the full prompt sent to the LLM.

This is the core component that turns ai-runbooks files into working agent prompts.
"""

from pathlib import Path
from core.config import Config


def load_file(filepath: Path) -> str:
    """Load a text file and return its contents."""
    if not filepath.exists():
        raise FileNotFoundError(f"File not found: {filepath}")
    return filepath.read_text(encoding="utf-8")


def load_persona(persona_name: str) -> str:
    """
    Load a persona file from runbooks/personas/.
    
    Args:
        persona_name: e.g. "soc_analyst_tier1" (without .md extension)
    """
    filepath = Config.PERSONAS_DIR / f"{persona_name}.md"
    return load_file(filepath)


def load_runbook(runbook_name: str) -> str:
    """
    Load a runbook/procedure file from runbooks/procedures/.
    
    Args:
        runbook_name: e.g. "alert_triage" (without .md extension)
    """
    filepath = Config.PROCEDURES_DIR / f"{runbook_name}.md"
    return load_file(filepath)


def build_system_prompt(persona_name: str, runbook_name: str, extra_instructions: str = "") -> str:
    """
    Build the full system prompt by combining persona + runbook + any extra instructions.
    
    Args:
        persona_name: Name of persona file (without .md)
        runbook_name: Name of runbook file (without .md)
        extra_instructions: Additional instructions to append
    
    Returns:
        Combined system prompt string
    """
    persona_text = load_persona(persona_name)
    runbook_text = load_runbook(runbook_name)

    system_prompt = f"""# YOUR ROLE
{persona_text}

# YOUR PROCEDURE — Follow these steps exactly
{runbook_text}
"""

    if extra_instructions:
        system_prompt += f"\n# ADDITIONAL INSTRUCTIONS\n{extra_instructions}\n"

    return system_prompt


def build_user_message(
    raw_alert: str,
    extracted_entities: str = "",
    enrichment_data: str = "",
    baseline_data: str = "",
    previous_analysis: str = "",
) -> str:
    """
    Build the user message containing all the data the agent needs to analyze.
    
    Args:
        raw_alert: The raw Wazuh alert JSON string
        extracted_entities: Entity extraction output from Stage 2
        enrichment_data: Enrichment results from Stage 3
        baseline_data: User/host behavior baselines
        previous_analysis: Output from previous agent (for escalation)
    
    Returns:
        Combined user message string
    """
    message_parts = []

    message_parts.append(f"# RAW ALERT\n```json\n{raw_alert}\n```")

    if extracted_entities:
        message_parts.append(f"# EXTRACTED ENTITIES\n```json\n{extracted_entities}\n```")

    if enrichment_data:
        message_parts.append(f"# ENRICHMENT DATA\n{enrichment_data}")

    if baseline_data:
        message_parts.append(f"# BEHAVIOR BASELINES\n{baseline_data}")

    if previous_analysis:
        message_parts.append(f"# PREVIOUS AGENT ANALYSIS\n{previous_analysis}")

    return "\n\n".join(message_parts)

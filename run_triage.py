"""
run_triage.py — Run the L1 Triage Agent on a sample alert

This is the main entry point for the POC. It:
1. Loads a sample Wazuh alert
2. Runs Stage 2: Entity Extraction
3. Loads mock enrichment data and baselines
4. Runs Stage 5: Tier 1 Triage
5. Saves the full output to outputs/

Usage:
    python run_triage.py
    python run_triage.py --scenario scenario_01_powershell_attack
"""

import json
import sys
import argparse
from pathlib import Path
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

from core.config import Config
from core.ollama_client import check_ollama_status
from agents.entity_extractor import extract_entities
from agents.tier1_triage import run_triage

console = Console()


def load_json_file(filepath: Path) -> dict:
    """Load a JSON file and return as dict."""
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def format_enrichment_for_prompt(enrichment: dict) -> str:
    """Convert enrichment dict to readable text for the LLM."""
    sections = []

    if "misp" in enrichment:
        sections.append("## MISP Threat Intelligence")
        for ioc, data in enrichment["misp"].items():
            if data.get("found"):
                sections.append(
                    f"- **{ioc}**: MATCH FOUND — Event: {data.get('event_info', 'N/A')}, "
                    f"Threat Level: {data.get('threat_level', 'N/A')}, "
                    f"Tags: {', '.join(data.get('tags', []))}"
                )
                if "related_iocs" in data:
                    sections.append(f"  Related IOCs in same campaign: {', '.join(data['related_iocs'])}")
            else:
                sections.append(f"- **{ioc}**: No MISP match. {data.get('note', '')}")

    if "geoip" in enrichment:
        sections.append("\n## GeoIP Data")
        for ip, data in enrichment["geoip"].items():
            sections.append(
                f"- **{ip}**: Country: {data.get('country', 'N/A')}, "
                f"City: {data.get('city', 'N/A')}, ASN: {data.get('asn', 'N/A')}, "
                f"Org: {data.get('org', 'N/A')}"
            )

    if "wazuh_history" in enrichment:
        sections.append("\n## Wazuh Historical Data")
        for entity, data in enrichment["wazuh_history"].items():
            sections.append(
                f"- **{entity}**: {data.get('alerts_last_7_days', 0)} alerts in last 7 days. "
                f"{data.get('note', '')}"
            )

    if "active_directory" in enrichment:
        sections.append("\n## Active Directory")
        for user, data in enrichment["active_directory"].items():
            sections.append(
                f"- **{user}** ({data.get('full_name', '')}): "
                f"Department: {data.get('department', 'N/A')}, "
                f"Title: {data.get('title', 'N/A')}, "
                f"Is Admin: {data.get('is_admin', False)}, "
                f"Groups: {', '.join(data.get('groups', []))}"
            )

    if "asset_inventory" in enrichment:
        sections.append("\n## Asset Inventory")
        for host, data in enrichment["asset_inventory"].items():
            sections.append(
                f"- **{host}**: OS: {data.get('os', 'N/A')}, "
                f"Criticality: {data.get('criticality', 'N/A')}, "
                f"Department: {data.get('department', 'N/A')}, "
                f"Type: {data.get('type', 'N/A')}"
            )

    return "\n".join(sections)


def format_baselines_for_prompt(baselines: dict) -> str:
    """Convert baseline profiles to readable text for the LLM."""
    sections = []

    if "user_baselines" in baselines:
        sections.append("## User Behavior Baselines")
        for user, data in baselines["user_baselines"].items():
            sections.append(f"### {user}")
            for key, value in data.items():
                if isinstance(value, list):
                    sections.append(f"- {key}: {', '.join(value)}")
                else:
                    sections.append(f"- {key}: {value}")

    if "host_baselines" in baselines:
        sections.append("\n## Host Behavior Baselines")
        for host, data in baselines["host_baselines"].items():
            sections.append(f"### {host}")
            for key, value in data.items():
                if isinstance(value, list):
                    sections.append(f"- {key}: {', '.join(value)}")
                else:
                    sections.append(f"- {key}: {value}")

    return "\n".join(sections)


def main():
    parser = argparse.ArgumentParser(description="Run L1 Triage Agent on a sample alert")
    parser.add_argument(
        "--scenario",
        default="scenario_01_powershell_attack",
        help="Name of the scenario (matches filename in mock_data/alerts/)",
    )
    args = parser.parse_args()

    # ═══════════════════════════════════════
    # STARTUP
    # ═══════════════════════════════════════
    console.print(Panel.fit(
        "[bold cyan]AGENTIC SOC — L1 Triage Agent POC[/bold cyan]\n"
        f"Scenario: {args.scenario}",
        border_style="cyan",
    ))

    # Check Ollama is running
    console.print("\n[bold]Checking Ollama status...[/bold]")
    if not check_ollama_status():
        console.print("[red]Cannot proceed without Ollama. Exiting.[/red]")
        sys.exit(1)

    # ═══════════════════════════════════════
    # STAGE 1: LOAD ALERT
    # ═══════════════════════════════════════
    console.print("\n[bold cyan]═══ STAGE 1: Alert Ingestion ═══[/bold cyan]")

    alert_path = Config.MOCK_DATA_DIR / "alerts" / f"{args.scenario}.json"
    if not alert_path.exists():
        console.print(f"[red]Alert file not found: {alert_path}[/red]")
        sys.exit(1)

    alert_data = load_json_file(alert_path)
    raw_alert_json = json.dumps(alert_data, indent=2)
    console.print(f"  Loaded alert: {alert_path.name}")
    console.print(f"  Rule: {alert_data['rule']['description']}")
    console.print(f"  Level: {alert_data['rule']['level']}")
    console.print(f"  Agent: {alert_data['agent']['name']} ({alert_data['agent']['ip']})")
    console.print("[green]  ✓ Alert ingested[/green]")

    # ═══════════════════════════════════════
    # STAGE 2: ENTITY EXTRACTION
    # ═══════════════════════════════════════
    extracted_entities = extract_entities(raw_alert_json)

    console.print("\n[dim]── Entity Extraction Output ──[/dim]")
    console.print(extracted_entities[:2000] + ("..." if len(extracted_entities) > 2000 else ""))

    # ═══════════════════════════════════════
    # STAGE 3: LOAD ENRICHMENT (Mock)
    # ═══════════════════════════════════════
    console.print("\n[bold yellow]═══ STAGE 3: Enrichment (Mock Data) ═══[/bold yellow]")

    enrichment_path = Config.MOCK_DATA_DIR / "enrichment" / f"{args.scenario.replace('_attack', '')}_enrichment.json"
    baselines_path = Config.MOCK_DATA_DIR / "enrichment" / f"{args.scenario.replace('_attack', '')}_baselines.json"

    enrichment_text = ""
    baseline_text = ""

    # Try loading enrichment
    if enrichment_path.exists():
        enrichment_data = load_json_file(enrichment_path)
        enrichment_text = format_enrichment_for_prompt(enrichment_data)
        console.print(f"  ✓ Loaded enrichment: {enrichment_path.name}")
    else:
        # Try alternative path patterns
        alt_path = Config.MOCK_DATA_DIR / "enrichment" / f"scenario_01_enrichment.json"
        if alt_path.exists():
            enrichment_data = load_json_file(alt_path)
            enrichment_text = format_enrichment_for_prompt(enrichment_data)
            console.print(f"  ✓ Loaded enrichment: {alt_path.name}")
        else:
            console.print(f"  [yellow]⚠ No enrichment file found, proceeding without[/yellow]")

    # Try loading baselines
    if baselines_path.exists():
        baselines_data = load_json_file(baselines_path)
        baseline_text = format_baselines_for_prompt(baselines_data)
        console.print(f"  ✓ Loaded baselines: {baselines_path.name}")
    else:
        alt_path = Config.MOCK_DATA_DIR / "enrichment" / f"scenario_01_baselines.json"
        if alt_path.exists():
            baselines_data = load_json_file(alt_path)
            baseline_text = format_baselines_for_prompt(baselines_data)
            console.print(f"  ✓ Loaded baselines: {alt_path.name}")
        else:
            console.print(f"  [yellow]⚠ No baseline file found, proceeding without[/yellow]")

    console.print("[green]  ✓ Enrichment loaded[/green]")

    # ═══════════════════════════════════════
    # STAGE 4: ROUTING (Simplified)
    # ═══════════════════════════════════════
    console.print("\n[bold blue]═══ STAGE 4: Alert Routing ═══[/bold blue]")
    console.print(f"  Alert level: {alert_data['rule']['level']} → Routing to Tier 1 Triage")
    console.print("[green]  ✓ Routed to Tier 1 Agent[/green]")

    # ═══════════════════════════════════════
    # STAGE 5: TIER 1 TRIAGE
    # ═══════════════════════════════════════
    triage_result = run_triage(
        raw_alert_json=raw_alert_json,
        extracted_entities=extracted_entities,
        enrichment_data=enrichment_text,
        baseline_data=baseline_text,
    )

    # ═══════════════════════════════════════
    # OUTPUT
    # ═══════════════════════════════════════
    console.print("\n")
    console.print(Panel(
        Markdown(triage_result),
        title="[bold green]TIER 1 TRIAGE RESULT[/bold green]",
        border_style="green",
        width=100,
    ))

    # Save output
    Config.OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    (Config.OUTPUTS_DIR / "reports").mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = Config.OUTPUTS_DIR / "reports" / f"triage_{args.scenario}_{timestamp}.md"

    report_content = f"""# Triage Report — {args.scenario}
Generated: {datetime.now().isoformat()}
Model: {Config.PRIMARY_MODEL}

## Alert Summary
- Rule: {alert_data['rule']['description']}
- Level: {alert_data['rule']['level']}
- Agent: {alert_data['agent']['name']} ({alert_data['agent']['ip']})
- Time: {alert_data['timestamp']}

## Entity Extraction (Stage 2)
```
{extracted_entities}
```

## Triage Analysis (Stage 5)
{triage_result}
"""

    output_file.write_text(report_content, encoding="utf-8")
    console.print(f"\n[green]Report saved to: {output_file}[/green]")


if __name__ == "__main__":
    main()

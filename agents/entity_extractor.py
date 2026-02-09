"""
Entity Extractor Agent — Stage 2

Reads the raw Wazuh alert and extracts all security-relevant entities:
IPs, domains, hashes, users, hosts, processes, file paths, encoded values.

This agent does NOT use a persona or runbook — it's purely an extraction task.
"""

from core.ollama_client import call_llm
from rich.console import Console

console = Console()

EXTRACTION_PROMPT = """You are a security data extraction engine. Your ONLY job is to read the raw security alert below and extract every security-relevant entity you can find.

Extract these entity types:
- IP addresses (source, destination, any mentioned)
- Domain names and URLs
- File hashes (MD5, SHA1, SHA256)
- Usernames and account names
- Hostnames and computer names
- File paths
- Process names and command lines
- Registry keys (Windows)
- Email addresses
- Encoded/obfuscated values (base64 strings, hex-encoded data, URL-encoded strings)

Also identify RELATIONSHIPS between entities when possible:
- Which user executed which process on which host
- Which process connected to which IP/domain
- Which file was created/modified by which process

IMPORTANT RULES:
1. Extract EVERYTHING — do not skip any entity even if it seems benign
2. If you see base64 or encoded strings, decode them and extract entities from the decoded content
3. Look inside nested fields like full_log, data.win.eventdata, sysmon fields etc.
4. Return your output as valid JSON only — no other text

OUTPUT FORMAT (respond with ONLY this JSON, nothing else):
{
    "ips": [{"value": "x.x.x.x", "context": "source/destination/mentioned", "field": "which alert field"}],
    "domains": [{"value": "example.com", "context": "C2/resolution/URL", "field": "which alert field"}],
    "hashes": [{"value": "abc123...", "type": "md5/sha1/sha256", "field": "which alert field"}],
    "users": [{"value": "username", "context": "executor/target/mentioned", "field": "which alert field"}],
    "hosts": [{"value": "hostname", "context": "source/target", "field": "which alert field"}],
    "processes": [{"name": "process.exe", "command_line": "full command if available", "pid": "if available"}],
    "file_paths": [{"value": "/path/to/file", "context": "created/modified/executed"}],
    "registry_keys": [{"value": "HKLM\\\\...", "context": "created/modified"}],
    "encoded_values": [{"raw": "base64string...", "decoded": "decoded content", "type": "base64/hex/url"}],
    "relationships": [
        "User LISAWALKER executed powershell.exe on WINS-D19",
        "powershell.exe connected to 46.8.9.205 on port 443"
    ]
}"""


def extract_entities(raw_alert_json: str) -> str:
    """
    Run entity extraction on a raw Wazuh alert.
    
    Args:
        raw_alert_json: The raw Wazuh alert as a JSON string
        
    Returns:
        JSON string containing all extracted entities
    """
    console.print("\n[bold cyan]═══ STAGE 2: Entity Extraction ═══[/bold cyan]")
    console.print("  Sending raw alert to LLM for entity extraction...")

    response = call_llm(
        system_prompt=EXTRACTION_PROMPT,
        user_message=f"Extract all entities from this alert:\n\n```json\n{raw_alert_json}\n```",
        model="primary",
        temperature=0.1,  # Low temperature for deterministic extraction
    )

    console.print("[green]  ✓ Entities extracted[/green]")
    return response

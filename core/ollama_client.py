"""
Ollama client — sends prompts to Foundation-Sec models running locally.

Usage:
    from core.ollama_client import call_llm
    
    response = call_llm(
        system_prompt="You are a SOC analyst...",
        user_message="Analyze this alert: ...",
        model="primary"  # or "reasoning"
    )
    print(response)
"""

import httpx
import json
from core.config import Config
from rich.console import Console

console = Console()


def call_llm(
    system_prompt: str,
    user_message: str,
    model: str = "primary",
    temperature: float = None,
) -> str:
    """
    Send a prompt to Foundation-Sec via Ollama and return the response text.

    Args:
        system_prompt: The system prompt (persona + runbook + instructions)
        user_message: The user message (alert data + enrichment + context)
        model: "primary" for Foundation-Sec 1.1 (64K) or "reasoning" for Reasoning model
        temperature: Override default temperature (0.3)

    Returns:
        The model's response as a string
    """
    model_name = Config.PRIMARY_MODEL if model == "primary" else Config.REASONING_MODEL
    temp = temperature if temperature is not None else Config.TEMPERATURE

    payload = {
        "model": model_name,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        "stream": False,
        "options": {
            "temperature": temp,
            "num_ctx": Config.NUM_CTX,
        },
    }

    url = f"{Config.OLLAMA_BASE_URL}/api/chat"

    console.print(f"  [dim]→ Calling {model_name}...[/dim]")

    try:
        # Long timeout — 8B model on CPU can be slow
        with httpx.Client(timeout=300.0) as client:
            response = client.post(url, json=payload)
            response.raise_for_status()

        result = response.json()
        text = result["message"]["content"]

        console.print(f"  [dim]→ Got {len(text)} chars response[/dim]")
        return text

    except httpx.ConnectError:
        console.print("[red]ERROR: Cannot connect to Ollama. Is it running?[/red]")
        console.print(f"[red]  Tried: {url}[/red]")
        console.print("[yellow]  Start Ollama with: ollama serve[/yellow]")
        raise
    except httpx.HTTPStatusError as e:
        console.print(f"[red]ERROR: Ollama returned {e.response.status_code}[/red]")
        console.print(f"[red]  Model '{model_name}' might not be pulled yet.[/red]")
        console.print(f"[yellow]  Try: ollama pull {model_name}[/yellow]")
        raise
    except Exception as e:
        console.print(f"[red]ERROR: {type(e).__name__}: {e}[/red]")
        raise


def check_ollama_status() -> bool:
    """Check if Ollama is running and the model is available."""
    try:
        with httpx.Client(timeout=5.0) as client:
            # Check Ollama is running
            resp = client.get(f"{Config.OLLAMA_BASE_URL}/api/tags")
            resp.raise_for_status()
            models = resp.json().get("models", [])
            model_names = [m["name"] for m in models]

            console.print(f"[green]✓ Ollama is running[/green]")
            console.print(f"  Available models: {model_names}")

            if any(Config.PRIMARY_MODEL in name for name in model_names):
                console.print(f"[green]✓ Primary model '{Config.PRIMARY_MODEL}' found[/green]")
                return True
            else:
                console.print(f"[yellow]⚠ Model '{Config.PRIMARY_MODEL}' not found[/yellow]")
                console.print(f"  Available: {model_names}")
                console.print(f"  Update PRIMARY_MODEL in .env to match one of the above")
                return False

    except httpx.ConnectError:
        console.print("[red]✗ Ollama is not running[/red]")
        console.print("[yellow]  Start it with: ollama serve[/yellow]")
        return False

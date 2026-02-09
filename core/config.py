"""
Project configuration — loads settings from .env file.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from project root
PROJECT_ROOT = Path(__file__).parent.parent
load_dotenv(PROJECT_ROOT / ".env")


class Config:
    """Central configuration for the Agentic SOC."""

    # Ollama
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    PRIMARY_MODEL = os.getenv("PRIMARY_MODEL", "foundation-sec-1.1")
    REASONING_MODEL = os.getenv("REASONING_MODEL", "foundation-sec-reasoning")

    # Paths
    RUNBOOKS_DIR = PROJECT_ROOT / "runbooks"
    PERSONAS_DIR = RUNBOOKS_DIR / "personas"
    PROCEDURES_DIR = RUNBOOKS_DIR / "procedures"
    IRPS_DIR = RUNBOOKS_DIR / "irps"
    MOCK_DATA_DIR = PROJECT_ROOT / "mock_data"
    OUTPUTS_DIR = PROJECT_ROOT / "outputs"

    # Tool modes
    MISP_MODE = os.getenv("MISP_MODE", "mock")
    VELOCIRAPTOR_MODE = os.getenv("VELOCIRAPTOR_MODE", "mock")
    BASELINE_MODE = os.getenv("BASELINE_MODE", "mock")
    AD_MODE = os.getenv("AD_MODE", "mock")
    WAZUH_ALERTS_MODE = os.getenv("WAZUH_ALERTS_MODE", "mock")
    WAZUH_SYSCOLLECTOR_MODE = os.getenv("WAZUH_SYSCOLLECTOR_MODE", "mock")

    # Ollama generation settings
    TEMPERATURE = 0.3
    NUM_CTX = 65536  # 64K context for Foundation-Sec 1.1

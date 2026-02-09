# Agentic SOC — AI-Powered Security Operations Center

## What Is This?
An AI-powered SOC analyst system using Foundation-Sec 8B models and ai-runbooks 
to automatically triage, investigate, and respond to security alerts from Wazuh SIEM.

## Quick Start

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/agentic-soc.git
cd agentic-soc

# 2. Create virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Mac/Linux:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Create .env file
# Windows:
copy .env.example .env
# Mac/Linux:
cp .env.example .env

# 5. Make sure Ollama is running with your model
ollama list

# 6. Run the L1 Triage Agent on a sample alert
python run_triage.py
```

## Current Status: POC — L1 Triage Agent
- [x] Project structure
- [x] Core engine (prompt builder, Ollama client)
- [x] Entity Extractor Agent (Stage 2)
- [x] L1 Triage Agent (Stage 5)
- [x] Mock enrichment data
- [x] Sample alert scenario
- [ ] Tool call parsing
- [ ] Wazuh MCP integration
- [ ] Tier 2 Investigation Agent
- [ ] Specialist Agents
- [ ] Full pipeline orchestrator

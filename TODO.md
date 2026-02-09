# TODO — Agentic SOC

## Current Status
- Working on: L1 Triage Agent POC
- Next step: Get Ollama running with Foundation-Sec model, run run_triage.py
- Machine: (update this when you switch)

## Immediate Tasks
- [ ] Install Ollama on both machines
- [ ] Get Foundation-Sec 1.1 8B Instruct running (or use a GGUF via Modelfile)
- [ ] Run `python run_triage.py` and verify output
- [ ] Tweak prompts in entity_extractor.py and tier1_triage.py based on results
- [ ] Create scenario_02 (false positive) and test

## Future Tasks
- [ ] Build tool call parser (agents requesting Wazuh/MISP queries)
- [ ] Connect Wazuh MCP server for live Syscollector data
- [ ] Build Tier 2 Investigation Agent
- [ ] Build parallel specialist agents
- [ ] Build full orchestrator pipeline

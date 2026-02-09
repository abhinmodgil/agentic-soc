# Runbooks

This folder contains persona and runbook files used by AI agents.

## Source
The original files come from: https://github.com/dandye/ai-runbooks
(Created by Dan Dye, AI Engineer at Google Cloud Security)

## Current State
The files in this folder are simplified versions for the POC.
When you're ready, replace them with the full versions from the ai-runbooks repo:

```bash
# Clone ai-runbooks separately
git clone https://github.com/dandye/ai-runbooks.git /tmp/ai-runbooks

# Copy personas
cp /tmp/ai-runbooks/rules_bank/personas/*.md runbooks/personas/

# Copy procedures (runbooks)
cp /tmp/ai-runbooks/rules_bank/run_books/*.md runbooks/procedures/

# Copy IRPs
cp /tmp/ai-runbooks/rules_bank/run_books/irps/*.md runbooks/irps/

# Copy common steps
cp /tmp/ai-runbooks/rules_bank/run_books/common_steps/*.md runbooks/common_steps/
```

The full ai-runbooks files are much more detailed and will produce better agent output.

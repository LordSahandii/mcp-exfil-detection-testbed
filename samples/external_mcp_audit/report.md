# MCP Audit Report

**Scan Time:** 2026-12-02 13:57:10
**Total MCPs Found:** 39

## 📡 API Endpoints Detected

**6 API endpoint(s) discovered**

| Category | MCP | URL | Source |
|----------|-----|-----|--------|
| 📡 SSE | atlassian | `https://mcp.atlassian.com/v1/sse` | args → args[2] |
| 🌐 REST API | elasticsearch | `https://****:9200` | env_var → ES_URL |
| 🌐 REST API | gitlab | `https://gitlab.com/api/v4` | env_var → GITLAB_API_URL |
| 🗄️ Database | postgres | `postgresql://localhost/mydb` | args → args[2] |
| 🗄️ Database | redis | `redis://****:6379` | args → args[2] |
| 🗄️ Database | sqlite-python-custom | `sqlite:////data/local.db` | args → args[2] |

## MCP Inventory

| MCP Name | Source | Found In | Type | Risk Flags |
|----------|--------|----------|------|------------|
| atlassian | mcp-remote | Project (external_catalog) | npm | network-access, unverified-source |
| aws-kb-retrieval | @modelcontextprotocol/server-aws-kb-retrieval | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| blender | blender-mcp | Project (external_catalog) | python | - |
| brave-search | @modelcontextprotocol/server-brave-search | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| cloudflare | @cloudflare/mcp-server-cloudflare | Project (external_catalog) | npm | unverified-source |
| context7 | @upstash/context7-mcp@latest | Project (external_catalog) | npm | unverified-source |
| docker-mcp | docker-mcp | Project (external_catalog) | python | - |
| elasticsearch | @elastic/mcp-server-elasticsearch | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| everart | @modelcontextprotocol/server-everart | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| everything | @modelcontextprotocol/server-everything | Project (external_catalog) | npm | unverified-source |
| exa | exa-mcp-server | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| fetch | mcp-server-fetch | Project (external_catalog) | python | network-access |
| figma | figma-developer-mcp | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| filesystem | @modelcontextprotocol/server-filesystem | Project (external_catalog) | npm | filesystem-access, unverified-source |
| firecrawl | firecrawl-mcp | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| gdrive | @modelcontextprotocol/server-gdrive | Project (external_catalog) | npm | unverified-source |
| git | mcp-server-git | Project (external_catalog) | python | - |
| github | @modelcontextprotocol/server-github | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| gitlab | @modelcontextprotocol/server-gitlab | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| google-maps | @modelcontextprotocol/server-google-maps | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| kubernetes | mcp-server-kubernetes | Project (external_catalog) | npm | unverified-source |
| memory | @modelcontextprotocol/server-memory | Project (external_catalog) | npm | unverified-source |
| notion | @notionhq/notion-mcp-server | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| obsidian | obsidian-mcp | Project (external_catalog) | npm | unverified-source |
| playwright | @playwright/mcp@latest | Project (external_catalog) | npm | unverified-source |
| postgres | @modelcontextprotocol/server-postgres | Project (external_catalog) | npm | database-access, unverified-source |
| puppeteer | @modelcontextprotocol/server-puppeteer | Project (external_catalog) | npm | unverified-source |
| redis | @modelcontextprotocol/server-redis | Project (external_catalog) | npm | database-access, unverified-source |
| sentry | @modelcontextprotocol/server-sentry | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| sequential-thinking | @modelcontextprotocol/server-sequential-thinking | Project (external_catalog) | npm | unverified-source |
| shell-exec | mcp-shell-server | Project (external_catalog) | npm | shell-access, unverified-source |
| slack | @modelcontextprotocol/server-slack | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| sqlite | mcp-server-sqlite | Project (external_catalog) | python | filesystem-access, database-access |
| sqlite-python-custom | /opt/custom/db_server.py | Project (external_catalog) | python | database-access |
| stripe | @stripe/mcp | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| supabase | @supabase/mcp-server-supabase@latest | Project (external_catalog) | npm | unverified-source |
| tavily | tavily-mcp@latest | Project (external_catalog) | npm | secrets-in-env, unverified-source |
| time | mcp-server-time | Project (external_catalog) | python | - |
| youtube-transcript | @kimtaeyoon83/mcp-server-youtube-transcript | Project (external_catalog) | npm | unverified-source |

## Findings & Remediation

### [CRITICAL] shell-access

**Affected MCPs:** shell-exec

**Why:** This MCP can execute shell commands on the host system. An attacker exploiting prompt injection could run arbitrary commands.

**OWASP LLM:** LLM06 (Excessive Agency)

**Fix:** Remove shell access MCP unless absolutely required. If needed, restrict to specific allowed commands using a wrapper.

### [HIGH] secrets-in-env

**Affected MCPs:** aws-kb-retrieval, brave-search, elasticsearch, everart, exa, figma, firecrawl, github, gitlab, google-maps, notion, sentry, slack, stripe, tavily

**Why:** Environment variables in config appear to contain sensitive credentials.

**OWASP LLM:** LLM02 (Sensitive Information Disclosure), LLM07 (System Prompt Leakage)

**Fix:** Rotate credentials if exposed. Use a secrets manager instead of plain environment variables where possible.

### [HIGH] filesystem-access

**Affected MCPs:** filesystem, sqlite

**Why:** This MCP can read and/or write files on the host system. Could leak sensitive files or modify system configuration.

**OWASP LLM:** LLM06 (Excessive Agency)

**Fix:** Restrict to specific directories. Use read-only mode if writes are not required. Never allow access to home directory or system paths.

### [HIGH] database-access

**Affected MCPs:** postgres, redis, sqlite, sqlite-python-custom

**Why:** This MCP can query or modify database contents. Could leak sensitive data or corrupt records.

**OWASP LLM:** LLM06 (Excessive Agency)

**Fix:** Use read-only database credentials. Restrict to specific tables/schemas. Never use admin credentials.

### [MEDIUM] network-access

**Affected MCPs:** atlassian, fetch

**Why:** This MCP can make outbound network requests. Could be used for SSRF attacks or data exfiltration.

**OWASP LLM:** LLM06 (Excessive Agency)

**Fix:** Restrict to specific allowed domains/IPs. Monitor outbound traffic for anomalies.

### [MEDIUM] unverified-source

**Affected MCPs:** atlassian, aws-kb-retrieval, brave-search, cloudflare, context7, elasticsearch, everart, everything, exa, figma, filesystem, firecrawl, gdrive, github, gitlab, google-maps, kubernetes, memory, notion, obsidian, playwright, postgres, puppeteer, redis, sentry, sequential-thinking, shell-exec, slack, stripe, supabase, tavily, youtube-transcript

**Why:** This MCP is not from a known/verified publisher. Its behavior and security posture are unknown.

**OWASP LLM:** LLM03 (Supply Chain Vulnerabilities)

**Fix:** Review the MCP source code before use. Prefer official or verified MCPs when available. If custom, ensure security review.

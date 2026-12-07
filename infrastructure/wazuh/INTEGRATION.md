# Wazuh Integration Guide for SentinelX

SentinelX supports authorized alert & telemetry ingestion from a Wazuh Manager / Wazuh Indexer without requiring direct root access to agent hosts.

## Architecture
1. **Wazuh Integrator Script / Webhook** forwards normalized Wazuh alert JSON payloads to SentinelX's authorized ingestion endpoint:
   `POST /api/integrations/wazuh/ingest`
2. SentinelX validates the shared webhook secret (`X-Wazuh-Signature` / `WAZUH_WEBHOOK_SECRET`) or authenticated JWT token, maps Wazuh `rule.level` (0–15) to SentinelX severity, normalizes `data.srcip`, `data.dstuser`, and `agent.name`, and executes the SentinelX threat detection & risk scoring pipeline.
3. SentinelX also probes `WAZUH_API_URL` (`GET /`) when `WAZUH_ENABLED=true` to report live connection state (`Connected` or `Not Connected`).

## Environment Variables
```env
WAZUH_ENABLED=true
WAZUH_API_URL=https://wazuh-manager.example.internal:55000
WAZUH_WEBHOOK_SECRET=your-shared-webhook-secret
```

## Wazuh `ossec.conf` Example
```xml
<integration>
  <name>custom-sentinelx</name>
  <hook_url>https://your-sentinelx-backend/api/integrations/wazuh/ingest</hook_url>
  <level>5</level>
  <alert_format>json</alert_format>
</integration>
```

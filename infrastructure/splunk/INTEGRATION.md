# Splunk HTTP Event Collector (HEC) Integration Guide

SentinelX can forward high-risk alerts and normalized security events to Splunk via its HTTP Event Collector (HEC).

## Configuration
Set the following environment variables in `.env`:
```env
SPLUNK_ENABLED=true
SPLUNK_HEC_URL=https://splunk.example.internal:8088/services/collector/event
SPLUNK_HEC_TOKEN=your-hec-token
```

## Health & Connection Reporting
SentinelX verifies connectivity against Splunk's HEC health endpoint (`/services/collector/health`) and accurately reports `Connected` or `Not Connected` on the System Settings and Log Management screens. If Splunk is disabled or unreachable, SentinelX continues operating normally with PostgreSQL and optional Elasticsearch.

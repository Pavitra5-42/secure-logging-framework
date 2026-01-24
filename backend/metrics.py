from prometheus_client import Counter, Gauge, Histogram

# Counters
total_logs = Counter('llm_total_logs', 'Total number of ingested logs')
total_alerts = Counter('llm_total_alerts', 'Total number of alerts (anomalies)')
redacted_pii_count = Counter('llm_redacted_pii_count', 'Total number of PII redactions')

# Histogram for LLM inference latency (seconds)
llm_inference_latency_seconds = Histogram('llm_inference_latency_seconds', 'LLM inference latency in seconds')

# Gauge for chain validity (1 for valid, 0 for broken)
chain_valid = Gauge('llm_chain_valid', '1 if chain integrity is valid, 0 if broken')

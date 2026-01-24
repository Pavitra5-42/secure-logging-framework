import requests
import json
import time
import logging
from typing import List, Dict, Optional
from requests.exceptions import RequestException

import metrics

LOGGER = logging.getLogger("llm_analyzer")

OLLAMA_URL = "http://ollama:11434/api/chat"  # container network name
MODEL = "phi3:mini"  # change to "llama3.2:3b" if you pulled that

SYSTEM_PROMPT = (
    "You are a security analyst. Analyze the log and respond ONLY with valid JSON in this exact format, no extra text:\n"
    "{\"description\": \"short plain English explanation\",\n"
    "\"confidence\": 0.0 to 1.0,\n"
    "\"recommended_action\": \"monitor\" | \"contain\" | \"escalate\"\n"
    "}"
)


def _map_llm_output_to_verdict(llm_out: dict) -> dict:
    """Map structured LLM JSON to the internal verdict format."""
    description = llm_out.get("description", "")
    confidence = float(llm_out.get("confidence", 0.0))
    rec = llm_out.get("recommended_action", "monitor")
    label_map = {"monitor": "normal", "contain": "suspicious", "escalate": "malicious"}
    label = label_map.get(rec, "suspicious")
    return {
        "score": confidence,
        "label": label,
        "explanation": description,
        "description": description,
        "recommended_action": rec,
        "indicators": []
    }


def analyze_summaries(summaries: List[str], total_timeout: float = 30.0) -> List[Dict]:
    """Analyze each summary individually with retries, backoff, and timeout. Returns a list of verdict dicts.
    Falls back to rule-based detection on failure.
    """
    if not summaries:
        return []

    results: List[dict] = []

    try:
        try:
            from rules import detect_anomaly
        except Exception:
            from .rules import detect_anomaly
    except Exception:
        detect_anomaly = None

    start_time = time.monotonic()

    for s in summaries:
        attempt = 0
        backoffs = [1, 2, 4]
        last_exc: Optional[Exception] = None
        success = False
        while attempt < len(backoffs) and (time.monotonic() - start_time) < total_timeout:
            attempt += 1
            try:
                payload = {
                    "model": MODEL,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": s}
                    ],
                    "stream": False
                }
                req_start = time.monotonic()
                resp = requests.post(OLLAMA_URL, json=payload, timeout=min(10, total_timeout - (time.monotonic() - start_time)))
                resp.raise_for_status()
                latency = time.monotonic() - req_start
                try:
                    metrics.llm_inference_latency_seconds.observe(latency)
                except Exception:
                    pass

                # Parse LLM output
                content = resp.json().get("message", {}).get("content", "").strip()
                try:
                    parsed = json.loads(content)
                    # If parsed is a dict (single analysis), map it
                    if isinstance(parsed, dict):
                        results.append(_map_llm_output_to_verdict(parsed))
                        success = True
                        break
                    # If parsed is a list, take first
                    if isinstance(parsed, list) and parsed:
                        if isinstance(parsed[0], dict):
                            results.append(_map_llm_output_to_verdict(parsed[0]))
                            success = True
                            break
                    # else, parsing unexpected, raise
                    raise ValueError("Unexpected LLM output format")
                except Exception as parse_exc:
                    last_exc = parse_exc
                    LOGGER.warning("LLM parse error on attempt %s: %s", attempt, parse_exc)
                    # continue to retry
            except RequestException as re:
                last_exc = re
                LOGGER.warning("Ollama request failed on attempt %s: %s", attempt, re)
            except Exception as e:
                last_exc = e
                LOGGER.warning("Ollama unexpected error on attempt %s: %s", attempt, e)

            # backoff
            if attempt <= len(backoffs):
                sleep_time = backoffs[attempt - 1]
                time.sleep(sleep_time)

        # If LLM failed for this summary, fallback
        if not success:
            LOGGER.warning("Falling back to rule-based detection for a summary due to LLM failure: %s", last_exc)
            try:
                if detect_anomaly:
                    d = detect_anomaly(s)
                    results.append({"score": d["score"], "label": d["label"], "explanation": d["explanation"], "description": d.get("explanation",""), "recommended_action": d.get("recommended_action","monitor"), "indicators": d.get("indicators", [])})
                else:
                    results.append({"score": 0.0, "label": "normal", "explanation": "LLM unavailable, defaulting to normal", "description": "LLM unavailable, defaulting to normal", "recommended_action": "monitor", "indicators": []})
            except Exception as ex:
                LOGGER.error("Rule-based fallback failed: %s", ex)
                results.append({"score": 0.0, "label": "normal", "explanation": "Fallback failure", "description": "Fallback failure", "recommended_action": "monitor", "indicators": []})

    return results

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Optional, Any
from datetime import datetime
import re
import hashlib
import json
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI(title="LLM Secure Logging API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ENCRYPTION_KEY = b"supersecretkey12345678901234567890"[:32]
LOGS_DIR = Path("./logs_data")
LOGS_FILE = LOGS_DIR / "logs.enc"
SNAPSHOTS_FILE = LOGS_DIR / "snapshots.json"
BATCH_SIZE = 20
GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

LOGS_DIR.mkdir(exist_ok=True)

class LogEntry(BaseModel):
    timestamp: str
    source: str
    severity: str = Field(..., pattern="^(info|warning|error|critical)$")
    message: str
    meta: Optional[dict[str, Any]] = None

class LogResponse(BaseModel):
    id: str
    timestamp: str
    source: str
    severity: str
    masked_full: str
    summary: str
    chained_hash: str

class VerifyResult(BaseModel):
    valid: bool
    message: str
    chain_length: int
    snapshot_hash: str

def hash_token(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8]

def mask_pii(text: str) -> tuple[str, dict]:
    masked_text = text
    redactions = {}

    ipv4_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    for match in re.finditer(ipv4_pattern, text):
        token = match.group()
        hash_id = hash_token(token)
        masked_token = f"<IP:{hash_id}>"
        redactions[token] = masked_token
        masked_text = masked_text.replace(token, masked_token)

    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    for match in re.finditer(email_pattern, text):
        token = match.group()
        hash_id = hash_token(token)
        masked_token = f"<EMAIL:{hash_id}>"
        redactions[token] = masked_token
        masked_text = masked_text.replace(token, masked_token)

    cc_pattern = r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'
    for match in re.finditer(cc_pattern, text):
        token = match.group().replace('-', '').replace(' ', '')
        if 12 <= len(token) <= 19:
            hash_id = hash_token(token)
            masked_token = f"<CC:{hash_id}>"
            redactions[token] = masked_token
            masked_text = masked_text.replace(match.group(), masked_token)

    user_pattern = r'(?:user|login)=([A-Za-z0-9._-]+)'
    for match in re.finditer(user_pattern, text, re.IGNORECASE):
        token = match.group(1)
        hash_id = hash_token(token)
        masked_token = f"<USER:{hash_id}>"
        masked_text = masked_text.replace(f"{match.group(0)}", f"{match.group(0).split('=')[0]}={masked_token}")
        redactions[token] = masked_token

    return masked_text, redactions

def generate_summary(severity: str, source: str, masked_message: str) -> str:
    severity_map = {
        'critical': 'Critical',
        'error': 'Error',
        'warning': 'Warning',
        'info': 'Info'
    }
    severity_text = severity_map.get(severity, 'Event')
    summary = f"{severity_text} {source.lower()} event: {masked_message[:60]}"
    if len(summary) > 60:
        summary = summary[:57] + "..."
    return summary

def compute_chain_hash(previous_hash: str, masked_json: str, timestamp: str) -> str:
    chain_input = f"{previous_hash}{masked_json}{timestamp}"
    return hashlib.sha256(chain_input.encode()).hexdigest()

def encrypt_batch(batch_data: str) -> bytes:
    nonce = os.urandom(12)
    cipher = AESGCM(ENCRYPTION_KEY)
    ciphertext = cipher.encrypt(nonce, batch_data.encode(), None)
    return nonce + ciphertext

def decrypt_batch(encrypted_data: bytes) -> str:
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    cipher = AESGCM(ENCRYPTION_KEY)
    plaintext = cipher.decrypt(nonce, ciphertext, None)
    return plaintext.decode()

def compute_merkle_root(logs: List[dict]) -> str:
    if not logs:
        return hashlib.sha256(b"").hexdigest()
    hashes = [log["chained_hash"] for log in logs]
    while len(hashes) > 1:
        if len(hashes) % 2 != 0:
            hashes.append(hashes[-1])
        new_hashes = []
        for i in range(0, len(hashes), 2):
            combined = hashes[i] + hashes[i + 1]
            new_hash = hashlib.sha256(combined.encode()).hexdigest()
            new_hashes.append(new_hash)
        hashes = new_hashes
    return hashes[0]

def load_snapshots() -> list:
    if not SNAPSHOTS_FILE.exists():
        return []
    with open(SNAPSHOTS_FILE, "r") as f:
        return json.load(f)

def save_snapshots(snapshots: list):
    with open(SNAPSHOTS_FILE, "w") as f:
        json.dump(snapshots, f, indent=2)

def load_all_logs() -> tuple[list, str]:
    all_logs = []
    current_chain_hash = GENESIS_HASH
    if not LOGS_FILE.exists():
        return all_logs, current_chain_hash
    with open(LOGS_FILE, "rb") as f:
        while True:
            size_bytes = f.read(4)
            if not size_bytes:
                break
            size = int.from_bytes(size_bytes, "big")
            encrypted_batch = f.read(size)
            try:
                batch_json = decrypt_batch(encrypted_batch)
                batch = json.loads(batch_json)
                all_logs.extend(batch["logs"])
                current_chain_hash = batch["batch_hash"]
            except Exception as e:
                print(f"Error decrypting batch: {e}")
                continue
    return all_logs, current_chain_hash

def save_batch(logs: List[dict], batch_hash: str) -> str:
    batch_data = {
        "logs": logs,
        "batch_hash": batch_hash,
        "timestamp": datetime.utcnow().isoformat(),
        "batch_size": len(logs)
    }
    batch_json = json.dumps(batch_data)
    encrypted_data = encrypt_batch(batch_json)
    with open(LOGS_FILE, "ab") as f:
        f.write(len(encrypted_data).to_bytes(4, "big"))
        f.write(encrypted_data)
    return batch_data["timestamp"]

current_batch = []
current_chain_hash = GENESIS_HASH

try:
    current_batch, current_chain_hash = load_all_logs()
except:
    pass

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "llm-secure-logging"}

@app.post("/ingest")
async def ingest_logs(logs: List[LogEntry]):
    global current_batch, current_chain_hash

    if not logs:
        raise HTTPException(status_code=400, detail="No logs provided")

    if len(logs) > 100:
        raise HTTPException(status_code=400, detail="Maximum 100 logs per request")

    ingested = []

    for log in logs:
        masked_message, redactions = mask_pii(log.message)
        summary = generate_summary(log.severity, log.source, masked_message)

        masked_json = json.dumps({
            "timestamp": log.timestamp,
            "source": log.source,
            "severity": log.severity,
            "masked_full": masked_message
        })

        chained_hash = compute_chain_hash(current_chain_hash, masked_json, log.timestamp)
        current_chain_hash = chained_hash

        log_entry = {
            "id": f"log-{len(current_batch) + 1}",
            "timestamp": log.timestamp,
            "source": log.source,
            "severity": log.severity,
            "masked_full": masked_message,
            "summary": summary,
            "chained_hash": chained_hash,
            "redaction_count": len(redactions),
        }

        current_batch.append(log_entry)
        ingested.append(log_entry)

        if len(current_batch) >= BATCH_SIZE:
            merkle_root = compute_merkle_root(current_batch)
            batch_hash = current_chain_hash
            batch_timestamp = save_batch(current_batch, batch_hash)

            snapshots = load_snapshots()
            snapshot = {
                "timestamp": batch_timestamp,
                "root_hash": merkle_root,
                "batch_range": [len(snapshots) * BATCH_SIZE, len(snapshots) * BATCH_SIZE + len(current_batch) - 1],
                "batch_hash": batch_hash,
                "log_count": len(current_batch)
            }
            snapshots.append(snapshot)
            save_snapshots(snapshots)

            current_batch = []

    return {
        "ingested": len(ingested),
        "logs": ingested,
        "current_chain_length": len(current_batch),
        "chain_hash": current_chain_hash
    }

@app.get("/logs")
async def get_logs(limit: int = 50):
    if limit < 1 or limit > 500:
        limit = 50

    all_logs, _ = load_all_logs()
    all_logs.extend(current_batch)

    return {
        "total": len(all_logs),
        "logs": all_logs[-limit:][::-1],
        "chain_hash": current_chain_hash
    }

@app.get("/snapshots")
async def get_snapshots():
    snapshots = load_snapshots()
    return {
        "total": len(snapshots),
        "snapshots": snapshots,
        "total_logs": sum(s["log_count"] for s in snapshots) + len(current_batch)
    }

@app.get("/verify")
async def verify_integrity(from_idx: int = 0, to_idx: Optional[int] = None):
    all_logs, _ = load_all_logs()
    all_logs.extend(current_batch)

    total_logs = len(all_logs)

    if from_idx < 0 or from_idx >= total_logs:
        raise HTTPException(status_code=400, detail="Invalid from_idx")

    if to_idx is None or to_idx >= total_logs:
        to_idx = total_logs - 1

    if to_idx < from_idx:
        raise HTTPException(status_code=400, detail="to_idx must be >= from_idx")

    range_logs = all_logs[from_idx:to_idx + 1]
    stored_hash = current_chain_hash
    if len(all_logs) > to_idx:
        stored_hash = all_logs[to_idx].get("chained_hash", current_chain_hash)

    recomputed_hash = range_logs[-1]["chained_hash"] if range_logs else GENESIS_HASH
    valid = recomputed_hash == stored_hash

    return VerifyResult(
        valid=valid,
        message="Chain integrity verified" if valid else "Chain tampering detected",
        chain_length=to_idx - from_idx + 1,
        snapshot_hash=recomputed_hash
    )

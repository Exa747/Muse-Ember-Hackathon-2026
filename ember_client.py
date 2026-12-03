import base64
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

API_URL = "https://api.meta.ai/v1/responses"
MODEL = "muse-ember-1.0"
PRICE_IN_PER_TOKEN = 0.10 / 1000000
PRICE_OUT_PER_TOKEN = 0.50 / 1000000
BASE_DIR = Path(__file__).resolve().parent
TRACE_DIR = BASE_DIR / "traces" / "runtime"
LEDGER_PATH = BASE_DIR / "traces" / "ledger.jsonl"

_ledger_lock = threading.Lock()


def _load_env_file():
    try:
        env_path = BASE_DIR / ".env"
        if not env_path.is_file():
            return
        with open(env_path, "r", encoding="utf-8", errors="ignore") as handle:
            for raw_line in handle:
                try:
                    line = raw_line.strip()
                    if not line:
                        continue
                    if line.startswith("#"):
                        continue
                    if "=" not in line:
                        continue
                    name, value = line.split("=", 1)
                    name = name.strip()
                    value = value.strip()
                    if not name:
                        continue
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                        value = value[1:-1]
                    if name not in os.environ:
                        os.environ[name] = value
                except Exception:
                    continue
    except Exception:
        return


try:
    if "MODEL_API_KEY" not in os.environ:
        _load_env_file()
except Exception:
    pass


def _safe_error(exc):
    try:
        message = str(exc)
        if not message:
            message = exc.__class__.__name__
        api_key = os.environ.get("MODEL_API_KEY", "")
        if api_key and api_key in message:
            message = message.replace(api_key, "***")
        return message
    except Exception:
        return "Unknown error"


def _write_trace_and_ledger(timestamp, purpose, audit_id, prompt, image_files, response_text, prompt_tokens, completion_tokens, elapsed_seconds, estimated_cost_usd, http_status, error, reasoning_effort):
    try:
        try:
            trace_dir = TRACE_DIR
            trace_dir.mkdir(parents=True, exist_ok=True)
            safe_purpose = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(purpose))
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            random_hex = secrets.token_hex(4)
            filename = stamp + "-" + random_hex + "-" + safe_purpose + ".json"
            trace_record = {
                "timestamp": timestamp,
                "purpose": purpose,
                "audit_id": audit_id,
                "model": MODEL,
                "reasoning_effort": reasoning_effort,
                "prompt": prompt,
                "image_files": [str(p) for p in image_files],
                "response_text": response_text,
                "prompt_tokens": int(prompt_tokens),
                "completion_tokens": int(completion_tokens),
                "elapsed_seconds": float(elapsed_seconds),
                "estimated_cost_usd": float(estimated_cost_usd),
                "http_status": http_status,
                "error": error,
            }
            trace_path = trace_dir / filename
            with open(trace_path, "w", encoding="utf-8") as handle:
                json.dump(trace_record, handle, ensure_ascii=False, indent=2)
        except Exception:
            pass
        try:
            ledger_record = {
                "timestamp": timestamp,
                "purpose": "runtime",
                "name": purpose,
                "model": MODEL,
                "http_status": http_status,
                "prompt_tokens": int(prompt_tokens),
                "completion_tokens": int(completion_tokens),
                "elapsed_seconds": float(elapsed_seconds),
                "estimated_cost_usd": float(estimated_cost_usd),
            }
            with _ledger_lock:
                try:
                    LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
                except Exception:
                    pass
                with open(LEDGER_PATH, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(ledger_record, ensure_ascii=False) + "\n")
        except Exception:
            pass
    except Exception:
        return


def call_ember(prompt, image_paths=None, purpose="", effort="low", audit_id=""):
    start = time.perf_counter()
    text = ""
    prompt_tokens = 0
    completion_tokens = 0
    http_status = None
    error = None
    ok = False
    elapsed_seconds = 0.0
    estimated_cost_usd = 0.0
    image_files = []
    try:
        if image_paths is None:
            image_files = []
        else:
            try:
                image_files = list(image_paths)
            except Exception:
                image_files = [image_paths]
        content = [{"type": "input_text", "text": prompt}]
        for image_path in image_files:
            with open(image_path, "rb") as handle:
                data_bytes = handle.read()
            encoded = base64.b64encode(data_bytes).decode("ascii")
            content.append({"type": "input_image", "image_url": "data:image/png;base64," + encoded})
        api_key = os.environ.get("MODEL_API_KEY", "")
        headers = {
            "Authorization": "Bearer " + str(api_key),
            "Content-Type": "application/json",
        }
        payload = {
            "model": MODEL,
            "input": [{"role": "user", "content": content}],
            "reasoning": {"effort": effort},
            "stream": False,
        }
        response = requests.post(API_URL, headers=headers, json=payload, timeout=120)
        try:
            http_status = int(response.status_code)
        except Exception:
            http_status = response.status_code
        response_data = None
        try:
            response_data = response.json()
        except Exception as exc:
            if http_status == 200:
                error = _safe_error(exc)
            else:
                error = "HTTP " + str(http_status)
            response_data = None
        if isinstance(response_data, dict):
            usage = response_data.get("usage")
            if isinstance(usage, dict):
                try:
                    prompt_tokens = int(usage.get("input_tokens", 0) or 0)
                except Exception:
                    prompt_tokens = 0
                try:
                    completion_tokens = int(usage.get("output_tokens", 0) or 0)
                except Exception:
                    completion_tokens = 0
            output_items = response_data.get("output")
            if isinstance(output_items, list):
                parts = []
                for item in output_items:
                    try:
                        if not isinstance(item, dict):
                            continue
                        if item.get("type") != "message":
                            continue
                        item_content = item.get("content")
                        if not isinstance(item_content, list):
                            continue
                        for entry in item_content:
                            if not isinstance(entry, dict):
                                continue
                            if entry.get("type") != "output_text":
                                continue
                            entry_text = entry.get("text", "")
                            if entry_text is not None:
                                parts.append(str(entry_text))
                    except Exception:
                        continue
                text = "".join(parts)
            if http_status != 200:
                err_value = response_data.get("error")
                if isinstance(err_value, dict):
                    err_text = err_value.get("message") or str(err_value)
                    error = str(err_text)
                elif err_value is not None:
                    error = str(err_value)
                else:
                    error = "HTTP " + str(http_status)
        else:
            if http_status != 200 and error is None:
                error = "HTTP " + str(http_status)
    except Exception as exc:
        error = _safe_error(exc)
    try:
        elapsed_seconds = round(float(time.perf_counter() - start), 2)
    except Exception:
        elapsed_seconds = 0.0
    try:
        prompt_tokens = int(prompt_tokens)
    except Exception:
        prompt_tokens = 0
    try:
        completion_tokens = int(completion_tokens)
    except Exception:
        completion_tokens = 0
    try:
        estimated_cost_usd = round(float(prompt_tokens * PRICE_IN_PER_TOKEN + completion_tokens * PRICE_OUT_PER_TOKEN), 6)
    except Exception:
        estimated_cost_usd = 0.0
    try:
        ok = bool(http_status == 200 and text)
    except Exception:
        ok = False
    if ok:
        error = None
    else:
        if error is None:
            try:
                if http_status is not None and http_status != 200:
                    error = "HTTP " + str(http_status)
                elif http_status == 200 and not text:
                    error = "Empty response text"
                else:
                    error = "Request failed"
            except Exception:
                error = "Request failed"
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        _write_trace_and_ledger(
            timestamp=timestamp,
            purpose=purpose,
            audit_id=audit_id,
            prompt=prompt,
            image_files=image_files,
            response_text=text,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            elapsed_seconds=elapsed_seconds,
            estimated_cost_usd=estimated_cost_usd,
            http_status=http_status,
            error=error,
            reasoning_effort=effort,
        )
    except Exception:
        pass
    return {
        "ok": ok,
        "text": text,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "elapsed_seconds": elapsed_seconds,
        "estimated_cost_usd": estimated_cost_usd,
        "error": error,
    }


def parse_json_reply(text):
    try:
        if not isinstance(text, str):
            return None
        cleaned = re.sub(r"```[A-Za-z0-9_-]*", "", text)
        first_brace = cleaned.find("{")
        first_bracket = cleaned.find("[")
        if first_brace == -1 and first_bracket == -1:
            return None
        if first_bracket == -1 or (first_brace != -1 and first_brace < first_bracket):
            start = first_brace
            end = cleaned.rfind("}")
            if end == -1 or end < start:
                return None
        else:
            start = first_bracket
            end = cleaned.rfind("]")
            if end == -1 or end < start:
                return None
        substring = cleaned[start:end + 1]
        return json.loads(substring)
    except Exception:
        return None


def ledger_total():
    try:
        calls = 0
        total = 0.0
        try:
            with open(LEDGER_PATH, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except FileNotFoundError:
            return {"calls": 0, "total_usd": 0.0}
        except Exception:
            return {"calls": 0, "total_usd": 0.0}
        for line in lines:
            try:
                stripped = line.strip()
                if not stripped:
                    continue
                record = json.loads(stripped)
                if not isinstance(record, dict):
                    continue
                calls += 1
                value = record.get("estimated_cost_usd", 0)
                try:
                    total += float(value or 0)
                except Exception:
                    pass
            except Exception:
                continue
        return {"calls": int(calls), "total_usd": round(float(total), 6)}
    except Exception:
        return {"calls": 0, "total_usd": 0.0}

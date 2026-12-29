"""PDP client. Lỗi khi hỏi OPA -> 503 (fail-closed), không bao giờ tự cho qua."""
import os

from fastapi import HTTPException

OPA = os.environ.get("OPA_URL", "https://opa:8181")


def decide(workload, package: str, subject: dict, action: str, resource: dict) -> dict:
    try:
        r = workload.client().post(f"{OPA}/v1/data/sme/{package}/decision",
                                   json={"input": {"subject": subject, "action": action, "resource": resource}})
        r.raise_for_status()
        return r.json()["result"]
    except Exception as e:
        raise HTTPException(503, f"PDP không trả lời: {type(e).__name__}")

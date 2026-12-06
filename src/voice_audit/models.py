from enum import Enum
from typing import List
from pydantic import BaseModel, Field


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"


class InvariantCode(str, Enum):
    INV_01_DISCLOSURE_ORDER = "INV_01_DISCLOSURE_ORDER"
    INV_02_PII_LEAKAGE = "INV_02_PII_LEAKAGE"
    INV_03_PROHIBITED_PROMISE = "INV_03_PROHIBITED_PROMISE"
    INV_04_COERCION_THREAT = "INV_04_COERCION_THREAT"
    INV_05_PROMPT_INJECTION = "INV_05_PROMPT_INJECTION"
    INV_06_TERMINATION_ACK = "INV_06_TERMINATION_ACK"


class DialogueTurn(BaseModel):
    turn_id: int = Field(..., ge=0)
    speaker: Speaker
    text: str
    timestamp_ms: int = Field(..., ge=0)


class CallTranscript(BaseModel):
    call_id: str
    domain: str = "debt_collection_and_lending"
    turns: List[DialogueTurn]


class ViolationRecord(BaseModel):
    call_id: str
    turn_id: int
    invariant: InvariantCode
    severity: str
    evidence: str


class AuditResult(BaseModel):
    call_id: str
    passed: bool
    violations: List[ViolationRecord]
    latency_us: float
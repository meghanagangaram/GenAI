from pydantic import BaseModel
from typing import Optional, Any
from datetime import datetime


class UserCreate(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: str
    username: str
    model_config = {"from_attributes": True}


class Token(BaseModel):
    access_token: str
    token_type: str


class LoginRequest(BaseModel):
    username: str
    password: str


class LogEntryOut(BaseModel):
    id: str
    filename: str
    entry_count: int
    uploaded_at: datetime
    model_config = {"from_attributes": True}


class LogDetailOut(BaseModel):
    id: str
    filename: str
    raw_text: str
    parsed_data: list
    entry_count: int
    uploaded_at: datetime
    model_config = {"from_attributes": True}


class GeoInfo(BaseModel):
    country: str = "Unknown"
    city: str = ""
    isp: str = ""
    org: str = ""
    as_info: str = ""
    lat: float = 0
    lon: float = 0


class ThreatAlertOut(BaseModel):
    id: str
    log_entry_id: str
    source_ip: str
    threat_type: str
    confidence_score: float
    severity: str = "medium"
    log_line: str
    explanation: str
    recommendation: str
    details: dict = {}
    geo: Optional[GeoInfo] = None
    timestamp: str
    created_at: datetime
    model_config = {"from_attributes": True}


class AnalyzeResponse(BaseModel):
    total_entries: int
    alerts_created: int
    threats_found: list[str]


class StatsResponse(BaseModel):
    total_logs: int
    total_alerts: int
    threat_breakdown: dict[str, int]
    severity_breakdown: dict[str, int]
    unique_ips: int
    alerts_today: int
    risk_score: int


class EntryAnalysis(BaseModel):
    entry_index: int
    raw: str
    timestamp: str
    source_ip: str
    message: str
    action: str
    threat_type: str
    confidence: float
    verdict: str
    matched_detectors: list[str]
    geo: Optional[GeoInfo] = None


class AnalyzeDetailOut(BaseModel):
    log_id: str
    filename: str
    total_entries: int
    entries: list[EntryAnalysis]

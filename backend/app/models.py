import uuid
from datetime import datetime
from sqlalchemy import Column, String, Text, DateTime, Float, Integer, ForeignKey, JSON
from sqlalchemy.orm import relationship
from .database import Base


def gen_uuid():
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=gen_uuid)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    logs = relationship("LogEntry", back_populates="owner")


class LogEntry(Base):
    __tablename__ = "log_entries"
    id = Column(String, primary_key=True, default=gen_uuid)
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    filename = Column(String, nullable=False)
    raw_text = Column(Text, nullable=False)
    parsed_data = Column(JSON, default=list)
    entry_count = Column(Integer, default=0)
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    owner = relationship("User", back_populates="logs")
    alerts = relationship("ThreatAlert", back_populates="log_entry", cascade="all, delete-orphan")


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"
    id = Column(String, primary_key=True, default=gen_uuid)
    log_entry_id = Column(String, ForeignKey("log_entries.id"), nullable=False)
    source_ip = Column(String, default="")
    threat_type = Column(String, nullable=False)
    confidence_score = Column(Float, default=0.0)
    severity = Column(String, default="medium")
    log_line = Column(Text, default="")
    explanation = Column(Text, default="")
    recommendation = Column(Text, default="")
    details = Column(JSON, default=dict)
    timestamp = Column(String, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
    log_entry = relationship("LogEntry", back_populates="alerts")

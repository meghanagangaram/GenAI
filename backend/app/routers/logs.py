from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import User, LogEntry
from ..schemas import LogEntryOut, LogDetailOut
from ..services.parser import parse_logs
from .auth import get_current_user

router = APIRouter(prefix="/logs", tags=["Logs"])


@router.post("/upload", response_model=LogEntryOut)
async def upload_log(
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw = await file.read()
    raw_text = raw.decode("utf-8", errors="ignore")
    parsed = parse_logs(raw_text)
    entry = LogEntry(
        user_id=user.id,
        filename=file.filename or "unknown.log",
        raw_text=raw_text,
        parsed_data=parsed,
        entry_count=len(parsed),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


@router.get("/", response_model=list[LogEntryOut])
def list_logs(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(LogEntry).filter(LogEntry.user_id == user.id).order_by(LogEntry.uploaded_at.desc()).all()


@router.get("/{log_id}", response_model=LogDetailOut)
def get_log(
    log_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    entry = db.query(LogEntry).filter(LogEntry.id == log_id, LogEntry.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Log not found")
    return entry


@router.delete("/{log_id}")
def delete_log(
    log_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    entry = db.query(LogEntry).filter(LogEntry.id == log_id, LogEntry.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Log not found")
    db.delete(entry)
    db.commit()
    return {"message": "Log deleted"}

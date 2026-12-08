from __future__ import annotations

from fastapi import Depends
from sqlmodel import Session

from ..db.session import get_session
from ..services.setup_service import apply_stored_connector_settings


def load_connector_runtime(session: Session = Depends(get_session)) -> None:
    apply_stored_connector_settings(session)

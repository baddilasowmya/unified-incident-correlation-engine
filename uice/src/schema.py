"""
M1 - Data Layer: Common Normalized Event Schema
--------------------------------------------------
Every data source (SIEM, EDR, Identity, Email) gets converted into this
common shape before it ever reaches the correlation engine. This is the
single most important design decision in the project: it's what lets one
correlation/AI layer reason across four completely different tools instead
of needing four separate bots.

Real-world equivalent: this is what SIEM vendors call "log normalization"
and what XDR platforms call a "unified data model" (UDM).
"""

from dataclasses import dataclass, field, asdict
from typing import Optional
import uuid


@dataclass
class NormalizedEvent:
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: str = ""            # ISO8601
    source: str = ""               # "siem" | "edr" | "identity" | "email"
    event_type: str = ""           # e.g. "network_connection", "process_create", "login", "email_received"
    host: Optional[str] = None     # hostname/asset, if applicable
    user: Optional[str] = None     # username, if applicable
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    process_name: Optional[str] = None
    parent_process: Optional[str] = None
    email_subject: Optional[str] = None
    email_sender: Optional[str] = None
    severity_hint: str = "info"    # "info" | "low" | "medium" | "high" (raw source's own guess, not final verdict)
    raw: dict = field(default_factory=dict)  # original untouched record, for evidence/audit trail

    def to_dict(self):
        return asdict(self)


SOURCE_TYPES = ["siem", "edr", "identity", "email"]

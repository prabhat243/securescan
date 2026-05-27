from pydantic import BaseModel, HttpUrl
from typing import List, Optional
from enum import Enum

class ScanModule(str, Enum):
    sql_injection = "sql_injection"
    xss = "xss"
    ssl_tls = "ssl_tls"
    port_scan = "port_scan"

class ScanRequest(BaseModel):
    target: str
    modules: List[ScanModule] = [
        ScanModule.sql_injection,
        ScanModule.xss,
        ScanModule.ssl_tls,
        ScanModule.port_scan
    ]

class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"

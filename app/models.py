"""
Modelos de datos (Pydantic) para validación de entrada/salida.
"""
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
from enum import Enum
import uuid


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatClassification(str, Enum):
    CONFIRMED_THREAT = "Amenaza Confirmada"
    POSSIBLE_THREAT = "Posible Amenaza"
    UNUSUAL_EVENT = "Evento Inusual"


class SecurityEvent(BaseModel):
    """Evento de seguridad recibido desde el endpoint de ingesta."""
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_ip: str = Field(..., description="IP origen del evento")
    destination_ip: Optional[str] = Field(None, description="IP destino")
    event_type: str = Field(..., description="Tipo de evento (login_failed, port_scan, malware_detected, etc.)")
    severity: SeverityLevel = Field(..., description="Nivel de severidad")
    description: str = Field(..., description="Descripción del evento")
    metadata: Optional[dict] = Field(default=None, description="Metadata adicional")

    class Config:
        json_schema_extra = {
            "example": {
                "source_ip": "192.168.1.105",
                "destination_ip": "10.0.0.50",
                "event_type": "port_scan",
                "severity": "high",
                "description": "Escaneo de puertos detectado desde IP interna hacia servidor de base de datos",
                "metadata": {
                    "ports_scanned": [22, 80, 443, 3306, 5432],
                    "scan_duration_seconds": 15,
                    "user_agent": "nmap/7.92"
                }
            }
        }


class ClassificationResult(BaseModel):
    """Resultado de la clasificación por SageMaker Mock."""
    event_id: str
    classification: ThreatClassification
    confidence: float = Field(..., ge=0.0, le=1.0)
    model_version: str = "threat-classifier-v1.0"


class GenAIExplanation(BaseModel):
    """Explicación generada por el LLM."""
    event_id: str
    classification: ThreatClassification
    technical_reason: str
    recommended_actions: list[str]
    llm_model: str


class AlertResponse(BaseModel):
    """Respuesta final enviada al SIEM/Dashboard via callback."""
    event_id: str
    original_event: SecurityEvent
    classification: ThreatClassification
    confidence: float
    technical_reason: str
    recommended_actions: list[str]
    processed_at: datetime = Field(default_factory=datetime.utcnow)
    pipeline_version: str = "1.0.0"


class IngestResponse(BaseModel):
    """Respuesta del endpoint de ingesta."""
    status: str = "accepted"
    event_id: str
    message: str
    queue_message_id: str

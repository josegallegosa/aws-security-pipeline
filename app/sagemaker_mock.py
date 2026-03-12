"""
Mock del servicio SageMaker para clasificación de amenazas.
Simula un endpoint de inferencia de ML que clasifica eventos de seguridad.
En producción, esto sería una llamada real a SageMaker Runtime.
"""
import random
import logging
from app.models import (
    SecurityEvent,
    ClassificationResult,
    ThreatClassification,
    SeverityLevel,
)

logger = logging.getLogger(__name__)

# Reglas de clasificación basadas en heurísticas que simulan un modelo ML
CLASSIFICATION_RULES = {
    # event_type -> (classification, confidence_range)
    "malware_detected": (ThreatClassification.CONFIRMED_THREAT, (0.85, 0.99)),
    "ransomware": (ThreatClassification.CONFIRMED_THREAT, (0.90, 0.99)),
    "data_exfiltration": (ThreatClassification.CONFIRMED_THREAT, (0.80, 0.95)),
    "brute_force": (ThreatClassification.CONFIRMED_THREAT, (0.75, 0.92)),
    "port_scan": (ThreatClassification.POSSIBLE_THREAT, (0.60, 0.85)),
    "login_failed": (ThreatClassification.POSSIBLE_THREAT, (0.50, 0.75)),
    "suspicious_download": (ThreatClassification.POSSIBLE_THREAT, (0.55, 0.80)),
    "unusual_traffic": (ThreatClassification.UNUSUAL_EVENT, (0.40, 0.65)),
    "config_change": (ThreatClassification.UNUSUAL_EVENT, (0.35, 0.60)),
    "new_device": (ThreatClassification.UNUSUAL_EVENT, (0.30, 0.55)),
}

# Ajuste por severidad
SEVERITY_BOOST = {
    SeverityLevel.CRITICAL: 0.15,
    SeverityLevel.HIGH: 0.10,
    SeverityLevel.MEDIUM: 0.0,
    SeverityLevel.LOW: -0.10,
}


def classify_event(event: SecurityEvent) -> ClassificationResult:
    """
    Simula la clasificación de un evento por un modelo de SageMaker.

    En producción, esto haría:
        client = boto3.client('sagemaker-runtime')
        response = client.invoke_endpoint(
            EndpointName='threat-classifier',
            ContentType='application/json',
            Body=json.dumps(event.dict())
        )
    """
    logger.info(f"[Mock SageMaker] Clasificando evento: {event.event_id} | Tipo: {event.event_type}")

    # Buscar regla de clasificación
    event_type_lower = event.event_type.lower()
    if event_type_lower in CLASSIFICATION_RULES:
        classification, confidence_range = CLASSIFICATION_RULES[event_type_lower]
    else:
        # Evento desconocido: clasificar según severidad
        if event.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH):
            classification = ThreatClassification.POSSIBLE_THREAT
            confidence_range = (0.50, 0.70)
        else:
            classification = ThreatClassification.UNUSUAL_EVENT
            confidence_range = (0.30, 0.50)

    # Calcular confianza con variación simulada
    base_confidence = random.uniform(*confidence_range)
    severity_adjustment = SEVERITY_BOOST.get(event.severity, 0.0)
    confidence = min(max(base_confidence + severity_adjustment, 0.0), 1.0)

    result = ClassificationResult(
        event_id=event.event_id,
        classification=classification,
        confidence=round(confidence, 4),
    )

    logger.info(
        f"[Mock SageMaker] Resultado: {result.classification.value} "
        f"(confianza: {result.confidence:.2%})"
    )
    return result

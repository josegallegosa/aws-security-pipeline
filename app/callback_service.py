"""
Servicio de Callback para enviar resultados al SIEM/Dashboard.
Implementa reintentos con exponential backoff para resiliencia.
"""
import httpx
import logging
import json
from datetime import datetime
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from app.models import AlertResponse, SecurityEvent, ClassificationResult, GenAIExplanation
from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


def build_alert_response(
    event: SecurityEvent,
    classification: ClassificationResult,
    explanation: GenAIExplanation,
) -> AlertResponse:
    """Construye el payload final de respuesta para el SIEM."""
    return AlertResponse(
        event_id=event.event_id,
        original_event=event,
        classification=classification.classification,
        confidence=classification.confidence,
        technical_reason=explanation.technical_reason,
        recommended_actions=explanation.recommended_actions,
        processed_at=datetime.utcnow(),
    )


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=10),
    retry=retry_if_exception_type((httpx.ConnectError, httpx.TimeoutException)),
    before_sleep=lambda retry_state: logger.warning(
        f"Reintento {retry_state.attempt_number}/3 para callback..."
    ),
)
def send_callback(alert: AlertResponse) -> dict:
    """
    Envía el resultado procesado a la API externa (SIEM/Dashboard).
    Implementa reintentos con exponential backoff.
    """
    callback_url = settings.CALLBACK_URL
    payload = alert.model_dump(mode="json")

    logger.info(f"Enviando callback a {callback_url} | Event: {alert.event_id}")

    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.post(
                callback_url,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Pipeline-Version": alert.pipeline_version,
                    "X-Event-ID": alert.event_id,
                },
            )
            response.raise_for_status()

            logger.info(
                f"Callback exitoso | Status: {response.status_code} | "
                f"Event: {alert.event_id}"
            )
            return {
                "status": "delivered",
                "status_code": response.status_code,
                "event_id": alert.event_id,
            }

    except httpx.HTTPStatusError as e:
        logger.error(
            f"Callback HTTP error | Status: {e.response.status_code} | "
            f"Event: {alert.event_id} | Response: {e.response.text}"
        )
        return {
            "status": "failed",
            "status_code": e.response.status_code,
            "event_id": alert.event_id,
            "error": str(e),
        }

    except Exception as e:
        logger.error(f"Callback error | Event: {alert.event_id} | Error: {e}")
        raise

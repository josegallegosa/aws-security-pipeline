"""
Worker que consume mensajes de SQS, clasifica eventos y genera explicaciones.
Ejecuta el pipeline completo: SQS -> SageMaker Mock -> GenAI -> Callback SIEM.
"""
import json
import time
import signal
import logging
import sys
from datetime import datetime

from app.config import get_settings
from app.models import SecurityEvent
from app.aws_clients import (
    get_sqs_client,
    get_or_create_queue,
    receive_from_sqs,
    delete_from_sqs,
)
from app.sagemaker_mock import classify_event
from app.genai_explainer import generate_explanation
from app.callback_service import build_alert_response, send_callback

# ============================================================
# Logging
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("worker")

settings = get_settings()

# ============================================================
# Graceful shutdown
# ============================================================
running = True


def signal_handler(signum, frame):
    global running
    logger.info(f"Señal {signum} recibida. Deteniendo worker...")
    running = False


signal.signal(signal.SIGTERM, signal_handler)
signal.signal(signal.SIGINT, signal_handler)


# ============================================================
# Pipeline Processing
# ============================================================
def process_message(message: dict) -> dict:
    """
    Procesa un mensaje individual del pipeline completo:
    1. Deserializar evento de seguridad
    2. Clasificar con SageMaker Mock
    3. Generar explicación con GenAI
    4. Enviar callback al SIEM
    """
    start_time = time.time()
    message_body = json.loads(message["Body"])

    logger.info("=" * 50)
    logger.info(f"PROCESANDO EVENTO: {message_body.get('event_id', 'unknown')}")
    logger.info("=" * 50)

    # --- Paso 1: Deserializar evento ---
    logger.info("[1/4] Deserializando evento de seguridad...")
    event = SecurityEvent(**message_body)
    logger.info(f"  Tipo: {event.event_type} | Severidad: {event.severity.value}")

    # --- Paso 2: Clasificar con SageMaker Mock ---
    logger.info("[2/4] Clasificando evento (Mock SageMaker)...")
    classification = classify_event(event)
    logger.info(
        f"  Clasificación: {classification.classification.value} | "
        f"Confianza: {classification.confidence:.2%}"
    )

    # --- Paso 3: Generar explicación con GenAI ---
    logger.info("[3/4] Generando explicación técnica (GenAI)...")
    explanation = generate_explanation(event, classification)
    logger.info(f"  Razón: {explanation.technical_reason[:100]}...")
    logger.info(f"  Acciones recomendadas: {len(explanation.recommended_actions)}")

    # --- Paso 4: Enviar callback al SIEM ---
    logger.info("[4/4] Enviando resultado al SIEM (Callback)...")
    alert = build_alert_response(event, classification, explanation)

    try:
        callback_result = send_callback(alert)
        logger.info(f"  Callback status: {callback_result['status']}")
    except Exception as e:
        logger.error(f"  Error en callback (no-fatal): {e}")
        callback_result = {"status": "failed", "error": str(e)}

    elapsed = time.time() - start_time
    logger.info(f"Pipeline completado en {elapsed:.2f}s")
    logger.info("=" * 50)

    return {
        "event_id": event.event_id,
        "classification": classification.classification.value,
        "confidence": classification.confidence,
        "callback_status": callback_result.get("status", "unknown"),
        "processing_time_seconds": round(elapsed, 2),
    }


def run_worker():
    """Loop principal del worker. Consume mensajes de SQS continuamente."""
    logger.info("=" * 60)
    logger.info("INICIANDO SQS WORKER")
    logger.info(f"Queue: {settings.SQS_QUEUE_NAME}")
    logger.info(f"Poll interval: {settings.WORKER_POLL_INTERVAL}s")
    logger.info(f"LLM Provider: {settings.LLM_PROVIDER}")
    logger.info(f"Callback URL: {settings.CALLBACK_URL}")
    logger.info("=" * 60)

    # Inicializar SQS
    sqs_client = get_sqs_client()
    queue_url = get_or_create_queue(sqs_client)
    logger.info(f"Conectado a SQS: {queue_url}")

    messages_processed = 0
    errors_count = 0

    while running:
        try:
            messages = receive_from_sqs(
                sqs_client, queue_url, max_messages=settings.WORKER_MAX_MESSAGES
            )

            if not messages:
                logger.debug("Sin mensajes en cola. Esperando...")
                continue

            for message in messages:
                if not running:
                    break

                try:
                    result = process_message(message)
                    # Eliminar mensaje de la cola solo si se procesó correctamente
                    delete_from_sqs(sqs_client, queue_url, message["ReceiptHandle"])
                    messages_processed += 1

                    logger.info(
                        f"Stats: Procesados={messages_processed} | Errores={errors_count}"
                    )

                except Exception as e:
                    errors_count += 1
                    logger.error(
                        f"Error procesando mensaje: {e} | "
                        f"El mensaje volverá a la cola tras el visibility timeout"
                    )

        except Exception as e:
            logger.error(f"Error en el loop del worker: {e}")
            time.sleep(settings.WORKER_POLL_INTERVAL)

    logger.info(
        f"Worker detenido. Total procesados: {messages_processed} | Errores: {errors_count}"
    )


if __name__ == "__main__":
    run_worker()

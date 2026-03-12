"""
AWS Security Intelligence Pipeline - FastAPI Application.
Endpoint de ingesta que recibe eventos de seguridad y los envía a SQS.
"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.models import SecurityEvent, IngestResponse
from app.aws_clients import get_sqs_client, get_or_create_queue, send_to_sqs

# ============================================================
# Logging Configuration
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

settings = get_settings()

# ============================================================
# App State (initialized at startup)
# ============================================================
app_state = {"sqs_client": None, "queue_url": None}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Inicialización y limpieza de recursos al iniciar/detener la app."""
    logger.info("=" * 60)
    logger.info(f"Iniciando {settings.APP_NAME} v{settings.APP_VERSION}")
    logger.info(f"AWS Endpoint: {settings.AWS_ENDPOINT_URL}")
    logger.info(f"SQS Queue: {settings.SQS_QUEUE_NAME}")
    logger.info("=" * 60)

    # Inicializar cliente SQS y obtener/crear cola
    try:
        app_state["sqs_client"] = get_sqs_client()
        app_state["queue_url"] = get_or_create_queue(app_state["sqs_client"])
        logger.info("Conexión a SQS establecida correctamente")
    except Exception as e:
        logger.error(f"Error conectando a SQS: {e}")
        logger.warning("La app iniciará, pero el envío a SQS puede fallar")

    yield

    logger.info("Apagando aplicación...")


# ============================================================
# FastAPI App
# ============================================================
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Pipeline de inteligencia de seguridad que recibe eventos sospechosos, "
        "los clasifica usando ML (SageMaker Mock) y genera explicaciones con GenAI."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# Endpoints
# ============================================================
@app.get("/", tags=["Health"])
async def root():
    """Health check básico."""
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Health check detallado con estado de SQS."""
    sqs_status = "connected" if app_state["queue_url"] else "disconnected"
    return {
        "status": "healthy",
        "sqs_status": sqs_status,
        "queue_url": app_state["queue_url"],
        "config": {
            "aws_region": settings.AWS_REGION,
            "queue_name": settings.SQS_QUEUE_NAME,
            "llm_provider": settings.LLM_PROVIDER,
        },
    }


@app.post(
    "/api/v1/events",
    response_model=IngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Ingestion"],
    summary="Ingestar evento de seguridad",
    description="Recibe un evento de seguridad sospechoso y lo envía a la cola SQS para procesamiento asíncrono.",
)
async def ingest_event(event: SecurityEvent):
    """
    Endpoint principal de ingesta.
    1. Valida el evento con Pydantic
    2. Envía el evento a SQS para procesamiento asíncrono
    3. Retorna confirmación con el ID del mensaje
    """
    logger.info(
        f"Evento recibido | ID: {event.event_id} | "
        f"Tipo: {event.event_type} | Severidad: {event.severity.value}"
    )

    if not app_state["sqs_client"] or not app_state["queue_url"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio SQS no disponible. Intente más tarde.",
        )

    try:
        message_id = send_to_sqs(
            sqs_client=app_state["sqs_client"],
            queue_url=app_state["queue_url"],
            message=event.model_dump(mode="json"),
        )

        return IngestResponse(
            status="accepted",
            event_id=event.event_id,
            message=f"Evento encolado exitosamente para procesamiento",
            queue_message_id=message_id,
        )

    except Exception as e:
        logger.error(f"Error encolando evento {event.event_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error al encolar el evento: {str(e)}",
        )


@app.get("/api/v1/events/sample", tags=["Utilities"])
async def get_sample_event():
    """Retorna un evento de ejemplo para testing."""
    return {
        "source_ip": "192.168.1.105",
        "destination_ip": "10.0.0.50",
        "event_type": "port_scan",
        "severity": "high",
        "description": "Escaneo de puertos detectado desde IP interna hacia servidor de base de datos",
        "metadata": {
            "ports_scanned": [22, 80, 443, 3306, 5432],
            "scan_duration_seconds": 15,
            "user_agent": "nmap/7.92",
        },
    }

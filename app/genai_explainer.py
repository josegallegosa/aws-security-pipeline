"""
Servicio de Explicabilidad con GenAI.
Genera razones técnicas de la clasificación usando un LLM.
Soporta: Mock local, AWS Bedrock (producción).
"""
import json
import logging
import random
from app.models import (
    SecurityEvent,
    ClassificationResult,
    GenAIExplanation,
    ThreatClassification,
)
from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

# ============================================================
# Templates de explicación (Mock LLM)
# ============================================================
EXPLANATION_TEMPLATES = {
    ThreatClassification.CONFIRMED_THREAT: {
        "reasons": [
            "El análisis de patrones de red indica comportamiento consistente con {event_type}. "
            "La IP origen ({source_ip}) ha sido correlacionada con actividad maliciosa previa. "
            "El nivel de severidad '{severity}' junto con la confianza del modelo ({confidence:.1%}) "
            "confirma que este evento representa una amenaza activa que requiere respuesta inmediata.",

            "Se detectó actividad de tipo '{event_type}' originada desde {source_ip} con destino a {dest_ip}. "
            "Los indicadores de compromiso (IoC) coinciden con patrones conocidos de ataques. "
            "La clasificación con confianza de {confidence:.1%} sugiere una amenaza confirmada "
            "basada en el comportamiento anómalo observado en el tráfico de red.",

            "El evento '{event_type}' desde {source_ip} presenta características típicas de un ataque activo. "
            "El análisis de anomalías basado en el baseline de comportamiento normal del sistema "
            "muestra desviaciones significativas. Con una confianza de {confidence:.1%} y severidad '{severity}', "
            "se clasifica como amenaza confirmada.",
        ],
        "actions": [
            "Aislar inmediatamente la IP {source_ip} mediante reglas de Security Group",
            "Activar el protocolo de respuesta ante incidentes (IR)",
            "Capturar snapshot del tráfico de red para análisis forense",
            "Notificar al equipo SOC para investigación prioritaria",
            "Revisar logs de CloudTrail para actividad relacionada",
            "Bloquear comunicación saliente desde los hosts afectados",
        ],
    },
    ThreatClassification.POSSIBLE_THREAT: {
        "reasons": [
            "El evento '{event_type}' desde {source_ip} muestra patrones que podrían indicar "
            "actividad maliciosa, pero no hay suficiente evidencia para confirmarlo. "
            "La confianza del modelo es {confidence:.1%}, lo que sugiere que se necesita "
            "correlación adicional con otros eventos para una clasificación definitiva.",

            "Se observó comportamiento sospechoso de tipo '{event_type}' originado desde {source_ip}. "
            "Si bien los indicadores no son concluyentes, la severidad '{severity}' y el contexto "
            "del evento justifican monitoreo activo. El modelo asigna una confianza de {confidence:.1%}.",

            "El análisis del evento '{event_type}' revela patrones parcialmente consistentes con "
            "actividad maliciosa. La IP {source_ip} no aparece en listas negras conocidas, pero "
            "el comportamiento observado es atípico. Confianza: {confidence:.1%}.",
        ],
        "actions": [
            "Incrementar el nivel de logging para la IP {source_ip}",
            "Configurar alerta en CloudWatch para actividad adicional",
            "Correlacionar con eventos previos de las últimas 24 horas",
            "Revisar configuraciones de WAF y Security Groups",
            "Programar análisis detallado con el equipo de seguridad",
        ],
    },
    ThreatClassification.UNUSUAL_EVENT: {
        "reasons": [
            "El evento '{event_type}' desde {source_ip} ha sido clasificado como inusual "
            "pero no necesariamente malicioso. Puede tratarse de una actividad legítima fuera "
            "del patrón normal. La confianza del modelo es {confidence:.1%}, indicando baja "
            "probabilidad de amenaza real.",

            "Se registró actividad de tipo '{event_type}' que se desvía del comportamiento base "
            "esperado. La IP {source_ip} no presenta indicadores de compromiso conocidos. "
            "Con severidad '{severity}' y confianza {confidence:.1%}, se recomienda registro "
            "para análisis de tendencias.",

            "El evento '{event_type}' representa una desviación estadística del comportamiento "
            "normal, pero no coincide con patrones de ataque conocidos. Origen: {source_ip}. "
            "Confianza de {confidence:.1%} en la clasificación como evento inusual.",
        ],
        "actions": [
            "Registrar evento para análisis de tendencias en CloudWatch",
            "Actualizar el baseline de comportamiento normal",
            "Verificar si hay cambios de configuración recientes",
            "Incluir en el reporte semanal de seguridad",
        ],
    },
}


def generate_explanation_mock(
    event: SecurityEvent, classification: ClassificationResult
) -> GenAIExplanation:
    """
    Genera una explicación técnica usando templates (Mock LLM).
    Simula lo que haría una llamada a AWS Bedrock o cualquier LLM.
    """
    logger.info(f"[Mock LLM] Generando explicación para evento: {event.event_id}")

    templates = EXPLANATION_TEMPLATES[classification.classification]

    # Seleccionar template aleatorio y formatear
    reason_template = random.choice(templates["reasons"])
    reason = reason_template.format(
        event_type=event.event_type,
        source_ip=event.source_ip,
        dest_ip=event.destination_ip or "N/A",
        severity=event.severity.value,
        confidence=classification.confidence,
    )

    # Seleccionar acciones recomendadas (3-4)
    num_actions = random.randint(3, min(4, len(templates["actions"])))
    actions = random.sample(templates["actions"], num_actions)
    actions = [a.format(source_ip=event.source_ip) for a in actions]

    return GenAIExplanation(
        event_id=event.event_id,
        classification=classification.classification,
        technical_reason=reason,
        recommended_actions=actions,
        llm_model="mock-llm-v1.0",
    )


async def generate_explanation_bedrock(
    event: SecurityEvent, classification: ClassificationResult
) -> GenAIExplanation:
    """
    Genera una explicación usando AWS Bedrock (Claude).
    Para uso en producción con credenciales reales de AWS.
    """
    import boto3

    logger.info(f"[Bedrock] Generando explicación para evento: {event.event_id}")

    client = boto3.client(
        "bedrock-runtime",
        region_name=settings.AWS_REGION,
        endpoint_url=settings.AWS_ENDPOINT_URL if settings.DEBUG else None,
    )

    prompt = f"""Eres un analista de ciberseguridad experto. Analiza el siguiente evento de seguridad 
y proporciona una explicación técnica detallada de por qué fue clasificado como "{classification.classification.value}".

EVENTO:
- Tipo: {event.event_type}
- IP Origen: {event.source_ip}
- IP Destino: {event.destination_ip or 'N/A'}
- Severidad: {event.severity.value}
- Descripción: {event.description}
- Metadata: {json.dumps(event.metadata) if event.metadata else 'N/A'}

CLASIFICACIÓN:
- Clase: {classification.classification.value}
- Confianza: {classification.confidence:.2%}

Responde ÚNICAMENTE con un JSON válido con esta estructura:
{{
    "technical_reason": "Explicación técnica detallada...",
    "recommended_actions": ["Acción 1", "Acción 2", "Acción 3"]
}}"""

    try:
        response = client.invoke_model(
            modelId=settings.LLM_MODEL_ID,
            contentType="application/json",
            accept="application/json",
            body=json.dumps({
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
            }),
        )

        response_body = json.loads(response["body"].read())
        content = response_body["content"][0]["text"]
        parsed = json.loads(content)

        return GenAIExplanation(
            event_id=event.event_id,
            classification=classification.classification,
            technical_reason=parsed["technical_reason"],
            recommended_actions=parsed["recommended_actions"],
            llm_model=settings.LLM_MODEL_ID,
        )

    except Exception as e:
        logger.error(f"[Bedrock] Error: {e}. Fallback a Mock LLM.")
        return generate_explanation_mock(event, classification)


def generate_explanation(
    event: SecurityEvent, classification: ClassificationResult
) -> GenAIExplanation:
    """Router: selecciona el proveedor de LLM según configuración."""
    if settings.LLM_PROVIDER == "bedrock":
        import asyncio
        return asyncio.get_event_loop().run_until_complete(
            generate_explanation_bedrock(event, classification)
        )
    else:
        return generate_explanation_mock(event, classification)

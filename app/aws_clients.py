"""
Clientes AWS centralizados.
Usa LocalStack en desarrollo y servicios reales de AWS en producción.
"""
import boto3
import json
import logging
from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


def get_sqs_client():
    """Crea un cliente SQS apuntando a LocalStack o AWS real."""
    return boto3.client(
        "sqs",
        region_name=settings.AWS_REGION,
        endpoint_url=settings.AWS_ENDPOINT_URL,
        aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
        aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
    )


def get_or_create_queue(sqs_client) -> str:
    """Obtiene la URL de la cola SQS, creándola si no existe."""
    try:
        response = sqs_client.get_queue_url(QueueName=settings.SQS_QUEUE_NAME)
        queue_url = response["QueueUrl"]
        logger.info(f"Cola SQS encontrada: {queue_url}")
        return queue_url
    except sqs_client.exceptions.QueueDoesNotExist:
        logger.info(f"Creando cola SQS: {settings.SQS_QUEUE_NAME}")
        response = sqs_client.create_queue(
            QueueName=settings.SQS_QUEUE_NAME,
            Attributes={
                "VisibilityTimeout": "60",
                "MessageRetentionPeriod": "86400",  # 24 horas
                "ReceiveMessageWaitTimeSeconds": "20",  # Long polling
            },
        )
        queue_url = response["QueueUrl"]
        logger.info(f"Cola SQS creada: {queue_url}")
        return queue_url


def send_to_sqs(sqs_client, queue_url: str, message: dict) -> str:
    """Envía un mensaje a la cola SQS. Retorna el MessageId."""
    try:
        response = sqs_client.send_message(
            QueueUrl=queue_url,
            MessageBody=json.dumps(message, default=str),
            MessageAttributes={
                "EventType": {
                    "DataType": "String",
                    "StringValue": message.get("event_type", "unknown"),
                },
                "Severity": {
                    "DataType": "String",
                    "StringValue": message.get("severity", "unknown"),
                },
            },
        )
        message_id = response["MessageId"]
        logger.info(f"Mensaje enviado a SQS: {message_id}")
        return message_id
    except Exception as e:
        logger.error(f"Error enviando mensaje a SQS: {e}")
        raise


def receive_from_sqs(sqs_client, queue_url: str, max_messages: int = 1) -> list:
    """Recibe mensajes de la cola SQS usando long polling."""
    try:
        response = sqs_client.receive_message(
            QueueUrl=queue_url,
            MaxNumberOfMessages=min(max_messages, 10),
            WaitTimeSeconds=20,
            MessageAttributeNames=["All"],
            AttributeNames=["All"],
        )
        messages = response.get("Messages", [])
        logger.info(f"Recibidos {len(messages)} mensajes de SQS")
        return messages
    except Exception as e:
        logger.error(f"Error recibiendo mensajes de SQS: {e}")
        raise


def delete_from_sqs(sqs_client, queue_url: str, receipt_handle: str):
    """Elimina un mensaje procesado de la cola."""
    try:
        sqs_client.delete_message(
            QueueUrl=queue_url, ReceiptHandle=receipt_handle
        )
        logger.info("Mensaje eliminado de SQS exitosamente")
    except Exception as e:
        logger.error(f"Error eliminando mensaje de SQS: {e}")
        raise

"""
Configuración centralizada del proyecto.
Usa variables de entorno para mantener seguridad en credenciales.
"""
import os
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # --- AWS Configuration ---
    AWS_REGION: str = os.getenv("AWS_REGION", "us-east-1")
    AWS_ACCESS_KEY_ID: str = os.getenv("AWS_ACCESS_KEY_ID", "test")
    AWS_SECRET_ACCESS_KEY: str = os.getenv("AWS_SECRET_ACCESS_KEY", "test")
    AWS_ENDPOINT_URL: str = os.getenv("AWS_ENDPOINT_URL", "http://localstack:4566")

    # --- SQS Configuration ---
    SQS_QUEUE_NAME: str = os.getenv("SQS_QUEUE_NAME", "security-events-queue")

    # --- SageMaker Mock ---
    SAGEMAKER_ENDPOINT_NAME: str = os.getenv("SAGEMAKER_ENDPOINT_NAME", "threat-classifier")

    # --- GenAI / LLM Configuration ---
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "mock")  # "mock", "bedrock", "openai"
    LLM_MODEL_ID: str = os.getenv("LLM_MODEL_ID", "anthropic.claude-3-sonnet-20240229-v1:0")

    # --- Callback / SIEM Configuration ---
    CALLBACK_URL: str = os.getenv("CALLBACK_URL", "http://callback-server:8001/api/v1/alerts")

    # --- Worker Configuration ---
    WORKER_POLL_INTERVAL: int = int(os.getenv("WORKER_POLL_INTERVAL", "5"))
    WORKER_MAX_MESSAGES: int = int(os.getenv("WORKER_MAX_MESSAGES", "10"))

    # --- App Configuration ---
    APP_NAME: str = "AWS Security Intelligence Pipeline"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = os.getenv("DEBUG", "true").lower() == "true"

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    return Settings()

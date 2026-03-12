# AWS Security Intelligence Pipeline

Pipeline de inteligencia de seguridad que procesa eventos sospechosos en tiempo real utilizando el ecosistema AWS.

## Arquitectura

El flujo comienza con un Evento JSON (Ingesta), que envía los datos a una API construida con FastAPI expuesta en el puerto 8000. Esta API reenvía los eventos a una cola AWS SQS simulada mediante LocalStack. Desde la cola, un Worker Processor consume los mensajes y los procesa. El resultado del procesamiento se envía al SIEM/Dashboard, disponible en el puerto 8001, donde se visualizan los eventos.
A su vez, el Worker Processor se conecta con dos servicios adicionales. Por un lado, consulta un Mock SageMaker que actúa como clasificador de los eventos. Por otro lado, invoca un GenAI Explainer que puede ser un LLM simulado o estar respaldado por AWS Bedrock, encargado de generar explicaciones en lenguaje natural sobre los eventos procesados.
```

### Flujo del Pipeline

1. **Ingesta (FastAPI)**: Recibe eventos JSON via POST y los publica en SQS
2. **Desacoplamiento (SQS)**: Cola de mensajes que garantiza procesamiento asíncrono y resiliente
3. **Clasificación (Mock SageMaker)**: Clasifica en: *Amenaza Confirmada*, *Posible Amenaza* o *Evento Inusual*
4. **Explicabilidad (GenAI)**: Genera razón técnica de la clasificación con acciones recomendadas
5. **Callback (SIEM)**: Envía resultado final a API de monitoreo con reintentos exponenciales

## Quick Start

### Prerrequisitos

- [Docker](https://docs.docker.com/get-docker/) y [Docker Compose](https://docs.docker.com/compose/install/)
- Python 3.12+ (solo para tests locales)

### Levantar el proyecto

```bash
# 1. Clonar el repositorio
git clone https://github.com/<tu-usuario>/aws-security-pipeline.git
cd aws-security-pipeline

# 2. Copiar variables de entorno
cp .env.example .env

# 3. Levantar todos los servicios
docker compose up --build -d

# 4. Verificar que todo está corriendo
docker compose ps
```

### Enviar eventos de prueba

```bash
# Opción 1: Script automatizado (5 eventos variados)
pip install httpx
python scripts/send_test_events.py

# Opción 2: curl manual
curl -X POST http://localhost:8000/api/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "source_ip": "192.168.1.105",
    "destination_ip": "10.0.0.50",
    "event_type": "port_scan",
    "severity": "high",
    "description": "Escaneo de puertos detectado desde IP interna",
    "metadata": {
      "ports_scanned": [22, 80, 443, 3306, 5432]
    }
  }'
```

### Ver resultados

| Servicio | URL | Descripción |
|----------|-----|-------------|
| API Docs (Swagger) | http://localhost:8000/docs | Documentación interactiva de la API |
| Health Check | http://localhost:8000/health | Estado del servicio y conexión SQS |
| SIEM Dashboard | http://localhost:8001 | Dashboard visual de alertas procesadas |
| Alerts API | http://localhost:8001/api/v1/alerts | Lista JSON de alertas |
| LocalStack | http://localhost:4566 | Servicios AWS simulados |

## Estructura del Proyecto

```
aws-security-pipeline/
├── app/                          # Código principal del microservicio
│   ├── __init__.py
│   ├── main.py                   # FastAPI app + endpoint de ingesta
│   ├── config.py                 # Configuración centralizada (env vars)
│   ├── models.py                 # Modelos Pydantic (validación)
│   ├── aws_clients.py            # Clientes AWS (SQS via boto3)
│   ├── sagemaker_mock.py         # Mock de clasificación ML (SageMaker)
│   ├── genai_explainer.py        # Explicabilidad GenAI (Mock + Bedrock)
│   └── callback_service.py       # Servicio de callback al SIEM
├── worker/                       # Worker de procesamiento
│   ├── __init__.py
│   └── processor.py              # Consumer SQS + pipeline completo
├── infra/                        # Infraestructura como Código
│   └── main.tf                   # Terraform (SQS, IAM, CloudWatch)
├── tests/                        # Tests unitarios
│   └── test_pipeline.py
├── scripts/                      # Scripts utilitarios
│   └── send_test_events.py       # Envío de eventos de prueba
├── Dockerfile                    # Multi-stage (api, worker, callback)
├── docker-compose.yml            # Orquestación completa
├── requirements.txt              # Dependencias Python
├── .env.example                  # Template de variables de entorno
├── .gitignore
└── README.md
```

## Tests

```bash
# Instalar dependencias de desarrollo
pip install -r requirements.txt pytest

# Ejecutar tests
pytest tests/ -v

# Con cobertura
pytest tests/ -v --cov=app --cov-report=term-missing
```

## Infraestructura como Código (Terraform)

El directorio `infra/` contiene la configuración de Terraform para desplegar en AWS real:

```bash
cd infra/

# Inicializar
terraform init

# Ver plan de ejecución
terraform plan

# Aplicar (requiere credenciales AWS configuradas)
terraform apply
```

Recursos creados:
- **SQS Queue** con Dead Letter Queue y políticas de acceso
- **IAM Role** para ECS tasks con permisos a SQS, Bedrock y SageMaker
- **CloudWatch** Log Groups y alarmas para DLQ
- **Monitoreo** con alarma cuando hay mensajes fallidos en DLQ

## Seguridad

- Las credenciales AWS se manejan exclusivamente via variables de entorno (nunca hardcodeadas)
- El Dockerfile usa un usuario non-root (`appuser`)
- Las políticas IAM en Terraform siguen el principio de mínimo privilegio
- El archivo `.env` está excluido de Git via `.gitignore`
- El callback service implementa reintentos con exponential backoff

## Escalabilidad en Producción

Para un entorno productivo de AWS, el flujo se escalaría así:

1. **API**: Desplegar en **ECS Fargate** detrás de un **ALB** con auto-scaling basado en requests/segundo
2. **SQS**: Ya es serverless y escala automáticamente. Agregar Dead Letter Queue para mensajes fallidos
3. **Worker**: Escalar horizontalmente con ECS tasks. Usar **SQS-based auto-scaling** para ajustar workers según profundidad de cola
4. **SageMaker**: Endpoint con auto-scaling configurado por `InvocationsPerInstance`
5. **Bedrock**: Serverless por naturaleza, solo gestionar throughput provisioned si es necesario
6. **Monitoreo**: CloudWatch dashboards + alarmas SNS para métricas clave (latencia, errores, DLQ depth)

## Configuración para Producción (AWS Real)

```bash
# Cambiar endpoint para apuntar a AWS real (en lugar de LocalStack)
AWS_ENDPOINT_URL=  # Dejar vacío o remover para usar AWS real
AWS_ACCESS_KEY_ID=<tu-access-key>
AWS_SECRET_ACCESS_KEY=<tu-secret-key>

# Habilitar Bedrock como LLM
LLM_PROVIDER=bedrock
LLM_MODEL_ID=anthropic.claude-3-sonnet-20240229-v1:0

# Callback a SIEM real
CALLBACK_URL=https://tu-siem.empresa.com/api/v1/alerts
```

## Tecnologías

- **Python 3.12** + **FastAPI** + **Pydantic v2**
- **Boto3** (SDK AWS) + **LocalStack** (simulación local)
- **Docker** + **Docker Compose**
- **Terraform** (IaC)
- **httpx** + **tenacity** (HTTP client con reintentos)
- **pytest** (testing)

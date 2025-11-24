# Snyk Full Bridge MCP

Este proyecto expone el CLI de Snyk como un servidor MCP (Model Context Protocol) usando FastMCP, permitiendo ejecutar análisis de seguridad automatizados sobre dependencias, código fuente, infraestructura como código y contenedores desde cualquier cliente MCP compatible.

## Características principales
- **Escaneo de dependencias (SCA):** Detecta vulnerabilidades conocidas en librerías open source.
- **Escaneo de código fuente (SAST):** Identifica malas prácticas y vulnerabilidades en el código.
- **Escaneo de infraestructura (IaC):** Analiza archivos Terraform, Kubernetes, Helm, etc. en busca de errores de configuración.
- **Escaneo de contenedores:** Busca vulnerabilidades en imágenes Docker.

## Requisitos
- Python 3.8+
- [Snyk CLI](https://docs.snyk.io/snyk-cli/install-the-snyk-cli) instalado y autenticado (`snyk auth`)
- Docker (solo para escaneo de contenedores)

Instala las dependencias de Python:
```bash
pip install -r requirements.txt
```

## Uso
1. Inicia el servidor MCP:
   ```bash
   python snyk_bridge.py
   ```
2. Usa un cliente MCP para invocar las siguientes herramientas:

### Herramientas expuestas

#### 1. Escaneo de dependencias (SCA)
```python
snyk_dep_scan(path: str = ".") -> str
```
Escanea las dependencias del proyecto en la ruta indicada.

#### 2. Escaneo de código fuente (SAST)
```python
snyk_code_scan(path: str = ".") -> str
```
Analiza el código fuente en busca de vulnerabilidades.

#### 3. Escaneo de infraestructura (IaC)
```python
snyk_iac_scan(path: str = ".") -> str
```
Revisa archivos de infraestructura como código por errores de configuración.

#### 4. Escaneo de contenedores
```python
snyk_container_scan(image_name: str) -> str
```
Escanea una imagen Docker local o remota.

## Ejemplo de respuesta
```
📦 [SCA] Análisis de Dependencias Completado
Ubicación: ./mi-proyecto
Total Vulnerabilidades: 12
Críticas/Altas: 3

Top problemas:
['requests -> Prototype Pollution', 'flask -> Path Traversal']
```

## Notas
- El servidor MCP puede integrarse en pipelines CI/CD o usarse desde asistentes de IA compatibles.
- Para el escaneo de contenedores, asegúrate de que Docker esté corriendo y tengas acceso a la imagen.

## Licencia
MIT

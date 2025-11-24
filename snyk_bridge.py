from mcp.server.fastmcp import FastMCP
import subprocess
import json

# Inicializamos el servidor
mcp = FastMCP("Snyk Full Bridge")


def _run_snyk_command(args: list) -> dict:
    """
    Helper para ejecutar comandos Snyk y manejar la salida JSON
    de forma segura.
    """
    try:
        # Ejecutamos el comando. capture_output=True captura stdout/stderr
        result = subprocess.run(
            args,
            capture_output=True,
            text=True
        )
        
        # Snyk usa exit code 1 para 'vulnerabilidades encontradas',
        # lo cual es válido aquí.
        if result.returncode > 1:
            return {"error": f"Error de sistema en Snyk CLI: {result.stderr}"}
            
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {
                "error": "Snyk no devolvió un JSON válido",
                "raw_output": result.stdout
            }
            
    except Exception as e:
        return {"error": str(e)}

# ---------------------------------------------------------
# HERRAMIENTA 1: Dependencias (SCA)
# ---------------------------------------------------------


@mcp.tool()
def snyk_dep_scan(path: str = ".") -> str:
    """
    Escanea librerías open source (node_modules, pip, maven)
    en busca de CVEs conocidos.
    """
    data = _run_snyk_command(["snyk", "test", "--json", path])

    if "error" in data:
        return f"Error: {data['error']}"
    
    # Manejo de monorepos (lista de resultados)
    if isinstance(data, list):
        data = data[0]
    
    vulns = data.get("vulnerabilities", [])
    high_sev = [v for v in vulns if v['severity'] in ['high', 'critical']]
    
    top_problems = [
        f"{v['packageName']} -> {v['title']}" for v in high_sev[:5]
    ]
    return (
        f"""
            📦 [SCA] Análisis de Dependencias Completado
            Ubicación: {path}
            Total Vulnerabilidades: {len(vulns)}
            Críticas/Altas: {len(high_sev)}

            Top problemas:
            {top_problems}
        """
    )

# ---------------------------------------------------------
# HERRAMIENTA 2: Código Fuente (SAST)
# ---------------------------------------------------------


@mcp.tool()
def snyk_code_scan(path: str = ".") -> str:
    """
    Escanea el código fuente (SAST) buscando malas prácticas de seguridad,
    inyecciones, etc.
    """
    data = _run_snyk_command(["snyk", "code", "test", "--json", path])

    if "error" in data:
        return f"Error: {data['error']}"

    runs = data.get("runs", [])
    if not runs:
        return "No se encontraron resultados de análisis de código."

    results = runs[0].get("results", [])

    ejemplos = [
        f"Regla: {r['ruleId']} - Mensaje: {r['message']['text']}"
        for r in results[:3]
    ]
    return (
        f"""
            💻 [SAST] Análisis de Código Fuente Completado
            Ubicación: {path}
            Problemas encontrados: {len(results)}

            Ejemplos de hallazgos:
            {ejemplos}
        """
    )

# ---------------------------------------------------------
# HERRAMIENTA 3: Infraestructura (IaC)
# ---------------------------------------------------------


@mcp.tool()
def snyk_iac_scan(path: str = ".") -> str:
    """
    Escanea archivos de Terraform, Kubernetes, Helm, etc.
    en busca de errores de configuración.
    """
    data = _run_snyk_command(["snyk", "iac", "test", "--json", path])
    
    if "error" in data:
        return f"Error: {data['error']}"

    # Nota: La estructura JSON de IaC puede variar, simplificamos aquí
    if isinstance(data, list):
        data = data[0]  # Ajustar según necesidad
    
    infrastructure_as_code_issues = data.get("infrastructureAsCodeIssues", [])
    
    destacados = [
        f"{i['title']} (Severidad: {i['severity']})"
        for i in infrastructure_as_code_issues[:3]
    ]
    return (
        f"""
            ☁️ [IaC] Análisis de Infraestructura Completado
            Ubicación: {path}
            Problemas de configuración: {len(infrastructure_as_code_issues)}

            Problemas destacados:
            {destacados}
        """
    )

# ---------------------------------------------------------
# HERRAMIENTA 4: Contenedores
# ---------------------------------------------------------


@mcp.tool()
def snyk_container_scan(image_name: str) -> str:
    """
    Escanea una imagen de contenedor (Docker) en busca de vulnerabilidades
    de sistema operativo.
    """
    # Nota: Requiere que Docker esté corriendo localmente o acceso al registro
    data = _run_snyk_command([
        "snyk", "container", "test", "--json", image_name
    ])
    
    if "error" in data:
        return f"Error: {data['error']}"
    
    if isinstance(data, list):
        data = data[0]
    vulns = data.get("vulnerabilities", [])
    
    return f"""
    🐳 [Container] Análisis de Imagen: {image_name}
    Total Vulnerabilidades: {len(vulns)}
    Base Image: {data.get('docker', {}).get('baseImage', 'Desconocida')}
    """
  

if __name__ == "__main__":
    mcp.run()

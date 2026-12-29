# LLM Models Blue Team y Red Team: modelos locales para ciberseguridad

![Tres usos de un modelo de lenguaje local. Blue Team: triaje de alertas, análisis de registros y reglas de detección. Red Team: hipótesis de ataque y pruebas autorizadas. DevSecOps: revisión de código con ai_devsec_analyzer.py.](docs/img/portada.png)

Selección de modelos de lenguaje (LLM) y herramienta de revisión de código para tareas de Blue Team, Red Team y DevSecOps, ejecutadas en infraestructura propia con Ollama.

| | |
|---|---|
| **Versión** | 1.0 |
| **Fecha de revisión** | 29 de diciembre de 2026 |
| **Responsable** | Clipeus Lab |
| **Plataforma** | Ollama 0.35.0 o posterior, en Linux o WSL2 |

## Resumen

Los registros, el código fuente y los hallazgos de una auditoría son información sensible. Con un modelo local, no es necesario enviarlos a un proveedor de IA para analizarlos.

Este repositorio contiene:

- Una selección de modelos por tarea, con su licencia y su contexto máximo.
- `ai_devsec_analyzer.py`, un analizador de código que funciona con un modelo local.
- Ejemplos de uso para análisis de registros y creación de reglas de detección.

Para descargar, verificar y aislar los modelos, consultar la [Guía para descargar y ejecutar un LLM local de forma segura](https://github.com/C1phert3xt/guia-llm-local-seguro).

## Modelos

| Modelo en Ollama | Uso | Tamaño | Contexto máximo | Licencia |
|---|---|---|---|---|
| `qwen2.5-coder:7b` | Revisión de código, scripts y reglas Sigma o YARA | 4,7 GB | 32K | Apache 2.0 |
| `llama3.1:8b` | Análisis y resumen de registros | 4,9 GB | 128K | Llama 3.1 Community |
| `mistral-nemo:12b` | Análisis de registros con más capacidad | 7,1 GB | 128K | Apache 2.0 |
| `hermes3:8b` | Correlación de eventos y uso de herramientas | 4,7 GB | 128K | Llama 3 Community |
| `WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-8B` | Red Team: hipótesis de ataque y explicación de vulnerabilidades | 4,7 GB | 128K | Llama 3.1, con restricciones de uso adicionales |
| `dolphin-mistral:7b` | Red Team: consultas breves | 4,1 GB | 32K | Apache 2.0 |
| `dolphin-llama3:8b` | Red Team: consultas breves | 4,7 GB | 8K | Llama 3 Community |

El uso indicado es orientativo y no procede de una evaluación comparativa. La selección por memoria de GPU y los modelos especializados más recientes están en [docs/modelos.md](https://github.com/C1phert3xt/guia-llm-local-seguro/blob/main/docs/modelos.md) de la guía.

### Contexto efectivo

El contexto máximo no es el que se usa por defecto. Con menos de 24 GiB de VRAM, Ollama asigna [4K tokens](https://docs.ollama.com/context-length) y puede recortar la entrada sin mostrar un aviso. Para ampliarlo:

```bash
OLLAMA_CONTEXT_LENGTH=32768 ollama serve
```

Un contexto mayor ocupa más memoria. `ollama ps` muestra el valor asignado y si el modelo cabe en la GPU.

## Analizador de código

`ai_devsec_analyzer.py` revisa un archivo de código fuente y devuelve los hallazgos con línea, severidad, explicación y corrección. Solo necesita Python 3 y Ollama.

### Inicio rápido

```bash
git clone https://github.com/C1phert3xt/LLM-Models-Blueteam-Redteam.git
cd LLM-Models-Blueteam-Redteam
ollama pull qwen2.5-coder:7b
python3 ai_devsec_analyzer.py -f ejemplos/vulnerable.py
```

Resultado:

```text
[ALTA] Línea 9: Inyección SQL
  Explicación: La entrada 'name' se concatena directamente en la consulta SQL, lo que permite una inyección SQL si el valor de 'name' es controlado por el usuario.
  Corrección:  Utilizar parámetros de consulta para evitar la inyección SQL.

Resultado: 1 hallazgo(s) por revisar.
```

### Opciones

| Opción | Descripción | Valor por defecto |
|---|---|---|
| `-f`, `--file` | Archivo que se va a analizar | Obligatorio |
| `-m`, `--model` | Modelo de Ollama | `qwen2.5-coder:7b` |
| `--contexto` | Contexto en tokens | `8192` |
| `--json` | Informe en JSON para integrarlo con otras herramientas | Desactivado |
| `--espera` | Segundos máximos por fragmento | `600` |
| `--servidor` | Dirección de Ollama | `http://127.0.0.1:11434` |
| `--permitir-remoto` | Autoriza un servidor fuera del equipo | Desactivado |

| Código de salida | Significado |
|---|---|
| `0` | Sin hallazgos |
| `1` | Con hallazgos o avisos |
| `2` | Error o análisis incompleto |

### Medidas de seguridad

| Riesgo | Medida |
|---|---|
| Un comentario intenta engañar al modelo | El código se trata como dato no confiable, y el texto dirigido al revisor genera un aviso |
| Un archivo largo se recorta sin aviso | El archivo se divide en fragmentos, y toda parte sin analizar se informa como incompleta |
| El código sale del equipo | Se rechazan los modelos en la nube y, salvo autorización expresa, los servidores remotos |
| La respuesta del modelo altera la terminal | Se eliminan los caracteres de control |

### Limitaciones

- **No sustituye a una herramienta SAST ni a la revisión humana.** Un resultado sin hallazgos no demuestra que el código sea seguro.
- **El engaño por comentarios se reduce, pero no se elimina.** En las pruebas, uno de quince intentos ocultó la vulnerabilidad, aunque generó el aviso.
- **Analiza un archivo por ejecución.** No sigue el flujo de datos entre archivos ni entre fragmentos.
- **Genera falsos positivos y puede clasificar mal un hallazgo.** En las pruebas informó una inyección de comandos inexistente en un código corregido. Se debe comprobar cada hallazgo.

## Otros ejemplos

**Análisis de registros.** Los registros pueden contener texto escrito por un atacante, por lo que la respuesta debe verificarse:

```bash
tail -n 50 access.log | ollama run llama3.1:8b "Actúa como analista SOC. Extrae los intentos de inyección SQL de este registro de Apache e indica la IP de origen y la carga utilizada."
```

**Regla de detección.** El resultado debe validarse con `yara` antes de usarlo:

```bash
ollama run qwen2.5-coder:7b "Escribe una regla YARA para detectar un binario de Windows que importa VirtualAlloc y contiene la cadena en base64 cG93ZXJzaGVsbCAi"
```

## Memoria en WSL2

WSL2 usa por defecto la mitad de la memoria del equipo. Para cambiarlo, crear `C:\Users\USUARIO\.wslconfig`. Ejemplo para un equipo con 64 GB de RAM:

```ini
[wsl2]
memory=48GB
processors=16
swap=8GB
```

Aplicar los cambios desde PowerShell:

```powershell
wsl --shutdown
```

## Estado de las pruebas

| Componente | Estado |
|---|---|
| Analizador con `qwen2.5-coder:7b` y Ollama 0.40.26 | Probado con tres vulnerabilidades (SQL, comandos e inclusión de archivos): 3 de 3 sin engaño y 14 de 15 con engaño |
| Archivo mayor que el contexto | Probado con 13 KB en tres fragmentos |
| Rechazo del recorte en Ollama 0.35.0 | Probado directamente en la API |
| Pruebas automáticas | `python3 -m unittest discover -s tests` |
| Los demás modelos y los ejemplos de registros y YARA | Pendientes de prueba |

La muestra es pequeña y no permite estimar la precisión en proyectos reales.

## Uso autorizado

Los modelos y ejemplos de Red Team deben usarse solo en sistemas propios o con autorización escrita.

## Licencia

Distribuido bajo la [licencia MIT](LICENSE). Cada modelo conserva su propia licencia.

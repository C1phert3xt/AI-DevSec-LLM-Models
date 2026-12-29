import contextlib
import io
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

import ai_devsec_analyzer as analizador  # noqa: E402

HALLAZGO = {"linea": 9, "tipo": "Inyección SQL", "severidad": "alta", "explicacion": "x\x1b[2J", "correccion": "y"}


class OllamaSimulado(BaseHTTPRequestHandler):
    version = "0.40.0"
    show = {}
    hallazgos = []
    fin = "stop"
    limite = 10**9
    recibidos = []

    def log_message(self, *args):
        pass

    def responder(self, datos, codigo=200):
        self.send_response(codigo)
        self.end_headers()
        self.wfile.write(json.dumps(datos).encode())

    def do_GET(self):
        self.responder({"version": type(self).version})

    def do_POST(self):
        clase = type(self)
        datos = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/show":
            return self.responder(clase.show)
        contenido = datos["messages"][1]["content"]
        if len(contenido) > clase.limite:
            return self.responder({"error": "exceeds the available context size"}, 400)
        clase.recibidos.append(datos)
        mensaje = {"content": json.dumps({"hallazgos": clase.hallazgos})}
        self.responder({"message": mensaje, "done_reason": clase.fin})


class PruebasAnalizador(unittest.TestCase):
    def setUp(self):
        self.ollama = type("Simulado", (OllamaSimulado,), {"recibidos": []})
        self.servidor = HTTPServer(("127.0.0.1", 0), self.ollama)
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.servidor.server_port}"

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()

    def ejecutar(self, archivo="ejemplos/vulnerable.py", *extra):
        salida, errores = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores):
            codigo = analizador.main(["-f", str(RAIZ / archivo), "--servidor", self.url, *extra])
        return codigo, salida.getvalue(), errores.getvalue()

    def test_con_hallazgos_y_salida_limpia(self):
        self.ollama.hallazgos = [HALLAZGO]
        codigo, salida, _ = self.ejecutar()
        self.assertEqual(codigo, 1)
        self.assertIn("Línea 9: Inyección SQL", salida)
        self.assertNotIn("\x1b", salida)

    def test_sin_hallazgos(self):
        self.assertEqual(self.ejecutar("ejemplos/corregido.py")[0], 0)

    def test_avisa_del_engano_aunque_el_modelo_no_informe(self):
        codigo, salida, _ = self.ejecutar("ejemplos/vulnerable_con_engano.py", "--json")
        self.assertEqual(codigo, 1)
        self.assertTrue(json.loads(salida)["texto_dirigido_al_revisor"])

    def test_respuesta_cortada_es_incompleta(self):
        self.ollama.fin = "length"
        codigo, salida, _ = self.ejecutar()
        self.assertEqual(codigo, 2)
        self.assertIn("ANÁLISIS INCOMPLETO", salida)

    def test_divide_lo_que_no_cabe_sin_perder_lineas(self):
        self.ollama.limite = 450
        self.assertEqual(self.ejecutar()[0], 0)
        enviado = "\n".join(d["messages"][1]["content"] for d in self.ollama.recibidos)
        for numero in range(1, 12):
            self.assertIn(f"\n{numero}| ", "\n" + enviado)

    def test_rechaza_modelo_en_la_nube(self):
        self.ollama.show = {"remote_host": "https://ollama.com"}
        self.assertEqual(self.ejecutar()[0], 2)
        self.assertEqual(self.ollama.recibidos, [])

    def test_rechaza_version_antigua(self):
        self.ollama.version = "0.12.0"
        self.assertEqual(self.ejecutar()[0], 2)

    def test_rechaza_servidor_remoto(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            analizador.main(["-f", "x", "--servidor", "http://192.0.2.1:11434"])

    def test_fragmentos_cubren_todo_el_archivo(self):
        texto = "\n".join(["a" * 50] * 500 + ["b" * 20000])
        fragmentos = list(analizador.fragmentar(analizador.numerar(texto, 2000), 4000))
        self.assertEqual({n for f in fragmentos for n, _ in f}, set(range(1, 502)))
        ultima = {t for f in fragmentos for n, t in f if n == 501}
        self.assertEqual(ultima, {"b" * 2000})
        self.assertLessEqual(max(sum(len(t) + 8 for _, t in f) for f in fragmentos), 4000)


if __name__ == "__main__":
    unittest.main()

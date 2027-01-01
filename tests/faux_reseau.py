"""Tient lieu de Physalis et de GitHub, en HTTPS, dans la machine d'essai."""

import http.server
import json
import os
import ssl
import sys

DOSSIER = sys.argv[1]
JETON = "sv_sante_" + "a" * 64


class Serveur(http.server.BaseHTTPRequestHandler):
    def repondre(self, code, octets=b"{}"):
        self.send_response(code)
        self.send_header("Content-Length", str(len(octets)))
        self.end_headers()
        self.wfile.write(octets)

    def do_POST(self):
        corps = self.rfile.read(int(self.headers["Content-Length"]))
        jeton = (self.headers["Authorization"] or "")[7:]
        if self.path.endswith("/inscription") and jeton == "bon-jeton":
            return self.repondre(201, json.dumps({"jeton": JETON}).encode())
        if self.path.endswith("/report") and jeton == JETON:
            with open(os.path.join(DOSSIER, "recu.json"), "wb") as f:
                f.write(corps)
            version = os.path.join(DOSSIER, "annoncee")
            return self.repondre(400 if os.path.exists(os.path.join(DOSSIER, "refuser")) else 202, json.dumps({"version": open(version).read().strip() if os.path.exists(version) else None}).encode())
        if self.path.endswith("/veille") and jeton == JETON:
            if os.path.exists(os.path.join(DOSSIER, "refuser")):
                return self.repondre(400)
            with open(os.path.join(DOSSIER, "veille.json"), "wb") as f:
                f.write(corps)
            return self.repondre(202)
        self.repondre(404)

    def do_GET(self):
        # /physalis-cloud/physalis-sante-agent/releases/download/vX/fichier
        p = os.path.join(DOSSIER, *self.path.split("/")[-2:])
        self.repondre(200, open(p, "rb").read()) if os.path.isfile(p) else self.repondre(404)

    def log_message(self, *a):
        pass


s = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Serveur)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(os.path.join(DOSSIER, "tls.pem"))
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()

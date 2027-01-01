#!/usr/bin/env python3
"""Signe un paquet avec la clé gardée dans OpenBao, au format que lit ssh-keygen.

  BAO_ADDR=https://… BAO_UTILISATEUR=… python3 outils/signer.py PAQUET [SIGNATAIRES]

Demande le mot de passe et le code TOTP ; le jeton obtenu ne vaut que pour une
signature. SSL_CERT_FILE indique le certificat d'OpenBao s'il est auto-signé.

La clé privée ne sort jamais d'OpenBao : il signe une empreinte, ce script
habille la réponse en signature SSH (SSHSIG) et la vérifie avec la clé publique
du dépôt avant de l'écrire dans PAQUET.sig.
"""

import base64
import getpass
import hashlib
import json
import os
import struct
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLE = "physalis-sante-signature"
ESPACE = b"physalis-sante"


def chaine(octets):
    return struct.pack(">I", len(octets)) + octets


def a_signer(paquet):
    return b"SSHSIG" + chaine(ESPACE) + chaine(b"") + chaine(b"sha512") + chaine(hashlib.sha512(paquet).digest())


def habiller(cle_publique, signature):
    assert len(signature) == 64, "signature ed25519 attendue"
    brut = b"SSHSIG" + struct.pack(">I", 1) + chaine(cle_publique) + chaine(ESPACE) + chaine(b"") + chaine(b"sha512")
    brut += chaine(chaine(b"ssh-ed25519") + chaine(signature))
    b64 = base64.b64encode(brut).decode()
    lignes = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    return "\n".join(["-----BEGIN SSH SIGNATURE-----", *lignes, "-----END SSH SIGNATURE-----", ""])


def demander(chemin, corps, jeton=None):
    entetes = {"Content-Type": "application/json"}
    if jeton:
        entetes["X-Vault-Token"] = jeton
    if not os.environ["BAO_ADDR"].startswith("https://"):
        sys.exit("BAO_ADDR doit commencer par https:// : le mot de passe y passe.")
    requete = urllib.request.Request(os.environ["BAO_ADDR"].rstrip("/") + "/v1/" + chemin, data=json.dumps(corps).encode(), headers=entetes)
    try:
        with urllib.request.urlopen(requete, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit("OpenBao a refusé (%d) : %s" % (e.code, chemin.split("/")[0]))


def entrer():
    """Mot de passe, puis TOTP : sans le second, OpenBao ne rend aucun jeton."""
    auth = demander("auth/signature/login/" + os.environ["BAO_UTILISATEUR"], {"password": getpass.getpass("Mot de passe : ")})["auth"]
    mfa = auth.get("mfa_requirement")
    if not mfa:
        sys.exit("OpenBao n'a pas demandé de second facteur : signature arrêtée, sa configuration est à revoir.")
    methode = next(iter(mfa["mfa_constraints"].values()))["any"][0]["id"]
    return demander("sys/mfa/validate", {"mfa_request_id": mfa["mfa_request_id"], "mfa_payload": {methode: [getpass.getpass("Code TOTP : ")]}})["auth"]["client_token"]


def openbao(message):
    # « vault:v1:<base64> » : le numéro de version de la clé, puis la signature.
    signature = demander("transit/sign/" + CLE, {"input": base64.b64encode(message).decode()}, entrer())["data"]["signature"]
    return base64.b64decode(signature.split(":")[2])


def main(chemin, signataires=os.path.join(RACINE, "signataires"), signer=openbao):
    with open(chemin, "rb") as f:
        paquet = f.read()
    # Ce qu'on s'apprête à signer, avant de donner son mot de passe.
    with tarfile.open(chemin) as t:
        print("Version %s, sha256 %s" % (t.extractfile("VERSION").read().decode().strip(), hashlib.sha256(paquet).hexdigest()), file=sys.stderr)
    with open(signataires) as f:
        mots = f.read().split()
    cle = base64.b64decode(mots[mots.index("ssh-ed25519") + 1])
    # Écrite à côté, puis mise en place une fois vérifiée : un refus d'OpenBao ou une
    # mauvaise clé ne touche pas à la signature précédente.
    armure, essai = habiller(cle, signer(a_signer(paquet))), chemin + ".sig.essai"
    try:
        with open(essai, "w") as f:
            f.write(armure)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signataires, "-I", ESPACE, "-n", ESPACE, "-s", essai], input=paquet, stdout=subprocess.DEVNULL)
        if r.returncode:
            sys.exit("La signature ne correspond pas à la clé publique du dépôt : rien n'est écrit.")
        os.replace(essai, chemin + ".sig")
    finally:
        if os.path.exists(essai):
            os.unlink(essai)
    print("Signé :", chemin + ".sig")


if __name__ == "__main__":
    main(*sys.argv[1:])

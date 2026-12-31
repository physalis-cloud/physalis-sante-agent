#!/usr/bin/env python3
"""Signe un paquet avec la clé gardée dans OpenBao, au format que lit ssh-keygen.

  BAO_ADDR=https://… BAO_TOKEN=… python3 outils/signer.py PAQUET [SIGNATAIRES]

La clé privée ne sort jamais d'OpenBao : il signe une empreinte, ce script
habille la réponse en signature SSH (SSHSIG) et la vérifie avec la clé publique
du dépôt avant de l'écrire dans PAQUET.sig.
"""

import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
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


def openbao(message):
    requete = urllib.request.Request("%s/v1/transit/sign/%s" % (os.environ["BAO_ADDR"].rstrip("/"), CLE),
                                     data=json.dumps({"input": base64.b64encode(message).decode()}).encode(),
                                     headers={"X-Vault-Token": os.environ["BAO_TOKEN"], "Content-Type": "application/json"})
    with urllib.request.urlopen(requete, timeout=30) as r:
        # « vault:v1:<base64> » : le numéro de version de la clé, puis la signature.
        return base64.b64decode(json.load(r)["data"]["signature"].split(":")[2])


def main(chemin, signataires=os.path.join(RACINE, "signataires"), signer=openbao):
    with open(chemin, "rb") as f:
        paquet = f.read()
    with open(signataires) as f:
        mots = f.read().split()
    cle = base64.b64decode(mots[mots.index("ssh-ed25519") + 1])
    with open(chemin + ".sig", "w") as f:
        f.write(habiller(cle, signer(a_signer(paquet))))
    r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signataires, "-I", ESPACE, "-n", ESPACE, "-s", chemin + ".sig"], input=paquet, stdout=subprocess.DEVNULL)
    if r.returncode:
        os.unlink(chemin + ".sig")
        sys.exit("La signature ne correspond pas à la clé publique du dépôt : rien n'est écrit.")
    print("Signé :", chemin + ".sig")


if __name__ == "__main__":
    main(*sys.argv[1:])

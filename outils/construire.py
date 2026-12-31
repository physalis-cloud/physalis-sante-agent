#!/usr/bin/env python3
"""Prépare une release : le paquet et l'installeur, à signer ensuite.

  python3 outils/construire.py DOSSIER [SIGNATAIRES]

Le même code donne toujours le même paquet, à l'octet près : chacun peut le
refaire et comparer. SIGNATAIRES (par défaut, le fichier du dépôt) ne sert à
passer une autre clé que dans les essais.
"""

import gzip
import hashlib
import importlib.machinery
import importlib.util
import io
import os
import re
import sys
import tarfile

sys.dont_write_bytecode = True
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lire(*chemin):
    with open(os.path.join(*chemin), "rb") as f:
        return f.read()


def contenu():
    """La liste des fichiers est celle que physalis-sante-maj sait poser."""
    chargeur = importlib.machinery.SourceFileLoader("maj", os.path.join(RACINE, "physalis-sante-maj"))
    maj = importlib.util.module_from_spec(importlib.util.spec_from_loader("maj", chargeur))
    chargeur.exec_module(maj)
    return maj.CONTENU


def main(sortie, signataires=os.path.join(RACINE, "signataires")):
    version = re.search(rb'^VERSION = "([0-9.]+)"$', lire(RACINE, "physalis-sante-releve"), re.M).group(1).decode()
    cles = lire(signataires).decode().strip()
    assert cles and "'" not in cles and "@" not in cles, "fichier des signataires inattendu"
    fichiers = {"VERSION": (version + "\n").encode(), "signataires": (cles + "\n").encode()}
    for nom in contenu():
        if nom not in fichiers:
            fichiers[nom] = lire(RACINE, "systemd" if nom.endswith((".service", ".timer", ".path")) else "", nom)
    brut = io.BytesIO()
    with tarfile.open(fileobj=brut, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for nom in sorted(fichiers):
            m = tarfile.TarInfo(nom)
            m.size, m.mode = len(fichiers[nom]), 0o755 if nom.startswith("physalis-sante-") and "." not in nom else 0o644
            archive.addfile(m, io.BytesIO(fichiers[nom]))
    os.makedirs(sortie, exist_ok=True)
    installeur = lire(RACINE, "install.sh").decode().replace("@VERSION@", version).replace("@SIGNATAIRES@", cles).encode()
    for nom, octets in (("physalis-sante-agent.tar.gz", gzip.compress(brut.getvalue(), mtime=0)), ("install.sh", installeur)):
        with open(os.path.join(sortie, nom), "wb") as f:
            f.write(octets)
        print(hashlib.sha256(octets).hexdigest(), nom)


if __name__ == "__main__":
    main(*sys.argv[1:])

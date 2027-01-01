"""Ce que l'hôte accepte d'installer, et ce que l'envoi accepte du réseau."""

import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def charger(nom, *chemin):
    chargeur = importlib.machinery.SourceFileLoader(nom, os.path.join(RACINE, *chemin))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(nom, chargeur))
    chargeur.exec_module(m)
    return m


maj = charger("maj", "physalis-sante-maj")
envoi = charger("envoi", "physalis-sante-envoi")
construire = charger("construire", "outils", "construire.py")
signer = charger("signer", "outils", "signer.py")


def paquet(version="9.0.0", **autres):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as a:
        for nom, texte in {"VERSION": version, "physalis-sante-maj": "", **autres}.items():
            m = tarfile.TarInfo(nom)
            m.size = len(texte)
            a.addfile(m, io.BytesIO(texte.encode()))
    return b.getvalue()


class Hote(unittest.TestCase):
    """Un hôte en version 1.2.0, un dépôt, une clé admise et une clé étrangère."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        self.depot = os.path.join(self.d, "depot")
        os.mkdir(self.depot)
        for c in ("admise", "etrangere"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", os.path.join(self.d, c)], check=True)
        with open(os.path.join(self.d, "admise.pub")) as f:
            self.ecrire("signataires", 'physalis-sante namespaces="physalis-sante" ' + f.read())
        self.ecrire("VERSION", "1.2.0\n")
        self.poses = []
        vrai = subprocess.run

        def lancer(cmd, **k):
            if "--poser" in cmd:
                self.poses.append(cmd)
                return subprocess.CompletedProcess(cmd, 0)
            return vrai(cmd, **k)

        for cible, nom, valeur in ((maj, "DOSSIER", self.d), (maj, "DEPOT", self.depot), (maj.subprocess, "run", lancer)):
            p = mock.patch.object(cible, nom, valeur)
            p.start()
            self.addCleanup(p.stop)

    def ecrire(self, nom, contenu):
        with open(os.path.join(self.d, nom), "wb" if isinstance(contenu, bytes) else "w") as f:
            f.write(contenu)

    def deposer(self, octets, cle="admise", espace="physalis-sante"):
        os.makedirs(self.depot, exist_ok=True)
        p = os.path.join(self.depot, maj.PAQUET)
        with open(p, "wb") as f:
            f.write(octets)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", os.path.join(self.d, cle), "-n", espace, p], check=True, stderr=subprocess.DEVNULL)
        return p

    def refuse(self, motif):
        with self.assertRaisesRegex(maj.Refus, motif):
            maj.installer()
        self.assertEqual(self.poses, [])
        self.assertFalse(os.path.lexists(self.depot), "la signature réveille la mise à jour : la laisser la relancerait sans fin")


class MiseAJour(Hote):
    def test_signe_et_plus_recent(self):
        self.deposer(paquet())
        with mock.patch("builtins.print"):
            maj.installer()
        self.assertEqual(len(self.poses), 1)

    def test_signature(self):
        self.deposer(paquet(), cle="etrangere")
        self.refuse("signature")
        self.deposer(paquet(), espace="git")
        self.refuse("signature")
        p = self.deposer(paquet())
        with open(p, "wb") as f:
            f.write(paquet("9.0.1"))
        self.refuse("signature")
        os.unlink(self.deposer(paquet()) + ".sig")
        self.refuse("illisible")

    def test_pas_de_retour_en_arriere(self):
        for v in ("1.2.0", "1.1.9", "0.10.0"):
            self.deposer(paquet(v))
            self.refuse("version")
        self.deposer(paquet("1.10"))
        self.refuse("version")

    def test_contenu_piege_meme_signe(self):
        for nom in ("../x", "/etc/x", "a/b", ".cache"):
            self.deposer(paquet(**{nom: "x"}))
            self.refuse("contenu")
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w:gz") as a:
            m = tarfile.TarInfo("lien")
            m.type, m.linkname = tarfile.SYMTYPE, "/etc/shadow"
            a.addfile(m)
        self.deposer(b.getvalue())
        self.refuse("contenu")

    def test_depot_piege(self):
        sig = os.path.join(self.depot, maj.PAQUET + ".sig")
        for pieger in (
            lambda: os.symlink("/etc/passwd", sig),
            lambda: os.mkfifo(sig),  # sans bloquer
            lambda: os.makedirs(os.path.join(sig, "plein")),
            lambda: open(sig, "wb").truncate(maj.TAILLE_MAX + 1),
        ):
            os.makedirs(self.depot, exist_ok=True)
            pieger()
            self.refuse("illisible")
        # Le dépôt lui-même remplacé : effacé sans toucher à ce qu'il désigne.
        os.symlink(self.d, self.depot)
        self.refuse("illisible")
        self.assertTrue(os.path.exists(os.path.join(self.d, "VERSION")))


class Release(Hote):
    def test_paquet_reproductible_et_signature_a_la_openbao(self):
        cles = os.path.join(self.d, "signataires")
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        with mock.patch("builtins.print"):
            construire.main(a, cles)
            construire.main(b, cles)
        nom = os.path.join(a, maj.PAQUET)
        lire = lambda p: open(p, "rb").read()
        self.assertEqual(lire(nom), lire(os.path.join(b, maj.PAQUET)))
        with tarfile.open(nom) as t:
            self.assertEqual(set(t.getnames()), set(maj.CONTENU))
        installeur = lire(os.path.join(a, "install.sh")).decode()
        self.assertNotIn("@VERSION@", installeur)
        self.assertIn("ssh-ed25519 ", installeur)

        # OpenBao rend une signature ed25519 brute : openssl fait pareil ici.
        prive = os.path.join(self.d, "k.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", prive], check=True)
        der = subprocess.run(["openssl", "pkey", "-in", prive, "-pubout", "-outform", "DER"], check=True, stdout=subprocess.PIPE).stdout
        publique = signer.chaine(b"ssh-ed25519") + signer.chaine(der[-32:])
        self.ecrire("signataires", 'physalis-sante namespaces="physalis-sante" ssh-ed25519 %s\n' % signer.base64.b64encode(publique).decode())

        def brute(message):
            self.ecrire("message", message)
            return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", prive, "-rawin", "-in", os.path.join(self.d, "message")], check=True, stdout=subprocess.PIPE).stdout

        with mock.patch("builtins.print"), mock.patch("sys.stderr"):
            signer.main(nom, cles, brute)
        maj.verifier(lire(nom), lire(nom + ".sig"), self.d)
        # Mauvaise clé, ou refus d'OpenBao : la signature précédente reste entière.
        avant, fichiers = lire(nom + ".sig"), sorted(os.listdir(a))
        for refus in (lambda m: brute(m + b"x"), lambda m: sys.exit("OpenBao a refusé (403)")):
            with self.assertRaises(SystemExit):
                signer.main(nom, cles, refus)
            self.assertEqual(lire(nom + ".sig"), avant)
            self.assertEqual(sorted(os.listdir(a)), fichiers)


class Envoi(unittest.TestCase):
    def test_https_exige(self):
        with self.assertRaises(envoi.Echec):
            envoi.appeler("http://exemple.fr", 10)

    def test_jamais_de_redirection_avec_le_jeton(self):
        req = envoi.urllib.request.Request("https://a.fr", data=b"x")
        suivre = lambda admises, url: envoi.HttpsSeulement(admises).redirect_request(req, None, 302, "", {}, url)
        self.assertIsNone(suivre(False, "https://b.fr"))
        self.assertIsNone(suivre(True, "http://b.fr"))
        self.assertIsNotNone(suivre(True, "https://b.fr"))

    def test_seul_un_numero_de_version_est_retenu(self):
        self.assertEqual(envoi.numero("0.10.2"), (0, 10, 2))
        for v in (None, 1, "", "1.2", "1.2.3/../x", "1.2.3\n", "v1.2.3", ["1.2.3"]):
            self.assertIsNone(envoi.numero(v), v)

    def test_un_refus_annonce_quand_meme_le_correctif(self):
        def refuser(*a):
            raise envoi.urllib.error.HTTPError("https://a.fr", 400, "", {}, io.BytesIO(b'{"version": "9.0.0"}'))
        vus = []
        lire = lambda p: "0.1.0" if p.endswith("VERSION") else "https://a.fr"
        with mock.patch.object(envoi, "appeler", refuser), mock.patch.object(envoi, "lire", lire), mock.patch.object(envoi, "telecharger", vus.append), \
                mock.patch.object(envoi, "RELEVE", "/nonexistent"), mock.patch("sys.stderr"):
            self.assertEqual(envoi.json.loads(envoi.relever())["erreurs"][0]["section"], "releve")
            with self.assertRaises(envoi.Echec):
                envoi.envoyer()
        self.assertEqual(vus, ["9.0.0"])

    def test_reponse_piegee(self):
        for octets in (b"[" * 200000, b"[]", b"\xff", b""):
            self.assertIsNone(envoi.objet(octets))

    def test_le_message_d_erreur_ne_montre_ni_jeton_ni_reponse(self):
        def refuser(*a):
            raise envoi.urllib.error.HTTPError("https://a.fr", 404, "secret", {}, io.BytesIO(b"secret"))
        with mock.patch.object(envoi, "appeler", refuser), mock.patch.object(envoi, "lire", lambda *a: "https://a.fr"):
            with self.assertRaises(envoi.Echec) as e:
                envoi.physalis("report", "sv_sante_x", b"")
        self.assertNotIn("secret", str(e.exception))
        self.assertNotIn("sv_sante", str(e.exception))


if __name__ == "__main__":
    unittest.main()

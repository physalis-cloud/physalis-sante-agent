"""Tests de la veille. `python3 -m unittest discover tests`"""

import importlib.machinery
import importlib.util
import json
import os
import pwd
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
_chargeur = importlib.machinery.SourceFileLoader("veille", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "physalis-sante-veille"))
v = importlib.util.module_from_spec(importlib.util.spec_from_loader("veille", _chargeur))
_chargeur.exec_module(v)

CLE = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
SECTIONS = ("comptes", "cles", "groupes", "sudo", "planifie", "services", "preload", "programmes")


class Passage(unittest.TestCase):
    def setUp(self):
        self.vues, self.recu, self.cles = [], None, []
        self.etat = {"sel": "00" * 32, "depuis": 1000, "connu": None, "attente": None}
        faux = {s: (lambda *a: []) for s in SECTIONS}
        faux.update(cles=lambda: self.cles, connexions=lambda depuis, fin: self.vues, recu=lambda: self.recu)
        for nom, f in faux.items():
            p = mock.patch.object(v, nom, f)
            p.start()
            self.addCleanup(p.stop)

    def passer(self, maintenant, arrive=True):
        corps, self.etat = v.passage(self.etat, maintenant)
        if corps and arrive:
            self.recu = corps["envoi"]
        return corps

    def test_rien_de_nouveau_rien_d_envoye(self):
        self.assertIsNotNone(self.passer(2000))  # le premier passage montre l'existant
        self.assertIsNone(self.passer(3000))
        self.assertEqual(self.etat["depuis"], 2990)
        self.cles = [{"compte": "a", "cle": "SHA256:x"}]
        self.assertEqual(self.passer(4000)["inventaire"]["cles"], self.cles)
        self.assertIsNone(self.passer(5000))

    def test_un_envoi_perdu_est_refait(self):
        self.passer(2000)
        self.cles = [{"compte": "a", "cle": "SHA256:x"}]
        self.passer(3000, arrive=False)
        encore = self.passer(4000)
        self.assertEqual(encore["inventaire"]["cles"], self.cles)
        self.assertEqual(encore["depuis"], v.r.iso(1990))  # la fenêtre perdue est relue

    def test_journal_illisible_la_fenetre_reste(self):
        self.passer(2000)
        self.vues = None
        self.passer(3000)
        self.passer(4000)
        self.assertEqual(self.etat["depuis"], 1990)


class Lecture(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = os.path.realpath(t.name)
        v.r.erreurs.clear()
        self.addCleanup(v.r.erreurs.clear)

    def test_une_cle_sans_son_commentaire(self):
        os.mkdir(self.d + "/.ssh")
        with open(self.d + "/.ssh/authorized_keys", "w") as f:
            f.write('# ancienne\ncommand="secret" ssh-ed25519 %s marie@exemple.fr\nssh-ed25519 illisible\n' % CLE)
        compte = pwd.struct_passwd(("marie", "x", 1000, 1000, "", self.d, "/bin/bash"))
        for motifs in (None, "authorizedkeysfile %s/.ssh/authorized_keys none\n" % self.d, "authorizedkeysfile %h/.ssh/authorized_keys\n"):
            with mock.patch.object(v, "comptes_lus", return_value=[compte]), mock.patch.object(v.r, "lancer", return_value=motifs):
                lu = v.cles()
            self.assertEqual([c["compte"] for c in lu], ["marie"])
            self.assertRegex(json.dumps(lu), r"SHA256:[A-Za-z0-9+/]{43}")
            self.assertNotRegex(json.dumps(lu), "exemple|secret")

    def test_empreintes_salees(self):
        with open(self.d + "/tache", "w") as f:
            f.write("* * * * * root curl secret")
        os.symlink("/dev/null", self.d + "/masque")
        os.mkfifo(self.d + "/tube")
        a, b = (v.empreintes([self.d + "/*"], sel, "x") for sel in (b"1", b"2"))
        self.assertEqual([os.path.basename(f["chemin"]) for f in a], ["tache", "tube"])
        self.assertIsNone(a[1]["empreinte"])
        self.assertNotEqual(a[0]["empreinte"], b[0]["empreinte"])

    def test_programmes_suspects(self):
        self.assertEqual(v.suspect("x", "/tmp/.x/x"), "temporaire")
        self.assertEqual(v.suspect("x", "/dev/shm/x (deleted)"), "efface")
        self.assertEqual(v.suspect("x", "/memfd:x (deleted)"), "memoire")
        self.assertEqual(v.suspect("xmrig", "/opt/xmrig"), "mineur")
        # Un service mis à jour sans être relancé, et runc, ne sont pas des intrusions.
        self.assertIsNone(v.suspect("sshd", "/usr/sbin/sshd (deleted)"))
        self.assertIsNone(v.suspect("runc", "/memfd:runc_cloned:/proc/self/exe (deleted)"))

    def test_connexions_groupees_et_silence_de_sshd(self):
        vue = lambda t, port: (t, "publickey", "deploy", "1.2.3.4", port, "SHA256:x")
        with mock.patch.object(v.r, "connexions_ssh", return_value=([vue(100, "1"), vue(200, "2"), vue(999, "3")], 50)), mock.patch.object(v.r, "lancer", return_value="loglevel INFO\n"):
            (c,) = v.connexions(60, 900)  # 999 sera vue au passage suivant
            self.assertEqual((c["nombre"], c["derniere"]), (2, v.r.iso(200)))
            self.assertEqual(v.r.erreurs, [])
            v.connexions(10, 900)
            self.assertIn("ne remonte pas", v.r.erreurs[0]["motif"])
        for journal, niveau in (([], None), "INFO"), (([], 50), "ERROR"):
            with mock.patch.object(v.r, "connexions_ssh", return_value=journal), mock.patch.object(v.r, "lancer", return_value="loglevel %s\n" % niveau):
                self.assertIsNone(v.connexions(60, 900))  # jamais « aucune connexion »


if __name__ == "__main__":
    unittest.main()

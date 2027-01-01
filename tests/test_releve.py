"""Lancer : python3 -m unittest discover tests"""

import gzip
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
PROGRAMME = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "physalis-sante-releve")
_chargeur = importlib.machinery.SourceFileLoader("releve", PROGRAMME)
_spec = importlib.util.spec_from_loader("releve", _chargeur)
r = importlib.util.module_from_spec(_spec)
_chargeur.exec_module(r)


class Dossier(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = self._t.name

    def ecrire(self, nom, texte="", mode=0o600):
        p = os.path.join(self.d, nom)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(texte)
        os.chmod(p, mode)
        return p


class Sudo(Dossier):
    def test_qui_et_jamais_la_commande(self):
        self.ecrire("d/regle", "deploy ALL=(ALL) NOPASSWD: ALL\n%ops ALL=(root) NOPASSWD:SETENV: ALL\nbak ALL=(root) NOPASSWD: /bin/x --mdp=S3cret\n")
        self.ecrire("d/ignore.bak", "vieux ALL=(ALL) NOPASSWD: ALL\n")
        p = self.ecrire("sudoers", "# x ALL=(ALL) NOPASSWD: ALL\nDefaults:ci !authenticate\nroot ALL=(ALL) ALL\n"
                                   "Cmnd_Alias A = /bin/a NOPASSWD\nlong ALL=(ALL) \\\n  NOPASSWD: ALL\n@includedir d\n")
        res = r.sudoers(p)
        self.assertEqual([(x["qui"], x["tout"]) for x in res], [("ci", True), ("long", True), ("deploy", True), ("%ops", True), ("bak", False)])
        self.assertNotIn("S3cret", json.dumps(res))

    def test_inclusion_en_boucle(self):
        p = self.ecrire("sudoers", "@include sudoers\na ALL=(ALL) NOPASSWD: ALL\n")
        self.assertEqual(len(r.sudoers(p)), 1)


class Ssh(Dossier):
    def test_un_bloc_match_peut_rouvrir(self):
        self.ecrire("inclus.conf", "Match User invite\n  PasswordAuthentication yes\n")
        p = self.ecrire("sshd_config", f"PermitRootLogin no\nInclude {self.d}/*.conf\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n  Banner /secret\nMatch all\n  PasswordAuthentication no\n")
        self.assertEqual(r.exceptions_ssh(p), [
            {"pour": "User invite", "option": "passwordauthentication", "valeur": "yes"},
            {"pour": "Address …", "option": "permitrootlogin", "valeur": "yes"},
        ])

    def test_ni_commentaire_ni_commande(self):
        p = self.ecrire("sshd_config", 'PasswordAuthentication no # S3cret\nMatch exec "/bin/x --jeton=S3cret"\n  PasswordAuthentication yes # S3cret\nMatch User a Address 1.2.3.4\n  PermitRootLogin yes\n')
        res = r.exceptions_ssh(p)
        self.assertEqual([(x["pour"], x["valeur"]) for x in res], [("exec …", "yes"), ("User …", "yes")])

    def test_cles_autorisees_jamais_comptees_zero_a_tort(self):
        r.erreurs.clear()
        self.addCleanup(r.erreurs.clear)
        self.assertEqual(r.nombre_de_cles(self.d), 0)
        self.assertEqual(r.erreurs, [])
        vraies = self.ecrire("ailleurs", "# x\nssh-ed25519 A\n\nssh-ed25519 B\n")
        os.mkdir(os.path.join(self.d, ".ssh"))
        lien = os.path.join(self.d, ".ssh", "authorized_keys")
        os.symlink(vraies, lien)
        self.assertIsNone(r.nombre_de_cles(self.d))
        self.assertIsNone(r.nombre_de_cles(self.d))
        self.assertEqual(len(r.erreurs), 1)  # dit une fois
        os.unlink(lien)
        os.rename(vraies, lien)
        self.assertEqual(r.nombre_de_cles(self.d), 2)

    def test_un_nom_de_compte_ne_forge_pas_une_connexion(self):
        self.assertEqual(list(r.acceptations(["1767000000.1 h sshd[1]: Failed password for invalid user Accepted publickey for root from 1.2.3.4 port 5"], 1.8e9)), [])

    def test_trois_formats_de_date(self):
        maintenant = 1798800000  # 1er janvier 2027
        suite = " h sshd-session[1]: Accepted publickey for deploy from 51.68.1.2 port 5 ssh2: ED25519 SHA256:abc"
        lues = lambda *l: list(r.acceptations([x + suite for x in l], maintenant))
        reste = ("publickey", "deploy", "51.68.1.2", "5", "SHA256:abc")
        self.assertEqual(lues("1798790000.123", "2027-01-01T08:53:20.842529+01:00", "2027-01-01T07:53:20Z"), [(1798790000,) + reste] * 3)
        # Sans année : la dernière date qui ne soit pas à venir.
        (dec, *_), (jan, *_) = lues("Dec 30 10:00:00", "Jan  1 01:00:00")
        self.assertTrue(0 < maintenant - dec < 4 * 86400 and 0 < maintenant - jan < 86400)
        self.assertEqual(lues("2027-99-99Tx", "Foo 30 10:00:00"), [])

    def test_journald_court_et_auth_log_complet(self):
        """ArgoWeb : journald ne gardait que vingt minutes, et un compte actif paraissait dormant."""
        r.erreurs.clear()
        self.addCleanup(r.erreurs.clear)
        maintenant = 1798800000
        ligne = lambda t, port: "%s h sshd[1]: Accepted publickey for deploy from 51.68.1.2 port %d ssh2" % (t, port)
        os.utime(self.ecrire("auth.log", "2026-12-27T00:00:00+00:00 h cron[1]: x\n" + ligne("2026-12-28T00:00:00+00:00", 5) + "\n" + ligne("2027-01-01T10:00:00+00:00", 6) + "\n"), (maintenant, maintenant))
        with gzip.open(os.path.join(self.d, "auth.log.2.gz"), "wt") as f:
            f.write(ligne("2026-12-20T00:00:00+00:00", 7) + "\n")
        journal = ligne("1798797601.5", 6) + "\n"  # la même, à une seconde près
        with mock.patch.object(r, "JOURNAUX_SSH", [self.d + "/auth.log*"]), mock.patch.object(r, "lancer", return_value=journal), \
                mock.patch.object(r, "debut_du_journal", return_value="2027-01-01T09:40:00+00:00"):
            vues, debut = r.connexions_ssh(maintenant - 30 * 86400, maintenant)
            self.assertEqual([v[4] for v in vues], ["7", "5", "6"])
            self.assertEqual(r.iso(debut)[:10], "2026-12-20")
        # Serveur calme : auth.log n'a pas bougé, la période est couverte. Abandonné : non.
        for age, couvert in ((3600, True), (30 * 86400, False)):
            os.utime(os.path.join(self.d, "auth.log"), (maintenant - age, maintenant - age))
            with mock.patch.object(r, "JOURNAUX_SSH", [self.d + "/auth.log"]), mock.patch.object(r, "lancer", return_value=None):
                self.assertEqual(r.connexions_ssh(maintenant - 900, maintenant)[1] is not None, couvert)
        with mock.patch.object(r, "lancer", return_value="-1 0123abc Mon 2026-12-28 10:00:00 UTC\u2014Fri 2027-01-01 11:00:00 UTC\n"):
            self.assertRegex(r.debut_du_journal(), "^2026-12-2[78]T")
        with mock.patch.object(r, "JOURNAUX_SSH", []), mock.patch.object(r, "lancer", return_value=None):
            self.assertEqual(r.connexions_ssh(0, maintenant), ([], None))


class Certificats(Dossier):
    def test_volume_piege(self):
        r.erreurs.clear()
        self.addCleanup(r.erreurs.clear)
        os.mkfifo(os.path.join(self.d, "a.crt"))  # sans bloquer
        os.symlink("/proc/kmsg", os.path.join(self.d, "b.crt"))
        for i in range(30):
            self.ecrire("vide%d.crt" % i)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3", "-subj", "/CN=x", "-addext",
                        "subjectAltName=DNS:exemple.fr", "-keyout", "/dev/null", "-out", os.path.join(self.d, "z.crt")], check=True, stderr=subprocess.DEVNULL)
        with mock.patch.object(r, "MOTIFS_CERTIFICATS", [self.d + "/*.crt"]):
            self.assertEqual([c["domaine"] for c in r.certificats()], ["exemple.fr"])
        self.assertLessEqual(len(r.erreurs), 3)

    def test_date_absurde(self):
        self.assertIsNone(r.lire_certificat("notAfter=Dec 31 23:59:59 99999 GMT\n")[1])


class Paquets(unittest.TestCase):
    def test_securite_seulement(self):
        t = ("Inst openssl [3.0.2-0ubuntu1.1] (3.0.2-0ubuntu1.2 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])\n"
             "Inst bash [5.1] (5.2 Ubuntu:22.04/jammy-updates [amd64])\n"
             "Inst linux-image-6 (6.1.2 Debian-Security:12/stable-security [amd64])\nConf openssl (x)\n")
        self.assertEqual([p["paquet"] for p in r.paquets_securite(t)], ["openssl", "linux-image-6"])


class Reseau(unittest.TestCase):
    def test_ports_hors_boucle_locale(self):
        t = ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
             'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*\n'
             'LISTEN 0 128 [::]:80 [::]:* users:(("docker-proxy",pid=2,fd=4))\nLISTEN 0 128 *:9100 *:*\nLISTEN 0 1 [::1]:631 [::]:*\n')
        self.assertEqual([(p["adresse"], p["port"], p["processus"]) for p in r.lire_ss("tcp", t)],
                         [("*", 9100, None), ("0.0.0.0", 22, "sshd"), ("::", 80, "docker-proxy")])

    def test_certificat(self):
        t = "notAfter=Mar  3 10:00:00 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:www.Exemple.fr, DNS:exemple.fr, IP Address:1.2.3.4\n"
        self.assertEqual(r.lire_certificat(t), (["exemple.fr", "www.exemple.fr"], "2027-03-03T10:00:00+00:00"))

    def test_parefeu(self):
        self.assertEqual(r.politique_iptables("-P INPUT DROP\n-A INPUT -j ufw-before-input\n"), {"politique": "drop", "tout_accepte": False})
        self.assertTrue(r.politique_iptables("-P INPUT DROP\n-A INPUT -j ACCEPT\n")["tout_accepte"])
        self.assertIsNone(r.politique_iptables(None))
        self.assertEqual(r.chaines_nft('{"nftables":[{"chain":{"family":"inet","table":"filter","hook":"input","policy":"drop"}},{"chain":{"hook":"output"}}]}'),
                         [{"famille": "inet", "table": "filter", "politique": "drop"}])


class Docker(unittest.TestCase):
    LIGNE = ["/web", "nginx:1.27", "sha256:a", "running", None, 0, 0, "always", False, False,
             {"80/tcp": [{"HostIp": "", "HostPort": ""}]}, {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32768"}], "81/tcp": None}, "site", "web", "/srv/site"]

    def test_ports_reels_puis_prevus(self):
        c = r.lire_conteneur(json.dumps(self.LIGNE))
        self.assertEqual((c["nom"], c["ports"]), ("web", [{"adresse": "0.0.0.0", "port": 32768, "conteneur": "80/tcp"}]))
        arrete = list(self.LIGNE)
        arrete[10], arrete[11], arrete[12] = {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}, {}, ""
        c = r.lire_conteneur(json.dumps(arrete))
        self.assertEqual((c["projet"], c["ports"][0]["port"]), (None, 8080))

    def test_on_ne_demande_ni_env_ni_commande(self):
        for interdit in (".Env", ".Cmd", ".Args", ".Entrypoint", ".Path", ".Log", ".Mounts", "json .Config.Labels", "json .}}"):
            self.assertNotIn(interdit, r.FORMAT_DOCKER)


class Fichiers(Dossier):
    def test_env(self):
        os.chmod(self.d, 0o755)
        self.ecrire("app/.env", "X=1", 0o644)
        self.ecrire("app/.env.production", "X=1", 0o640)
        self.ecrire("app/.env.example", "X=", 0o644)
        self.ecrire("app/node_modules/m/.env", "X=1", 0o644)
        self.ecrire("prive/.env", "X=1", 0o644)
        os.chmod(os.path.join(self.d, "app"), 0o755)
        os.chmod(os.path.join(self.d, "prive"), 0o700)
        os.symlink("/etc", os.path.join(self.d, "lien"))
        liste, coupe = r.chercher_env([self.d])
        self.assertFalse(coupe)
        self.assertEqual({os.path.relpath(f["chemin"], self.d): f["lisible_par_tous"] for f in liste},
                         {"app/.env": True, "app/.env.production": False, "prive/.env": False})

    def test_ni_lien_ni_tube(self):
        os.symlink("/etc/passwd", os.path.join(self.d, "lien"))
        os.mkfifo(os.path.join(self.d, "tube"))
        for nom in ("lien", "tube"):
            with self.assertRaises(OSError):
                r.ouvrir_sans_lien(os.path.join(self.d, nom))

    def test_montages_ignores(self):
        t = "/dev/a / ext4 rw 0 0\n/dev/loop1 /snap/x squashfs ro 0 0\ns /mnt/a\\040b fuse.x rw 0 0\n"
        self.assertEqual(r.montages_ignores(t), {"/snap/x", "/mnt/a b"})


class Releve(unittest.TestCase):
    def test_bornes(self):
        self.assertEqual(r.borner({"a": ["x\x1b[31m\n"]}), {"a": ["x\ufffd[31m\ufffd"]})
        self.assertEqual(len(r.borner("x" * 5000)), r.TEXTE_MAX)

    def test_une_section_en_panne_ne_cite_pas_ce_qu_elle_lisait(self):
        r.erreurs.clear()
        self.assertIsNone(r.section("s")(lambda: int("mot-de-passe"))())
        self.assertEqual(r.erreurs, [{"section": "s", "motif": "ValueError"}])

    def test_aucun_argument_inconnu(self):
        self.assertEqual(subprocess.run([sys.executable, PROGRAMME, "--sortie=/etc/x"], capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()

#!/bin/sh
# Lance le relevé en root sur une machine jetable qui porte de faux secrets
# partout où il passe, et échoue si l'un d'eux en ressort ou si un fichier change.
# Demande docker et Internet : sh tests/essai-secrets.sh [image...]
set -eu
ici=$(cd "$(dirname "$0")/.." && pwd)
canari="CANARI$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
temoin="physalis-sante-temoin-$$"
trap 'docker rm -f "$temoin" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$temoin" -e "MDP=$canari" --label "autre=$canari" --health-cmd "echo $canari" --health-interval 1s \
  busybox sh -c "sleep 600; : $canari" >/dev/null
[ $# -gt 0 ] || set -- debian:12-slim debian:13-slim ubuntu:20.04 ubuntu:24.04
for image; do
  echo "== $image"
  docker run --rm -i --cap-add NET_ADMIN -e "CANARI=$canari" -e "TEMOIN=$temoin" -v "$ici:/depot:ro" \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$(command -v docker):/usr/local/bin/docker:ro" "$image" sh -eu <<'DANS'
export DEBIAN_FRONTEND=noninteractive
(apt-get update && apt-get install -y --no-install-recommends python3 openssh-server openssh-client sudo openssl iproute2 iptables ufw unattended-upgrades) >/dev/null 2>&1
useradd -m -s /bin/bash deploy; useradd -m -s /bin/bash vide; passwd -d vide >/dev/null; groupadd -f docker; usermod -aG docker deploy
echo "deploy:$CANARI" | chpasswd
echo "deploy ALL=(root) NOPASSWD: /bin/x --mdp=$CANARI" > /etc/sudoers.d/deploy
mkdir -p /etc/cron.d; echo "* * * * * root x --mdp=$CANARI" > /etc/cron.d/tache
printf 'Banner /%s\nMatch User deploy\n  PasswordAuthentication yes # %s\nMatch Host %s.exemple.fr\n  PermitRootLogin yes\n' "$CANARI" "$CANARI" "$CANARI" >> /etc/ssh/sshd_config
printf 'Acquire::http::Proxy "http://u:%s@127.0.0.1:1";\n' "$CANARI" > /etc/apt/apt.conf.d/99proxy
mkdir -p /srv/app /home/deploy/.ssh; echo "MDP=$CANARI" > /srv/app/.env; chmod 644 /srv/app/.env
mkdir -p /etc/letsencrypt/live/site; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$CANARI" \
  -addext 'subjectAltName=DNS:exemple.fr' -keyout /etc/letsencrypt/live/site/privkey.pem -out /etc/letsencrypt/live/site/cert.pem 2>/dev/null
# Ce qu'un conteneur peut mettre dans son volume : lien, tube, périphérique.
for d in lien tube noeud; do mkdir /etc/letsencrypt/live/$d; done
ln -s /proc/kmsg /etc/letsencrypt/live/lien/cert.pem; mkfifo /etc/letsencrypt/live/tube/cert.pem; mknod /etc/letsencrypt/live/noeud/cert.pem c 10 130
ssh-keygen -q -t ed25519 -N '' -C "$CANARI" -f /home/deploy/.ssh/cle; chmod 644 /home/deploy/.ssh/cle; cp /home/deploy/.ssh/cle.pub /home/deploy/.ssh/authorized_keys
sleep 300 "$CANARI" 2>/dev/null & MDP=$CANARI sleep 300 &
# sshd tourne sur un vrai serveur et crée ce dossier ; sans lui, seul un OpenSSH récent (-G) répond.
sshd -G >/dev/null 2>&1 || mkdir -p /run/sshd
# xtables.lock : verrou vide que d'anciens iptables posent dès qu'on les interroge.
empreintes() { find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /run/xtables.lock \) -prune -o -type f -printf '%p %s %T@ %m\n' | sort; }
empreintes > /tmp/avant
/depot/physalis-sante-releve > /tmp/releve.json
mkdir -p /var/lib/physalis-sante-veille; touch /var/lib/physalis-sante-veille/conteneurs
empreintes > /tmp/avant
/depot/physalis-sante-veille --lisible > /tmp/veille.json
empreintes > /tmp/apres
diff /tmp/avant /tmp/apres || { echo "ÉCHEC : le relevé a modifié des fichiers"; exit 1; }
if grep -q "$CANARI" /tmp/releve.json /tmp/veille.json; then echo "ÉCHEC : un secret est sorti"; grep -o ".\{80\}$CANARI" /tmp/releve.json /tmp/veille.json; exit 1; fi
python3 - <<'PY'
import json, os
d = json.load(open("/tmp/releve.json"))
if d["erreurs"]: print("  erreurs :", d["erreurs"])
c = {x["nom"]: x for x in d["comptes"]["comptes"]}
assert c["deploy"]["mot_de_passe"] == "present" and c["vide"]["mot_de_passe"] == "vide", c
assert c["deploy"]["cles_autorisees"] == 1 and d["comptes"]["groupes"]["docker"] == ["deploy"]
assert {"qui": "deploy", "tout": False, "fichier": "/etc/sudoers.d/deploy"} in d["sudo"]["sans_mot_de_passe"], d["sudo"]
assert d["ssh"]["exceptions"] == [{"pour": "User deploy", "option": "passwordauthentication", "valeur": "yes"}, {"pour": "Host …", "option": "permitrootlogin", "valeur": "yes"}], d["ssh"]
assert [f["chemin"] for f in d["fichiers_env"]["lisibles_par_tous"]] == ["/srv/app/.env"], d["fichiers_env"]
assert [f["chemin"] for f in d["cles_privees"]["exposees"]] == ["/home/deploy/.ssh/cle"]
if os.system("docker version >/dev/null 2>&1"): print("  docker du poste trop récent pour ce système : section non essayée")
else: assert any(x["nom"] == os.environ["TEMOIN"] for x in d["docker"]["conteneurs"]), "témoin absent"
assert [x["domaine"] for x in d["certificats"]] == ["exemple.fr"] and d["certificats"][0]["expire"], d["certificats"]
assert d["ssh"]["options"]["permitrootlogin"] and d["parefeu"]["ufw"] is not None
v = json.load(open("/tmp/veille.json"))["inventaire"]
assert [c["compte"] for c in v["cles"]] == ["deploy"] and {"groupe": "docker", "compte": "deploy"} in v["groupes"], v
if os.system("docker version >/dev/null 2>&1") == 0: assert any(x["nom"] == os.environ["TEMOIN"] for x in v["conteneurs"]), "témoin absent de la veille"
assert "/etc/cron.d/tache" in [f["chemin"] for f in v["planifie"]] and "/etc/sudoers.d/deploy" in [f["chemin"] for f in v["sudo"]], v
print("OK", d["duree_ms"], "ms ;", len(d["mises_a_jour"]["securite_en_attente"] or []), "maj ;", d["mises_a_jour"]["automatiques"], ";", d["parefeu"]["iptables"])
PY
DANS
done

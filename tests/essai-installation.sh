#!/bin/sh
# Installe, met à jour puis retire l'agent sur une machine jetable qui a un vrai
# systemd, avec un faux Physalis et un faux GitHub en HTTPS.
# Demande docker (conteneur privilégié) et Internet : sh tests/essai-installation.sh [image...]
set -eu
ici=$(cd "$(dirname "$0")/.." && pwd)
nom="physalis-sante-essai-$$"
trap 'docker rm -f "$nom" >/dev/null 2>&1 || true' EXIT
[ $# -gt 0 ] || set -- debian:12-slim debian:13-slim ubuntu:20.04 ubuntu:24.04
for image; do
  echo "== $image"
  docker build -q -t "$nom" - >/dev/null <<IMAGE
FROM $image
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus python3 openssh-client openssl ca-certificates curl iproute2 >/dev/null 2>&1
CMD ["/sbin/init"]
IMAGE
  docker run -d --name "$nom" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp --add-host github.com:127.0.0.1 --add-host physalis.test:127.0.0.1 \
    -v "$ici:/depot:ro" "$nom" >/dev/null
  docker exec -i "$nom" sh -eu <<'DANS' || { docker exec "$nom" journalctl --no-pager -n 40; exit 1; }
export PYTHONDONTWRITEBYTECODE=1
for i in $(seq 30); do systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && break; sleep 1; done
echec() { echo "ÉCHEC : $1"; exit 1; }
W=/srv/essai; mkdir -p $W/code; cd $W
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=essai -addext "subjectAltName=DNS:github.com,DNS:physalis.test" -keyout k.pem -out c.pem 2>/dev/null
cat k.pem c.pem > tls.pem; cp c.pem /usr/local/share/ca-certificates/essai.crt; update-ca-certificates >/dev/null 2>&1
systemd-run --quiet --unit faux python3 /depot/tests/faux_reseau.py $W
ssh-keygen -q -t ed25519 -N '' -C '' -f cle
printf 'physalis-sante namespaces="physalis-sante" %s\n' "$(cat cle.pub)" > signataires
# release VERSION [clé] : construit et signe une version de ce dépôt.
release() {
  rm -rf code; cp -r /depot code; sed -i "s/^VERSION = .*/VERSION = \"$1\"/" code/physalis-sante-releve
  python3 code/outils/construire.py "v$1" signataires >/dev/null
  ssh-keygen -q -Y sign -f "${2:-cle}" -n physalis-sante "v$1/physalis-sante-agent.tar.gz" 2>/dev/null
}
version() { cat /usr/local/lib/physalis-sante/VERSION; }
calme() { for i in $(seq 40); do systemctl is-active -q physalis-sante-maj.service || [ -e /var/lib/physalis-sante/maj/physalis-sante-agent.tar.gz.sig ] || return 0; sleep .5; done; }
release 0.1.0; release 0.2.0; ssh-keygen -q -t ed25519 -N '' -f autre; release 0.3.0 autre

# Refus avant d'installer quoi que ce soit.
sh v0.1.0/install.sh --jeton bon-jeton --url http://physalis.test 2>/dev/null && echec "http accepté"
sh v0.3.0/install.sh --jeton bon-jeton --url https://physalis.test 2>/dev/null && echec "paquet mal signé installé"
[ ! -e /usr/local/lib/physalis-sante ] && [ ! -e /etc/physalis-sante ] || echec "un refus a laissé des fichiers"
sh v0.1.0/install.sh --jeton mauvais --url https://physalis.test 2>/dev/null && echec "mauvais jeton accepté"

sh v0.1.0/install.sh --jeton bon-jeton --url https://physalis.test/ 2>&1
python3 -c 'import json; d=json.load(open("recu.json")); assert d["agent"]=="0.1.0" and d["root"] and d["ports"] is not None and d["disques"] is not None; print("relevé reçu ;", d["erreurs"])'
systemctl is-enabled -q physalis-sante-envoi.timer && systemctl is-active -q physalis-sante-envoi.timer physalis-sante-maj.path || echec "minuteur inactif"
[ "$(stat -c '%U %a' /var/lib/physalis-sante/jeton)" = "physalis-sante 600" ] || echec "jeton lisible"
[ "$(stat -c '%U:%G %a' /run/physalis-sante /run/physalis-sante/releve.json | tr '\n' ' ')" = "root:physalis-sante 750 root:physalis-sante 640 " ] || echec "droits du relevé"
[ "$(stat -c '%U %a' /usr/local/lib/physalis-sante/physalis-sante-maj)" = "root 755" ] || echec "droits des programmes"
journalctl --no-pager | grep -E "bon-jeton|sv_sante_a" && echec "jeton dans le journal"
# Le relevé, en root, ne sort pas sur le réseau.
echo 'import socket; socket.create_connection(("127.0.0.1", 443), 5)' > joindre.py
systemd-run --wait --quiet python3 $W/joindre.py || echec "témoin réseau"
systemd-run --wait --quiet -p IPAddressDeny=any python3 $W/joindre.py 2>/dev/null && echo "  (IPAddressDeny sans effet dans ce conteneur)"

# Mise à jour signée, puis version signée par une autre clé, puis retour en arrière.
# Physalis refuse le relevé et le dépôt est encombré : la mise à jour passe quand même.
runuser -u physalis-sante -- mkdir -p /var/lib/physalis-sante/maj/physalis-sante-agent.tar.gz/plein; touch refuser
echo 0.2.0 > annoncee; systemctl start physalis-sante-envoi.service 2>/dev/null || true; rm refuser; sleep 1; calme
[ "$(version)" = 0.2.0 ] || echec "un refus de Physalis bloque la mise à jour ($(version))"
# Relevé en panne : Physalis l'apprend, au lieu de recevoir l'ancien.
mkdir -p /run/systemd/system/physalis-sante-releve.service.d; printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > /run/systemd/system/physalis-sante-releve.service.d/panne.conf
systemctl daemon-reload; systemctl start physalis-sante-envoi.service
python3 -c 'import json; assert json.load(open("recu.json"))["erreurs"][0]["section"]=="releve"' || echec "panne du relevé cachée"
rm -r /run/systemd/system/physalis-sante-releve.service.d; systemctl daemon-reload
echo 0.2.0 > annoncee; systemctl start physalis-sante-envoi.service; sleep 1; calme
[ "$(version)" = 0.2.0 ] || echec "mise à jour non installée ($(version))"
systemctl start physalis-sante-envoi.service
python3 -c 'import json; assert json.load(open("recu.json"))["agent"]=="0.2.0"' || echec "l'ancienne version tourne encore"
echo 0.3.0 > annoncee; systemctl start physalis-sante-envoi.service; sleep 1; calme
[ "$(version)" = 0.2.0 ] || echec "version mal signée installée"
journalctl --no-pager -u physalis-sante-maj | grep -q "signature refusée" || echec "refus non journalisé"
runuser -u physalis-sante -- mkdir -p /var/lib/physalis-sante/maj; runuser -u physalis-sante -- cp -r v0.1.0/physalis-sante-agent.tar.gz v0.1.0/physalis-sante-agent.tar.gz.sig /var/lib/physalis-sante/maj/; sleep 1; calme
[ "$(version)" = 0.2.0 ] || echec "retour en arrière accepté"
journalctl --no-pager -u physalis-sante-maj | grep -q "0.1.0 refusée" || echec "retour en arrière non journalisé"

# Veille : ni l'installation ni une mise à jour ne l'activent.
maj=/usr/local/lib/physalis-sante/physalis-sante-maj
systemctl is-enabled -q physalis-sante-veille.timer 2>/dev/null && echec "veille active sans accord"
python3 -c 'import json; assert json.load(open("recu.json"))["veille"]=={"active": False, "passee_le": None}' || echec "veille annoncée active"
echo "$(date +%Y-%m-%dT%H:%M:%S -d '-1 hour')+00:00 h sshd[1]: Accepted publickey for root from 192.0.2.7 port 5 ssh2: ED25519 SHA256:abc" > /var/log/auth.log
$maj --activer-veille >/dev/null
voir() { python3 -c "import json; d=json.load(open('veille.json')); i=d['inventaire']; assert $1, d" || echec "$2"; }
voir "[(c['compte'], c['adresse']) for c in d['connexions']]==[('root', '192.0.2.7')] and i['comptes'][0]['nom']=='root'" "premier passage"
systemctl is-active -q physalis-sante-veille.timer || echec "minuteur de la veille inactif"
# L'accord pour les conteneurs vient de la commande, pas de la mise à jour.
voir "i['conteneurs']==[]" "conteneurs acceptés mais absents"
rm /var/lib/physalis-sante-veille/conteneurs; sleep 1; systemctl start physalis-sante-veille-envoi.service; voir "'conteneurs' not in i" "conteneurs relevés sans accord"
$maj --activer-veille >/dev/null
[ "$(stat -c '%U %a' /var/lib/physalis-sante-veille /var/lib/physalis-sante-veille/etat.json | tr '\n' ' ')" = "root 700 root 600 " ] || echec "droits de l'état"
passer() { sleep 1; systemctl reset-failed 2>/dev/null; systemctl start physalis-sante-veille-envoi.service; }
# L'activation relance aussi un relevé ; attendre la fin de tout, puis rien de nouveau.
sleep 12; passer; rm veille.json; passer
[ ! -e veille.json ] || { cat veille.json; echec "envoi sans rien de nouveau"; }
# Une intrusion, et un premier envoi refusé : rien n'est perdu.
useradd -m -s /bin/bash intrus; mkdir -p ~intrus/.ssh /etc/sudoers.d /etc/cron.d; cat cle.pub > ~intrus/.ssh/authorized_keys
echo 'intrus ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/intrus; echo '* * * * * root curl SECRET-DU-CRON' > /etc/cron.d/intrus
printf '[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/intrus.service
cp /bin/sleep /var/tmp/mechant; /var/tmp/mechant 300 & sleep 1
touch refuser; passer 2>/dev/null && echec "refus non signalé"; rm refuser; [ ! -e veille.json ] || echec "refus ignoré"; passer
voir "'intrus' in [c['nom'] for c in i['comptes']] and 'intrus' in [c['compte'] for c in i['cles']]" "compte ou clé non vus"
voir "'/etc/sudoers.d/intrus' in [f['chemin'] for f in i['sudo']] and '/etc/cron.d/intrus' in [f['chemin'] for f in i['planifie']] and '/etc/systemd/system/intrus.service' in [f['chemin'] for f in i['services']]" "persistance non vue"
voir "[(p['chemin'], p['motif']) for p in i['programmes']]==[('/var/tmp/mechant', 'temporaire')]" "programme de /var/tmp non vu"
grep -qE "SECRET-DU-CRON|NOPASSWD" veille.json && echec "contenu d'un fichier envoyé"
# Une mise à jour garde la veille active.
release 0.4.0; echo 0.4.0 > annoncee; systemctl start physalis-sante-envoi.service; sleep 1; calme
[ "$(version)" = 0.4.0 ] && systemctl is-active -q physalis-sante-veille.timer || echec "veille perdue à la mise à jour"
python3 -c 'import json; d=json.load(open("recu.json"))["veille"]; assert d["active"] and d["passee_le"]' || echec "veille annoncée arrêtée"
$maj --arreter-veille >/dev/null; systemctl is-enabled -q physalis-sante-veille.timer 2>/dev/null && echec "veille encore active"
[ ! -e /var/lib/physalis-sante-veille ] || echec "état gardé après l'arrêt"
$maj --activer-veille >/dev/null

# Retrait complet.
$maj --retirer
[ -z "$(find / -xdev \( -path /proc -o -path /sys -o -path /srv -o -path /depot -o -path /var/log \) -prune -o -name '*physalis-sante*' -print | tee /dev/stderr)" ] || echec "il reste des fichiers"
id physalis-sante >/dev/null 2>&1 && echec "le compte est resté"
echo "OK"
DANS
  docker rm -f "$nom" >/dev/null; docker rmi "$nom" >/dev/null
done

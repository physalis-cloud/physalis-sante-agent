#!/bin/sh
# Installe l'agent du service Santé de Physalis : il relève la configuration de
# ce serveur toutes les six heures et l'envoie à Physalis. Il ne modifie rien.
#
#   sudo sh install.sh --jeton JETON --url https://app.physalis.cloud
#
# Le paquet vient de la même release GitHub que ce fichier ; sa signature est
# vérifiée avec la clé publique ci-dessous avant d'en exécuter quoi que ce soit.
# Relancer la commande avec un nouveau jeton remplace l'inscription.
# Désinstaller : sudo /usr/local/lib/physalis-sante/physalis-sante-maj --retirer
set -eu

VERSION='@VERSION@'
SIGNATAIRES='@SIGNATAIRES@'
RELEASES=https://github.com/physalis-cloud/physalis-sante-agent/releases/download
PAQUET=physalis-sante-agent.tar.gz
COMPTE=physalis-sante

arreter() { echo "Installation arrêtée : $1" >&2; exit 1; }

main() {
  jeton='' url='' depuis=''
  while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || arreter "il manque une valeur après $1"
    case $1 in
      --jeton) jeton=$2 ;;
      --url) url=${2%/} ;;
      --depuis) depuis=$2 ;; # paquet et signature déjà téléchargés dans ce dossier
      *) arreter "option inconnue : $1" ;;
    esac
    shift 2
  done
  [ -n "$jeton" ] || arreter "il manque --jeton"
  case $url in https://?*) ;; *) arreter "il faut --url https://…" ;; esac
  [ "$(id -u)" = 0 ] || arreter "lancez-la avec sudo"
  [ -d /run/systemd/system ] || arreter "ce serveur n'utilise pas systemd"
  [ -x /usr/bin/python3 ] && /usr/bin/python3 -Ic 'import sys; sys.exit(sys.version_info < (3, 8))' || arreter "il faut Python 3.8 ou plus dans /usr/bin/python3"
  [ -x /usr/bin/ssh-keygen ] || arreter "il faut ssh-keygen (paquet openssh-client)"

  umask 022
  travail=$(mktemp -d)
  trap 'rm -rf "$travail"' EXIT
  for f in "$PAQUET" "$PAQUET.sig"; do
    if [ -n "$depuis" ]; then cp -- "$depuis/$f" "$travail/$f"
    else curl -fsSL --proto '=https' -o "$travail/$f" "$RELEASES/v$VERSION/$f" || arreter "téléchargement impossible"
    fi
  done
  printf '%s\n' "$SIGNATAIRES" > "$travail/signataires"
  /usr/bin/ssh-keygen -Y verify -f "$travail/signataires" -I physalis-sante -n physalis-sante -s "$travail/$PAQUET.sig" < "$travail/$PAQUET" >/dev/null 2>&1 ||
    arreter "la signature du paquet n'est pas valable"
  mkdir "$travail/contenu"
  tar -xzf "$travail/$PAQUET" -C "$travail/contenu" --no-same-owner

  id "$COMPTE" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$COMPTE"
  install -d -m 0755 /etc/physalis-sante
  # Autre instance : l'ancien jeton ne doit pas partir chez elle si l'inscription échoue.
  [ "$(cat /etc/physalis-sante/adresse 2>/dev/null)" = "$url" ] || rm -f /var/lib/physalis-sante/jeton
  printf '%s\n' "$url" > /etc/physalis-sante/adresse
  install -d -m 0700 -o "$COMPTE" -g "$COMPTE" /var/lib/physalis-sante
  /usr/bin/python3 -IS "$travail/contenu/physalis-sante-maj" --poser "$travail/contenu"

  printf '%s\n' "$jeton" | (cd / && runuser -u "$COMPTE" -- /usr/local/lib/physalis-sante/physalis-sante-envoi --inscrire) ||
    arreter "inscription refusée. Créez un nouveau jeton dans Physalis, puis relancez la commande."
  echo "Premier relevé en cours…"
  systemctl start physalis-sante-envoi.service || arreter "le premier relevé n'est pas parti : journalctl -u physalis-sante-envoi -u physalis-sante-releve"
  echo "Agent $VERSION installé. Le relevé est dans la fiche Santé du serveur."
}

main "$@"

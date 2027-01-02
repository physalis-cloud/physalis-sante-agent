# physalis-sante-agent

L'agent du service **Santé** de Physalis : il relève la configuration d'un serveur (SSH, comptes,
sudo, pare-feu, ports, mises à jour, disque, conteneurs) pour que Physalis la compare à ses règles.

Il ne modifie rien sur le serveur, n'ouvre aucun port et ne relève aucun secret.

## Installer

La fiche Santé d'un serveur, dans Physalis, donne les lignes à coller, avec un jeton valable une
heure et une seule fois. Il faut systemd, Python 3.8 ou plus, `ssh-keygen` et `curl`.

```
cd "$(mktemp -d)" &&
curl -fsSLO https://github.com/physalis-cloud/physalis-sante-agent/releases/download/vX.Y.Z/install.sh &&
echo "<empreinte>  install.sh" | sha256sum -c &&
sudo sh install.sh --jeton <jeton> --url https://<votre instance>
```

Un relevé part ensuite toutes les six heures. Pour en envoyer un tout de suite :
`sudo systemctl start physalis-sante-envoi`. Pour voir ce qui se passe :
`journalctl -u 'physalis-sante-*'`.

## Surveiller les accès et les conteneurs (facultatif)

La veille n'est active que si vous le décidez, sur le serveur :

```
sudo /usr/local/lib/physalis-sante/physalis-sante-maj --activer-veille
sudo /usr/local/lib/physalis-sante/physalis-sante-maj --arreter-veille
```

Toutes les 15 minutes, elle envoie à Physalis ce qui est nouveau, et rien sinon :

- les connexions SSH réussies : compte, méthode, empreinte de la clé, **adresse IP**, heures ;
- les comptes, les clés autorisées (leur empreinte), les groupes qui valent root ;
- les fichiers de sudo, les tâches planifiées, les services ajoutés : chemin et empreinte ;
- les programmes lancés depuis un dossier temporaire ou la mémoire, ou au nom d'un mineur connu ;
- les conteneurs, vus depuis l'hôte, sans rien y exécuter : image, date de création, droits sur l'hôte,
  programmes suspects, shells et outils de téléchargement, adresses Internet que contacte une base
  de données et, toutes les six heures, fichiers exécutables ou sensibles ajoutés (chemin, et empreinte
  pour les sensibles). Ce qui est dans un volume n'est pas lu.

Une veille activée avant la 0.3.0 ne porte que sur les accès : la mise à jour ne l'élargit pas.
Relancez `--activer-veille` pour y ajouter les conteneurs.

Jamais le commentaire d'une clé, une ligne de commande, une variable d'environnement ni le contenu
d'un fichier. Pour voir ce
qui partirait : `sudo /usr/local/lib/physalis-sante/physalis-sante-veille --lisible`.

La veille observe, elle ne bloque rien. Un intrus devenu root peut l'arrêter ou la tromper.

## Désinstaller

```
sudo /usr/local/lib/physalis-sante/physalis-sante-maj --retirer
```

## Comment c'est fait

| Programme | Compte | Réseau | Rôle |
|---|---|---|---|
| `physalis-sante-releve` | root, disque en lecture seule | aucun, sauf les sockets locales (Docker) | lit la configuration, écrit `/run/physalis-sante/releve.json` |
| `physalis-sante-envoi` | `physalis-sante`, sans privilège | HTTPS sortant | envoie le relevé, dépose une nouvelle version sans l'installer |
| `physalis-sante-veille` | root, disque en lecture seule | aucun | si elle est active : écrit `/run/physalis-sante/veille.json` quand il y a du nouveau |
| `physalis-sante-maj` | root | aucun | vérifie la signature et le numéro de version, puis installe |

- **Physalis ne peut rien exécuter sur le serveur.** Il annonce un numéro de version ; le code vient
  de ce dépôt, et l'hôte refuse un paquet non signé, signé par une autre clé, ou plus ancien.
- Le jeton de l'agent n'ouvre que l'envoi des relevés de son serveur, et seul le compte
  `physalis-sante` peut le lire.
- La clé publique admise est dans `signataires`. Elle ne change que par une mise à jour signée par une
  clé déjà admise.

## Essayer le relevé

```
sudo ./physalis-sante-releve --lisible
```

Pour l'essayer comme il tournera, fichiers en lecture seule et sans accès au réseau :

```
sudo systemd-run --pipe --wait --quiet -p ProtectSystem=strict -p PrivateTmp=yes \
  -p NoNewPrivileges=yes -p IPAddressDeny=any "$PWD/physalis-sante-releve" --lisible
```

Il faut Python 3.8 ou plus, et rien d'autre. Systèmes essayés : Debian 12 et 13, Ubuntu 20.04 et 24.04.

## Ce qui est relevé

| Section | Contenu |
|---|---|
| `systeme`, `disques` | version, noyau, mémoire, swap, redémarrage en attente, remplissage |
| `mises_a_jour` | paquets de sécurité en attente, âge des listes, mises à jour automatiques |
| `ssh` | huit options de sshd, et celles qu'un bloc `Match` rouvre (le compte ou le groupe visé, jamais l'adresse ni la commande) |
| `comptes` | comptes qui peuvent se connecter, état du mot de passe, nombre de clés, date de dernière connexion ; membres des groupes qui valent root |
| `sudo` | qui passe root sans mot de passe |
| `cles_privees` | clés privées SSH que d'autres peuvent lire : chemin et droits |
| `parefeu`, `force_brute` | politique d'entrée, fail2ban, CrowdSec ou SSHGuard |
| `ports` | ports en écoute hors de la boucle locale, nom du programme |
| `certificats` | domaines des certificats du serveur (Certbot, Caddy) et date de fin, jamais les clés |
| `docker` | conteneurs : image, état, ports publiés, projet compose |
| `veille` | active ou non, et la date de son dernier passage |
| `fichiers_env` | fichiers `.env` lisibles par tous : chemin et droits |

## Ce qui ne l'est jamais

Le contenu d'un fichier de projet, les variables d'environnement, les lignes de commande, les
condensats de mots de passe, les commandes autorisées par sudo. Les adresses d'où l'on se connecte
ne sont relevées que par la veille.

Une section illisible vaut `null` et se note dans `erreurs` : elle n'est jamais présentée comme bonne.

## Tests

```
python3 -m unittest discover tests
sh tests/essai-secrets.sh        # docker requis : faux secrets sur des machines jetables
sh tests/essai-installation.sh   # docker requis : installer, mettre à jour, refuser, retirer
```

Le deuxième échoue si un faux secret ressort du relevé, ou si le relevé a modifié un fichier.

## Publier une version

Changer `VERSION` dans `physalis-sante-releve`, puis `python3 outils/construire.py DOSSIER` et
`python3 outils/signer.py DOSSIER/physalis-sante-agent.tar.gz`. La release `vX.Y.Z` porte trois
fichiers : `install.sh`, le paquet et sa signature. Le paquet se refait à l'identique depuis le code.

Une version qui porte une faille se retire : supprimer sa release une fois la suivante publiée.

# Anti ZIP Bomb

Petit outil Python qui vérifie une archive ZIP avant extraction et impose des
limites aux tailles décompressées, au nombre de fichiers et au taux de compression.
L’extraction se fait dans un nouveau dossier temporaire, publié seulement si elle
réussit. Les chemins traversant hors du dossier, les liens symboliques et les
fichiers chiffrés sont refusés.

Python 3.10+ est requis. Aucune dépendance externe n’est nécessaire.

```bash
python anti_zip_bomb.py archive.zip dossier_extrait
```

Limites par défaut : 1 000 entrées, 25 MiB par fichier, 100 MiB au total et un
taux de compression maximal de 100:1. Elles peuvent être ajustées :

```bash
python anti_zip_bomb.py archive.zip dossier_extrait \
  --max-entries 500 --max-file-mb 10 --max-total-mb 50 --max-ratio 80
```

Le dossier de destination doit ne pas exister. Pour lancer les tests :

```bash
python -m unittest discover -s tests
```

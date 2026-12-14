# Anti ZIP Bomb

Petit outil Python qui vérifie une archive ZIP avant extraction et impose des
limites aux tailles décompressées, au nombre de fichiers et au taux de compression.
L’extraction se fait dans un nouveau dossier temporaire, publié seulement si elle
réussit. Les chemins traversant hors du dossier, les liens symboliques et les
fichiers chiffrés sont refusés. Le mode vérification peut aussi analyser les ZIP
imbriqués, sans les extraire.

Python 3.10+ est requis. Aucune dépendance externe n’est nécessaire.

```bash
python anti_zip_bomb.py archive.zip dossier_extrait
```

Pour vérifier une archive sans créer de fichiers :

```bash
python anti_zip_bomb.py archive.zip --check
```

Pour analyser également les ZIP imbriqués (profondeur maximale par défaut : 3) :

```bash
python anti_zip_bomb.py archive.zip --check --scan-nested
```

La limite totale de taille décompressée s’applique aussi aux niveaux imbriqués.
Avec `--scan-nested` pendant l’extraction, seuls les fichiers de l’archive externe
sont extraits ; les archives internes sont vérifiées, mais pas extraites.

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

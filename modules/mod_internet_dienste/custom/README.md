# Modul: Meine Dienste – Anpassungen (custom/)

Die Datei `services.php` enthält die Dienste, die auf der Seite „Meine Dienste“ erscheinen. Sie
gibt eine Liste von Einträgen mit `title`, `desc`, `url`, `icon` und `external` zurück. Optional
kann `image` auf eine Bilddatei in diesem Verzeichnis verweisen; mit `linkToImage => true` wird
das Bild statt der Zieladresse verlinkt.

Die Dienste werden bei Modul-Updates aus dem `custom/`-Verzeichnis zusammengeführt. Eine vorhandene
`services.php` bleibt dabei erhalten und kann installationsspezifisch angepasst werden.

Hinweise:
- Empfohlene Größe: 64×64 px bis 128×128 px (PNG mit transparentem Hintergrund)
- Dateinamen der Bilder müssen mit den Einträgen in `services.php` übereinstimmen
- Fehlt eine Bilddatei, wird automatisch das definierte Lucide-Symbol angezeigt

Ablageort:
- Dieses Verzeichnis: `modules/mod_internet_dienste/custom/`


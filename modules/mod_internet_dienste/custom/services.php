<?php

/*
This file is part of VCMS.

VCMS is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

VCMS is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with VCMS. If not, see <http://www.gnu.org/licenses/>.
*/

return [
    [
        'title' => 'Webseite',
        'desc' => 'Startseite dieser Website',
        'url' => 'index.php',
        'image' => 'home.png',
        'icon' => 'house',
        'external' => false,
    ],
    [
        'title' => 'Keycloak Self-Service',
        'desc' => 'Account-Verwaltung',
        'url' => 'https://keycloak.kstv-burggraf.de/realms/burggraf/account/',
        'image' => 'keycloak.png',
        'icon' => 'users',
        'external' => true,
    ],
    [
        'title' => 'Keycloak Admin-Oberfläche',
        'desc' => 'Nutzerverwaltung',
        'url' => 'https://keycloak.kstv-burggraf.de/admin/burggraf/console/',
        'image' => 'keycloak.png',
        'icon' => 'key-round',
        'external' => true,
    ],
    [
        'title' => 'Mitgliederverwaltung',
        'desc' => 'Mitgliederverwaltung',
        'url' => 'https://mitgliederverwaltung.kstv-burggraf.de',
        'image' => 'mitgliederverwaltung.png',
        'icon' => 'users',
        'external' => true,
    ],
    [
        'title' => 'Burggraf-Cloud',
        'desc' => 'Nextcloud',
        'url' => 'https://cloud.kstv-burggraf.de',
        'image' => 'cloud.png',
        'icon' => 'cloud-download',
        'external' => true,
    ],
    [
        'title' => 'Burggraf-Wiki',
        'desc' => 'Burggraf-Wiki mit Bookstack',
        'url' => 'https://bookstack.kstv-burggraf.de',
        'image' => 'bookstack_bf400.png',
        'icon' => 'file-text',
        'external' => true,
    ],
    [
        'title' => 'Galene',
        'desc' => 'Videokonferenz-Tool',
        'url' => 'https://meet.kstv-burggraf.de',
        'image' => 'galene.png',
        'icon' => 'users',
        'external' => true,
    ],
    [
        'title' => 'Galene public',
        'desc' => 'Videokonferenz-Tool (ohne Login - muss vorher aus dem Intranet gestartet werden)',
        'url' => 'https://meet-public.kstv-burggraf.de',
        'image' => 'galene.png',
        'icon' => 'users',
        'external' => true,
    ],
    [
        'title' => 'Aktivenkasse',
        'desc' => 'Kasse der Aktiven',
        'url' => 'https://aktivenkasse.kstv-burggraf.de',
        'image' => 'aktivenkasse.png',
        'icon' => 'briefcase-business',
        'external' => true,
    ],
    [
        'title' => 'Altherrenkasse',
        'desc' => 'Kasse der Altherren',
        'url' => 'https://ah-kasse.kstv-burggraf.de',
        'image' => 'aktivenkasse.png',
        'icon' => 'briefcase-business',
        'external' => true,
    ],
    [
        'title' => 'Studienfördervereinskasse',
        'desc' => 'Kasse des Studienfördervereins',
        'url' => 'https://stfv-kasse.kstv-burggraf.de',
        'image' => 'aktivenkasse.png',
        'icon' => 'briefcase-business',
        'external' => true,
    ],
    [
        'title' => 'Webmailer Funktionsadressen',
        'desc' => 'OVH-Cloud Webmailer der Funktions-Mailadressen',
        'url' => 'https://www.ovhcloud.com/de/mail/',
        'image' => 'ovh.png',
        'icon' => 'mail',
        'external' => true,
    ],
    [
        'title' => 'Burggraf Passwortmanager',
        'desc' => 'Vaultwarden Burggraf Passwortmanager',
        'url' => 'https://vaultwarden.kstv-burggraf.de',
        'image' => 'vaultwarden.png',
        'icon' => 'key-round',
        'external' => true,
    ],
    [
        'title' => 'PhpMyAdmin',
        'desc' => 'Datenbankzugriff (Administration)',
        'url' => 'https://db.kstv-burggraf.de',
        'image' => 'phpmyadmin.png',
        'icon' => 'file-spreadsheet',
        'external' => true,
    ],
    [
        'title' => 'Kartellverband (extern)',
        'desc' => 'Kartellverband katholischer deutscher Studentenvereine',
        'url' => 'https://www.kartellverband.de/login.html',
        'image' => 'kartellverband.png',
        'icon' => 'external-link',
        'external' => true,
    ],
];

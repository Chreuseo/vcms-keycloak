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

use vcms\LibFilesystem;
use vcms\LibIcon;
use vcms\LibModuleHandler;
use vcms\LibString;

if (!defined('VCMS')) {
    exit();
}

$moduleDirectory = LibModuleHandler::getModuleDirectory();

if ($moduleDirectory === null) {
    throw new RuntimeException('Das Modulverzeichnis für die Dienste-Seite konnte nicht ermittelt werden.');
}

$assetDirectory = LibFilesystem::getAbsolutePath($moduleDirectory . '/custom');
$assetUrl = $moduleDirectory . '/custom';

/** @var list<array{title: string, desc: string, url: string, image?: string, icon: string, external: bool, linkToImage?: bool}> $services */
$services = require $assetDirectory . '/services.php';

echo '<h1>Meine Dienste</h1>';
echo '<p>Schnellzugriff auf häufig genutzte Dienste.</p>';
echo '<div class="grid grid-cols-12 gap-6">';

foreach ($services as $service) {
    $image = $service['image'] ?? '';
    $hasImage = $image !== '' && basename($image) === $image && is_file($assetDirectory . '/' . $image);
    $imageUrl = $hasImage ? $assetUrl . '/' . rawurlencode($image) : '';
    $url = !empty($service['linkToImage']) && $hasImage ? $imageUrl : $service['url'];
    $target = $service['external'] ? ' target="_blank" rel="noopener noreferrer"' : '';

    echo '<div class="col-span-12 sm:col-span-4">';
    echo '<a class="ui-card h-80 text-body no-underline hover:shadow-sm" href="' . LibString::protectXSS($url) . '"' . $target . '>';
    echo '<div class="ui-card-body items-center text-center">';

    echo '<div class="flex h-32 w-full shrink-0 items-center justify-center">';
    if ($hasImage) {
        echo '<img class="max-h-24 max-w-24 object-contain" src="' . LibString::protectXSS($imageUrl) . '" alt="" />';
    } else {
        echo LibIcon::get($service['icon'], 'size-16');
    }
    echo '</div>';

    echo '<span class="font-semibold">' . LibString::protectXSS($service['title']) . '</span>';
    echo '<span class="text-muted">' . LibString::protectXSS($service['desc']) . '</span>';
    echo '</div>';
    echo '</a>';
    echo '</div>';
}

echo '</div>';

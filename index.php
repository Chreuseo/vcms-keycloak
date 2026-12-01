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

use vcms\LibAuth;
use vcms\LibCronjobs;
use vcms\LibGlobal;
use vcms\LibKeycloak;
use vcms\LibMessages;
use vcms\LibModuleHandler;
use vcms\LibRepositoryClient;
use vcms\LibRequest;
use vcms\LibSecurityManager;
use vcms\LibSystemConfig;
use vcms\LibValue;

if (is_file('installer.php')) {
    die('Um das VCMS zu nutzen, muss nach der Installation die Datei installer.php entfernt werden.');
}

require_once('custom/systemconfig.php');
require_once('vendor/vcms/initialize.php');

LibRepositoryClient::runUpdatesAfterEngineChange();

LibCronjobs::executeDueJobs();

// Login link, confirmed with a POST, so that mail scanners that open links do not use it up
if (isset($_POST['intranet_login_token'])) {
    if (LibAuth::loginWithToken($_POST['intranet_login_token'])) {
        LibAuth::storeInSession();
    }
}

// Keycloak uses the authorization-code flow with PKCE; tokens are never accepted from a URL.
$redirectUri = LibGlobal::getSiteUrl() . '/index.php?pid=login';

if (LibKeycloak::isEnabled() && isset($_GET['kc_start'])) {
    $authorizationUrl = LibKeycloak::getAuthorizationUrl($redirectUri);

    if ($authorizationUrl !== null) {
        header('Location: ' . $authorizationUrl, true, 302);
        exit;
    }
}

if (LibKeycloak::isEnabled() && (isset($_GET['code']) || isset($_GET['error']))) {
    LibAuth::startSession();
    $state = LibValue::string($_GET['state'] ?? '');
    $expectedState = LibValue::string($_SESSION['keycloak_oauth_state'] ?? '');
    unset($_SESSION['keycloak_oauth_state']);

    if (isset($_GET['error']) || $state === '' || $expectedState === '' || !hash_equals($expectedState, $state)) {
        unset($_SESSION['keycloak_pkce_verifier']);
        unset($_SESSION['keycloak_oidc_nonce']);
        LibMessages::addError('Die Anmeldung über Keycloak ist fehlgeschlagen. Bitte versuche es erneut.');
    } elseif (LibKeycloak::loginWithAuthorizationCode($_GET['code'], $redirectUri)) {
        LibAuth::storeInSession();
        header('Location: index.php?pid=intranet_home', true, 303);
        exit;
    }
}

if (!isset($_GET['pid']) || $_GET['pid'] == '') {
    $defaultHomeExists = LibModuleHandler::pageExists(LibSystemConfig::get()->defaultHome);

    if ($defaultHomeExists) {
        LibRequest::setPid(LibSystemConfig::get()->defaultHome);
    } else {
        LibRequest::setPid('login');
    }
} else {
    LibRequest::setPid($_GET['pid']);
}

if (LibKeycloak::isEnabled() && LibRequest::getPid() === 'login'
        && !isset($_GET['kc_skip']) && !isset($_GET['code']) && !isset($_GET['error'])) {
    $authorizationUrl = LibKeycloak::getAuthorizationUrl($redirectUri);

    if ($authorizationUrl !== null) {
        header('Location: ' . $authorizationUrl, true, 302);
        exit;
    }
}

if (!LibModuleHandler::pageExists(LibRequest::getPid())) {
    http_response_code(404);
    die('HTTP-Fehler 404: Seite nicht gefunden.');
} elseif (!LibSecurityManager::hasAccess(LibModuleHandler::getPage(LibRequest::getPid()))) {
    http_response_code(403);
}

LibRequest::setPage(LibModuleHandler::getPage(LibRequest::getPid()));
LibRequest::setModule(LibModuleHandler::getModuleByPageid(LibRequest::getPid()));

require_once('vendor/vcms/layout/header.php');

if (is_object(LibRequest::getPage()) && LibSecurityManager::hasAccess(LibRequest::getPage())) {
    if (is_file(LibRequest::getPage()->getPath())) {
        require_once(LibRequest::getPage()->getPath());
    }
} else {
    echo '<h1>Zugriffsfehler</h1>';
    echo LibMessages::getErrorBoxText();
    echo LibMessages::getNotificationBoxText();
    echo '<p>Für diese Seite ist eine <a href="index.php?pid=login">Anmeldung im Intranet</a> nötig.</p>';
}

require_once('vendor/vcms/layout/footer.php');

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

namespace vcms;

use PDO;

final class LibKeycloak
{
    public static function isEnabled(): bool
    {
        return LibSystemConfig::get()->keycloakEnabled;
    }

    public static function getAuthorizationUrl(string $redirectUri): ?string
    {
        $issuer = self::getIssuer();
        $clientId = self::getClientId();

        if ($issuer === '' || $clientId === '') {
            LibMessages::addError('Keycloak ist aktiviert, aber Issuer oder Client-ID sind nicht konfiguriert.');
            return null;
        }

        LibAuth::startSession();
        $verifier = bin2hex(random_bytes(32));
        $state = bin2hex(random_bytes(32));
        $nonce = bin2hex(random_bytes(32));
        $_SESSION['keycloak_pkce_verifier'] = $verifier;
        $_SESSION['keycloak_oauth_state'] = $state;
        $_SESSION['keycloak_oidc_nonce'] = $nonce;

        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        return rtrim($issuer, '/') . '/protocol/openid-connect/auth?' . http_build_query([
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'scope' => 'openid email profile',
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
            'nonce' => $nonce,
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public static function loginWithAuthorizationCode(mixed $code, string $redirectUri): bool
    {
        LibAuth::startSession();
        $code = LibValue::string($code);
        $issuer = self::getIssuer();
        $clientId = self::getClientId();
        $verifier = LibValue::string($_SESSION['keycloak_pkce_verifier'] ?? '');
        $nonce = LibValue::string($_SESSION['keycloak_oidc_nonce'] ?? '');
        unset($_SESSION['keycloak_pkce_verifier']);
        unset($_SESSION['keycloak_oidc_nonce']);

        if ($code === '' || $issuer === '' || $clientId === '' || $verifier === '' || $nonce === '') {
            LibMessages::addError('Die Keycloak-Anmeldung ist ungültig oder abgelaufen. Bitte versuche es erneut.');
            return false;
        }

        if (!function_exists('curl_init')) {
            LibMessages::addError('Die Keycloak-Anmeldung ist auf diesem Server nicht verfügbar.');
            return false;
        }

        $fields = [
            'grant_type' => 'authorization_code',
            'client_id' => $clientId,
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $verifier,
        ];
        $headers = [
            'Accept: application/json',
            'Content-Type: application/x-www-form-urlencoded',
        ];
        $config = LibSystemConfig::get();

        if ($config->keycloakClientSecret !== '') {
            if ($config->keycloakClientAuthMethod === 'basic') {
                $headers[] = 'Authorization: Basic ' . base64_encode($clientId . ':' . $config->keycloakClientSecret);
            } else {
                $fields['client_secret'] = $config->keycloakClientSecret;
            }
        }

        $handle = curl_init(rtrim($issuer, '/') . '/protocol/openid-connect/token');

        if ($handle === false) {
            LibMessages::addError('Die Verbindung zu Keycloak konnte nicht hergestellt werden.');
            return false;
        }

        curl_setopt($handle, CURLOPT_POST, true);
        curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($fields, '', '&', PHP_QUERY_RFC3986));
        curl_setopt($handle, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($handle, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($handle, CURLOPT_TIMEOUT, 15);
        $response = curl_exec($handle);
        $status = curl_getinfo($handle, CURLINFO_HTTP_CODE);
        curl_close($handle);

        if (!is_string($response) || $status !== 200) {
            LibMessages::addError('Die Anmeldung bei Keycloak ist fehlgeschlagen. Bitte prüfe die Client-Konfiguration.');
            return false;
        }

        $tokens = json_decode($response, true);

        if (!is_array($tokens) || !is_string($tokens['id_token'] ?? null)) {
            LibMessages::addError('Keycloak hat kein gültiges Identitätstoken zurückgegeben.');
            return false;
        }

        $claims = self::verifyIdentityToken($tokens['id_token'], $issuer, $clientId, $nonce);

        if ($claims === null) {
            LibMessages::addError('Das Identitätstoken von Keycloak ist ungültig oder abgelaufen.');
            return false;
        }

        $personId = self::loadOrCreatePerson($claims);

        if ($personId === null) {
            return false;
        }

        if (!LibAuth::loginVerifiedPerson($personId, 1)) {
            LibMessages::addError('Für dieses Keycloak-Konto ist kein Intranet-Zugang eingerichtet.');
            return false;
        }

        return true;
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function verifyIdentityToken(string $token, string $issuer, string $clientId, string $nonce): ?array
    {
        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            return null;
        }

        $header = json_decode(self::base64UrlDecode($parts[0]), true);
        $claims = json_decode(self::base64UrlDecode($parts[1]), true);
        $signature = self::base64UrlDecode($parts[2]);

        if (!is_array($header) || !is_array($claims) || $signature === ''
                || ($header['alg'] ?? null) !== 'RS256' || !is_string($header['kid'] ?? null)) {
            return null;
        }

        $key = self::getSigningKey($issuer, $header['kid']);

        if ($key === null || openssl_verify($parts[0] . '.' . $parts[1], $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }

        $audiences = $claims['aud'] ?? [];
        $audiences = is_array($audiences) ? $audiences : [$audiences];
        $allowedAudiences = LibSystemConfig::get()->keycloakAllowedAudiences;
        $allowedAudiences = $allowedAudiences !== [] ? $allowedAudiences : [$clientId];
        $expires = LibValue::number($claims['exp'] ?? null);
        $notBefore = LibValue::number($claims['nbf'] ?? 0);

        if (($claims['iss'] ?? null) !== $issuer || array_intersect($audiences, $allowedAudiences) === []
                || $expires <= time() || $notBefore > time() + 30
                || !is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])
                || !is_string($claims['sub'] ?? null) || $claims['sub'] === ''
                || !is_string($claims['email'] ?? null) || !LibString::isValidEmail($claims['email'])
                || ($claims['email_verified'] ?? false) !== true) {
            return null;
        }

        return $claims;
    }

    private static function getSigningKey(string $issuer, string $keyId): ?string
    {
        $handle = curl_init(rtrim($issuer, '/') . '/protocol/openid-connect/certs');

        if ($handle === false) {
            return null;
        }

        curl_setopt($handle, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($handle, CURLOPT_HTTPHEADER, ['Accept: application/json']);
        curl_setopt($handle, CURLOPT_TIMEOUT, 10);
        $response = curl_exec($handle);
        $status = curl_getinfo($handle, CURLINFO_HTTP_CODE);
        curl_close($handle);

        if (!is_string($response) || $status !== 200) {
            return null;
        }

        $jwks = json_decode($response, true);

        if (!is_array($jwks) || !is_array($jwks['keys'] ?? null)) {
            return null;
        }

        foreach ($jwks['keys'] as $jwk) {
            if (is_array($jwk) && ($jwk['kid'] ?? null) === $keyId
                    && ($jwk['use'] ?? 'sig') === 'sig'
                    && is_array($jwk['x5c'] ?? null) && is_string($jwk['x5c'][0] ?? null)) {
                return "-----BEGIN CERTIFICATE-----\n"
                    . chunk_split($jwk['x5c'][0], 64, "\n")
                    . "-----END CERTIFICATE-----";
            }
        }

        return null;
    }

    /** @param array<string, mixed> $claims */
    private static function loadOrCreatePerson(array $claims): ?int
    {
        $subject = LibValue::string($claims['sub'] ?? '');
        $email = strtolower(LibValue::string($claims['email'] ?? ''));
        $stmt = LibDb::prepare('SELECT id FROM base_person WHERE keycloak_id = :keycloak_id');
        $stmt->bindValue(':keycloak_id', $subject);
        $stmt->execute();
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if (is_array($row) && LibString::isDigits($row['id'])) {
            return (int) $row['id'];
        }

        $stmt = LibDb::prepare('SELECT id, keycloak_id FROM base_person WHERE email = :email');
        $stmt->bindValue(':email', $email);
        $stmt->execute();
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if (is_array($row) && LibString::isDigits($row['id'])) {
            if (LibValue::string($row['keycloak_id']) !== '') {
                LibMessages::addError('Die E-Mail-Adresse ist bereits einem anderen Keycloak-Konto zugeordnet.');
                return null;
            }

            $stmt = LibDb::prepare('UPDATE base_person SET keycloak_id = :keycloak_id WHERE id = :id');
            $stmt->bindValue(':keycloak_id', $subject);
            $stmt->bindValue(':id', $row['id'], PDO::PARAM_INT);
            $stmt->execute();

            return (int) $row['id'];
        }

        $group = LibSystemConfig::get()->keycloakDefaultGroup;
        $stmt = LibDb::prepare('SELECT bezeichnung FROM base_gruppe WHERE bezeichnung = :gruppe');
        $stmt->bindValue(':gruppe', $group);
        $stmt->execute();

        if ($stmt->fetch(PDO::FETCH_ASSOC) === false) {
            LibMessages::addError('Die konfigurierte Keycloak-Standardgruppe ist nicht vorhanden.');
            return null;
        }

        $stmt = LibDb::prepare('INSERT INTO base_person (vorname, gruppe, name, email, keycloak_id) VALUES (:vorname, :gruppe, :name, :email, :keycloak_id)');
        $stmt->bindValue(':vorname', LibValue::string($claims['given_name'] ?? ''));
        $stmt->bindValue(':gruppe', $group);
        $stmt->bindValue(':name', LibValue::string($claims['family_name'] ?? $claims['name'] ?? ''));
        $stmt->bindValue(':email', $email);
        $stmt->bindValue(':keycloak_id', $subject);
        $stmt->execute();

        return (int) LibDb::lastInsertId();
    }

    private static function base64UrlDecode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        return $decoded === false ? '' : $decoded;
    }

    private static function getIssuer(): string
    {
        return LibValue::string(LibSystemConfig::get()->keycloakAllowedIssuers[0] ?? '');
    }

    private static function getClientId(): string
    {
        $config = LibSystemConfig::get();
        return $config->keycloakClientId !== ''
            ? $config->keycloakClientId
            : LibValue::string($config->keycloakAllowedAudiences[0] ?? '');
    }
}

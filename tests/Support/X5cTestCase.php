<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc\Tests\Support;

use OpenSSLAsymmetricKey;
use OpenSSLCertificate;

use function K2gl\PHPUnitFluentAssertions\fact;

abstract class X5cTestCase extends SdJwtVcTestCase
{
    /** @var array{root: array, leaf: array}|null */
    private static ?array $pki = null;

    /** @return array{root: array, leaf: array} */
    protected static function pki(): array
    {
        if (self::$pki === null) {
            $root = self::makeCertificate('Test CA');
            self::$pki = ['root' => $root, 'leaf' => self::makeCertificate('https://issuer.example', $root, 'leaf')];
        }

        return self::$pki;
    }

    /** @return array{key: OpenSSLAsymmetricKey, cert: OpenSSLCertificate, pem: string, base64: string, keyPem: string} */
    protected static function makeCertificate(
        string $commonName,
        ?array $issuer = null,
        string $extensions = 'ca',
        ?OpenSSLAsymmetricKey $key = null,
    ): array {
        $key ??= openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        fact($key)->notFalse();
        $options = ['config' => __DIR__ . '/../fixtures/x5c.cnf', 'digest_alg' => 'sha256'];
        $csr = openssl_csr_new(['commonName' => $commonName], $key, $options);
        fact($csr)->notFalse();
        $certificate = openssl_csr_sign(
            csr: $csr,
            ca_certificate: $issuer['cert'] ?? null,
            private_key: $issuer['key'] ?? $key,
            days: 365,
            options: $options + ['x509_extensions' => $extensions],
            serial: random_int(1, PHP_INT_MAX),
        );
        fact($certificate)->notFalse();
        fact(openssl_x509_export($certificate, $pem))->true();
        fact(openssl_pkey_export($key, $keyPem))->true();
        fact(preg_match('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $pem, $matches))->is(1);

        return [
            'key' => $key,
            'cert' => $certificate,
            'pem' => $pem,
            'base64' => preg_replace('/\s+/', '', $matches[1]),
            'keyPem' => $keyPem,
        ];
    }

    protected static function header(array ...$chain): array
    {
        return ['x5c' => array_column($chain, 'base64')];
    }
}

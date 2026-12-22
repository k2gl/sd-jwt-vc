<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc\Internal;

use K2gl\SdJwtVc\Exception\IssuerKeyResolutionFailed;
use OpenSSLCertificate;

/**
 * X.509 path validation using only locally configured trust anchors.
 *
 * @internal
 *
 * @phpstan-type Certificate array{cert: OpenSSLCertificate, der: string}
 */
final class X509Path
{
    // X509_CERT_AUX with a positive anyExtendedKeyUsage trust attribute.
    private const TRUST_ANY_PURPOSE = "\x30\x08\x30\x06\x06\x04\x55\x1d\x25\x00";

    /** @var list<Certificate> */
    private readonly array $anchors;

    /** @param list<string> $trustedCertificates */
    public function __construct(array $trustedCertificates, private readonly ?int $clock)
    {
        if ($trustedCertificates === []) {
            throw new IssuerKeyResolutionFailed('At least one trust anchor certificate is required.');
        }

        $this->anchors = array_map(self::fromPem(...), $trustedCertificates);
    }

    /** @param non-empty-list<Certificate> $chain */
    public function validate(array $chain): void
    {
        $now = $this->clock ?? time();

        foreach ($chain as $index => $entry) {
            if (! self::validAt($entry['cert'], $now)) {
                throw new IssuerKeyResolutionFailed('A certificate in the "x5c" chain is expired or not yet valid.');
            }

            if (isset($chain[$index + 1])) {
                $key = openssl_pkey_get_public($chain[$index + 1]['cert']);

                if ($key === false || openssl_x509_verify($entry['cert'], $key) !== 1) {
                    throw new IssuerKeyResolutionFailed('The "x5c" chain does not verify in the supplied order.');
                }
            }
        }

        self::checkLeaf($chain[0]['cert']);

        $trusted = '';

        foreach ($this->anchors as $anchor) {
            if (self::validAt($anchor['cert'], $now)) {
                // A locally pinned end-entity certificate is already the trust
                // anchor. PHP's OpenSSL binding cannot set PARTIAL_CHAIN for it.
                if (hash_equals($anchor['der'], $chain[0]['der'])) {
                    if (! self::validAt($anchor['cert'], time())) {
                        throw new IssuerKeyResolutionFailed('The pinned end-entity certificate is expired or not yet valid.');
                    }

                    return;
                }

                // OpenSSL's X509_CERT_AUX trust sequence contains anyExtendedKeyUsage
                // (2.5.29.37.0). This marks even non-self-signed configured certificates
                // as explicit local trust anchors, without changing the certificate DER.
                $trusted .= self::pem($anchor['der'] . self::TRUST_ANY_PURPOSE, 'TRUSTED CERTIFICATE');
            }
        }

        if ($trusted === '') {
            throw new IssuerKeyResolutionFailed('No configured trust anchor is valid at the verification time.');
        }

        $untrusted = '';

        foreach (array_slice($chain, 1) as $entry) {
            $untrusted .= self::pem($entry['der']);
        }

        self::checkPath($chain[0]['cert'], $trusted, $untrusted);
    }

    private static function checkPath(OpenSSLCertificate $leaf, string $trusted, string $untrusted): void
    {
        $directory = sys_get_temp_dir() . '/k2gl-x5c-' . bin2hex(random_bytes(16));

        if (! @mkdir($directory, 0700)) {
            throw new IssuerKeyResolutionFailed('Unable to create the temporary certificate store.');
        }

        $anchors = $directory . '/anchors.pem';
        $chain = $directory . '/chain.pem';
        $empty = $directory . '/empty';

        try {
            // PHP loads default CA files/directories for either missing lookup type.
            // Supplying both a private CA file and an empty CA directory isolates trust.
            if (! @mkdir($empty, 0700)
                || @file_put_contents($anchors, $trusted) !== strlen($trusted)
                || ($untrusted !== '' && @file_put_contents($chain, $untrusted) !== strlen($untrusted))) {
                throw new IssuerKeyResolutionFailed('Unable to write the temporary certificate store.');
            }

            if (@openssl_x509_checkpurpose(
                certificate: $leaf,
                purpose: X509_PURPOSE_ANY,
                ca_info: [$anchors, $empty],
                untrusted_certificates_file: $untrusted !== '' ? $chain : null,
            ) !== true) {
                throw new IssuerKeyResolutionFailed('The "x5c" certificate path does not validate against a configured trust anchor.');
            }
        } finally {
            @unlink($anchors);
            @unlink($chain);
            @rmdir($empty);
            @rmdir($directory);
        }
    }

    private static function validAt(OpenSSLCertificate $certificate, int $time): bool
    {
        $parsed = openssl_x509_parse($certificate);

        return $parsed !== false
            && is_int($parsed['validFrom_time_t'] ?? null)
            && is_int($parsed['validTo_time_t'] ?? null)
            && $time >= $parsed['validFrom_time_t']
            && $time <= $parsed['validTo_time_t'];
    }

    private static function checkLeaf(OpenSSLCertificate $certificate): void
    {
        $parsed = openssl_x509_parse($certificate);
        $extensions = $parsed === false ? [] : ($parsed['extensions'] ?? []);
        $constraints = $extensions['basicConstraints'] ?? '';
        $usage = $extensions['keyUsage'] ?? null;

        if (is_string($constraints) && str_contains($constraints, 'CA:TRUE')) {
            throw new IssuerKeyResolutionFailed('The end-entity certificate must not be a CA certificate.');
        }

        if ($usage !== null && (! is_string($usage) || ! in_array('Digital Signature', array_map(trim(...), explode(',', $usage)), true))) {
            throw new IssuerKeyResolutionFailed('The end-entity certificate does not permit digital signatures.');
        }
    }

    /** @return Certificate */
    public static function fromPem(string $pem): array
    {
        if (preg_match('/\A\s*-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----\s*\z/s', $pem, $matches) !== 1) {
            throw new IssuerKeyResolutionFailed('Expected a PEM certificate.');
        }

        $der = base64_decode(preg_replace('/\s+/', '', $matches[1]) ?? '', true);

        if ($der === false) {
            throw new IssuerKeyResolutionFailed('Expected a PEM certificate.');
        }

        return self::fromDer($der);
    }

    /** @return Certificate */
    public static function fromDer(string $der): array
    {
        $pem = self::pem($der);
        $certificate = @openssl_x509_read($pem);

        // Require one complete certificate. OpenSSL can parse a DER prefix and
        // discard additional bytes, which must not change the certificate identity.
        if ($certificate === false || ! openssl_x509_export($certificate, $canonical) || $canonical !== $pem) {
            throw new IssuerKeyResolutionFailed('Unable to parse a complete X.509 certificate.');
        }

        return ['cert' => $certificate, 'der' => $der];
    }

    private static function pem(string $der, string $label = 'CERTIFICATE'): string
    {
        return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
    }
}

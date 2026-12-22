<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc;

use K2gl\Dsse\PublicKey;
use K2gl\SdJwtVc\Exception\IssuerKeyResolutionFailed;
use K2gl\SdJwtVc\Internal\X509Path;
use stdClass;
use Throwable;

/**
 * Inline X.509 key discovery (draft-ietf-oauth-sd-jwt-vc Section 2.5).
 * The end-entity certificate identifies the issuer. An accompanying iss claim
 * must be bound to that certificate by the relying party's configuration.
 */
final class X5cIssuerKeys implements IssuerKeyResolver
{
    private readonly X509Path $path;

    /** @var array<string, list<string>> Exact issuer names and certificate SHA-256 fingerprints. */
    private readonly array $issuerCertificates;

    /**
     * @param list<string> $trustedCertificates Trust anchors as PEM certificates.
     * @param ?int $clock Additional validity check at this Unix time. OpenSSL also checks current time.
     * @param array<string, list<string>> $issuerCertificates Permitted end-entity PEM certificates by exact iss value.
     *     When configured, a certificate-only credential must also match one of these certificates.
     */
    public function __construct(array $trustedCertificates, ?int $clock = null, array $issuerCertificates = [])
    {
        if (! extension_loaded('openssl')) {
            throw new IssuerKeyResolutionFailed('The OpenSSL extension is required for x5c verification.');
        }

        $this->path = new X509Path($trustedCertificates, $clock);
        $this->issuerCertificates = self::certificateBindings($issuerCertificates);
    }

    /**
     * @param array<array-key, mixed> $issuerCertificates
     * @return array<string, list<string>>
     */
    private static function certificateBindings(array $issuerCertificates): array
    {
        $bindings = [];

        foreach ($issuerCertificates as $issuer => $certificates) {
            if (! is_string($issuer) || $issuer === '' || ! is_array($certificates) || $certificates === [] || ! array_is_list($certificates)) {
                throw new IssuerKeyResolutionFailed('Issuer certificate bindings require an issuer and a non-empty list of PEM certificates.');
            }

            foreach ($certificates as $pem) {
                if (! is_string($pem)) {
                    throw new IssuerKeyResolutionFailed('Issuer certificate bindings must contain PEM certificates.');
                }

                $bindings[$issuer][] = hash('sha256', X509Path::fromPem($pem)['der']);
            }
        }

        return $bindings;
    }

    public function resolve(?string $issuer, stdClass $header): X5cIssuerKey
    {
        $x5c = $header->x5c ?? null;

        if (! is_array($x5c) || ! array_is_list($x5c) || $x5c === []) {
            throw new IssuerKeyResolutionFailed('The JOSE header has no valid "x5c" certificate chain.');
        }

        $chain = [];

        foreach ($x5c as $encoded) {
            if (! is_string($encoded)) {
                throw new IssuerKeyResolutionFailed('Malformed "x5c" header: expected base64 DER strings.');
            }

            $der = base64_decode($encoded, true);

            if ($der === false || base64_encode($der) !== $encoded) {
                throw new IssuerKeyResolutionFailed('Malformed "x5c" header: invalid base64.');
            }

            $chain[] = X509Path::fromDer($der);
        }

        $this->path->validate($chain);
        $leaf = $chain[0];
        $this->checkIssuerBinding($issuer, hash('sha256', $leaf['der']));

        $key = openssl_pkey_get_public($leaf['cert']);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($details === false || ! is_string($details['key'] ?? null)) {
            throw new IssuerKeyResolutionFailed('Unable to export the end-entity public key.');
        }

        try {
            return new X5cIssuerKey(PublicKey::fromPem($details['key']), $leaf['cert']);
        } catch (Throwable $e) {
            throw new IssuerKeyResolutionFailed('Unsupported end-entity key: ' . $e->getMessage(), previous: $e);
        }
    }

    private function checkIssuerBinding(?string $issuer, string $fingerprint): void
    {
        if ($issuer !== null) {
            if (! in_array($fingerprint, $this->issuerCertificates[$issuer] ?? [], true)) {
                throw new IssuerKeyResolutionFailed('The "iss" claim is not bound to the end-entity certificate.');
            }

            return;
        }

        if ($this->issuerCertificates !== [] && ! in_array($fingerprint, array_merge(...array_values($this->issuerCertificates)), true)) {
            throw new IssuerKeyResolutionFailed('The end-entity certificate is not permitted by the issuer certificate bindings.');
        }
    }
}

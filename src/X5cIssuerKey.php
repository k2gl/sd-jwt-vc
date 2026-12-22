<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc;

use K2gl\Dsse\Verifier;
use OpenSSLCertificate;

/** A verification key and its end-entity certificate resolved by X5cIssuerKeys. */
final class X5cIssuerKey implements Verifier
{
    /** @internal */
    public function __construct(
        private readonly Verifier $key,
        private readonly OpenSSLCertificate $certificate,
    ) {}

    public function certificate(): OpenSSLCertificate
    {
        return $this->certificate;
    }

    public function verify(string $message, string $signature): bool
    {
        return $this->key->verify($message, $signature);
    }
}

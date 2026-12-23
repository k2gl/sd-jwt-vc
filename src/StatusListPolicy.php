<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc;

use Closure;
use K2gl\SdJwtVc\Exception\CredentialStatusRejected;
use K2gl\TokenStatusList\Exception\TokenStatusListException;
use K2gl\TokenStatusList\StatusListResolver;
use K2gl\TokenStatusList\StatusReference;

/**
 * Requires a VALID Token Status List status after credential verification.
 *
 * Install k2gl/token-status-list ^2.0 to use this policy (^2.1 for cache-only checks). Configure the
 * authorized list URLs and signing keys for each trusted credential issuer.
 * For certificate-based identities, use a callback selecting the resolver
 * from the verified end-entity certificate.
 */
final class StatusListPolicy
{
    /**
     * @param array<string, StatusListResolver>|(Closure(VerifiedSdJwtVc): ?StatusListResolver) $resolvers
     */
    public function __construct(
        private readonly array|Closure $resolvers,
        private readonly bool $cacheOnly = false,
    ) {}

    public function assertValid(VerifiedSdJwtVc $credential): void
    {
        $status = $credential->status();

        if ($status === null) {
            throw new CredentialStatusRejected('The credential has no status object.');
        }

        $issuer = $credential->issuer();
        $resolver = $this->resolvers instanceof Closure
            ? ($this->resolvers)($credential)
            : ($issuer === null ? null : ($this->resolvers[$issuer] ?? null));

        if ($resolver === null) {
            throw new CredentialStatusRejected('No authorized status list resolver for the credential issuer.');
        }

        try {
            $reference = StatusReference::fromClaim($status);
            $result = $this->cacheOnly ? $resolver->checkCached($reference) : $resolver->check($reference);
        } catch (TokenStatusListException $e) {
            throw new CredentialStatusRejected('The credential status could not be verified: ' . $e->getMessage(), previous: $e);
        }

        if (! $result->isValid()) {
            throw new CredentialStatusRejected(sprintf('The credential status is %s.', $result->name() ?? $result->value));
        }
    }
}

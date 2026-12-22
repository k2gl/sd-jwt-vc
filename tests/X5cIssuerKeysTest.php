<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc\Tests;

use K2gl\Dsse\PublicKey;
use K2gl\SdJwt\Jws\JwsSigner;
use K2gl\SdJwt\KeyBinding;
use K2gl\SdJwt\Sd;
use K2gl\SdJwt\SdJwtIssuer;
use K2gl\SdJwtVc\Exception\InvalidSdJwtVcException;
use K2gl\SdJwtVc\Exception\IssuerKeyResolutionFailed;
use K2gl\SdJwtVc\SdJwtVcIssuer;
use K2gl\SdJwtVc\SdJwtVcVerifier;
use K2gl\SdJwtVc\Tests\Support\X5cTestCase;
use K2gl\SdJwtVc\VerifiedSdJwtVc;
use K2gl\SdJwtVc\X5cIssuerKey;
use K2gl\SdJwtVc\X5cIssuerKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;

use function K2gl\PHPUnitFluentAssertions\fact;

#[CoversClass(X5cIssuerKeys::class)]
#[CoversClass(X5cIssuerKey::class)]
#[CoversClass(VerifiedSdJwtVc::class)]
final class X5cIssuerKeysTest extends X5cTestCase
{
    private const ISSUER = 'https://issuer.example';

    public function testResolvesTheLeafKeyFromATrustedChain(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);
        $header = self::header($pki['leaf'], $pki['root']);
        $issuer = new SdJwtVcIssuer(JwsSigner::es256FromPem($pki['leaf']['keyPem']));
        $credential = $issuer->issue(['vct' => 'urn:example:t', 'given_name' => Sd::hide('John')], $header);

        // act
        $verified = (new SdJwtVcVerifier)->verify($credential, $resolver);

        // assert
        fact($verified->vct())->is('urn:example:t');
        fact($verified->issuer())->null();
        fact(openssl_x509_fingerprint($verified->issuerCertificate()))->is(openssl_x509_fingerprint($pki['leaf']['cert']));
    }

    public function testVerifiesAnIssuerBoundToItsCertificate(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys(
            trustedCertificates: [$pki['root']['pem']],
            issuerCertificates: [self::ISSUER => [$pki['leaf']['pem']]],
        );
        $issuer = new SdJwtVcIssuer(JwsSigner::es256FromPem($pki['leaf']['keyPem']));
        $credential = $issuer->issue(['vct' => 'urn:example:t', 'iss' => self::ISSUER], self::header($pki['leaf']));

        // act
        $verified = (new SdJwtVcVerifier)->verifyPresentation(
            presentation: $credential,
            issuerKeys: $resolver,
            keyBinding: KeyBinding::notRequired(),
        );

        // assert
        fact($verified->issuer())->is(self::ISSUER);
        fact(openssl_x509_fingerprint($verified->issuerCertificate()))->is(openssl_x509_fingerprint($pki['leaf']['cert']));
    }

    public function testRejectsAnUnboundIssuerClaim(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);
        $credential = (new SdJwtVcIssuer(JwsSigner::es256FromPem($pki['leaf']['keyPem'])))
            ->issue(['vct' => 'urn:example:t', 'iss' => self::ISSUER], self::header($pki['leaf']));

        // act + assert
        fact(static fn () => (new SdJwtVcVerifier)->verify($credential, $resolver))
            ->throws(IssuerKeyResolutionFailed::class, 'not bound');
    }

    public function testRejectsAnotherCertificateUnderTheSameTrustAnchor(): void
    {
        // arrange
        $pki = self::pki();
        $otherLeaf = self::makeCertificate('Other issuer', $pki['root'], 'leaf');
        $resolver = new X5cIssuerKeys(
            trustedCertificates: [$pki['root']['pem']],
            issuerCertificates: [self::ISSUER => [$pki['leaf']['pem']]],
        );

        // act + assert
        fact(static fn () => $resolver->resolve(self::ISSUER, (object) self::header($otherLeaf)))
            ->throws(IssuerKeyResolutionFailed::class, 'not bound');
        fact(static fn () => $resolver->resolve(null, (object) self::header($otherLeaf)))
            ->throws(IssuerKeyResolutionFailed::class, 'not permitted');
    }

    public function testRejectsAReissuedCertificateWithTheSamePublicKey(): void
    {
        // arrange
        $pki = self::pki();
        $reissued = self::makeCertificate(
            commonName: self::ISSUER,
            issuer: $pki['root'],
            extensions: 'leaf',
            key: $pki['leaf']['key'],
        );
        $resolver = new X5cIssuerKeys(
            trustedCertificates: [$pki['root']['pem']],
            issuerCertificates: [self::ISSUER => [$pki['leaf']['pem']]],
        );

        // act + assert
        fact(static fn () => $resolver->resolve(self::ISSUER, (object) self::header($reissued)))
            ->throws(IssuerKeyResolutionFailed::class, 'not bound');
    }

    public function testDoesNotExposeAnUnvalidatedCertificateWithAPinnedKey(): void
    {
        // arrange
        $pki = self::pki();
        $key = PublicKey::fromPem(openssl_pkey_get_details($pki['leaf']['key'])['key']);
        $credential = (new SdJwtVcIssuer(JwsSigner::es256FromPem($pki['leaf']['keyPem'])))
            ->issue(['vct' => 'urn:example:t'], ['x5c' => ['invalid']]);

        // act
        $verified = (new SdJwtVcVerifier)->verify($credential, $key);

        // assert
        fact($verified->issuerCertificate())->null();
    }

    #[DataProvider('malformedIssuers')]
    public function testRejectsAMalformedIssuerClaim(mixed $iss): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);
        $credential = (new SdJwtIssuer(JwsSigner::es256FromPem($pki['leaf']['keyPem'])))
            ->issue(['vct' => 'urn:example:t', 'iss' => $iss], ['typ' => 'dc+sd-jwt'] + self::header($pki['leaf']));

        // act + assert
        fact(static fn () => (new SdJwtVcVerifier)->verify($credential, $resolver))
            ->throws(InvalidSdJwtVcException::class, 'iss');
    }

    public static function malformedIssuers(): array
    {
        return ['null' => [null], 'number' => [123], 'empty' => [''], 'object' => [(object) ['name' => self::ISSUER]]];
    }
}

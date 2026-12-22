<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc\Tests;

use K2gl\SdJwtVc\Exception\IssuerKeyResolutionFailed;
use K2gl\SdJwtVc\Tests\Support\X5cTestCase;
use K2gl\SdJwtVc\X5cIssuerKey;
use K2gl\SdJwtVc\X5cIssuerKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;

use function K2gl\PHPUnitFluentAssertions\fact;

#[CoversClass(X5cIssuerKeys::class)]
#[CoversClass(X5cIssuerKey::class)]
final class X5cPathValidationTest extends X5cTestCase
{
    public function testResolvesWithAnOmittedTrustAnchor(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);

        // act
        $key = $resolver->resolve(null, (object) self::header($pki['leaf']));

        // assert
        fact(openssl_x509_fingerprint($key->certificate()))->is(openssl_x509_fingerprint($pki['leaf']['cert']));
    }

    public function testResolvesThroughAnExplicitIntermediateAnchor(): void
    {
        // arrange
        $root = self::makeCertificate('Root');
        $intermediate = self::makeCertificate('Intermediate', $root);
        $leaf = self::makeCertificate('Leaf', $intermediate, 'leaf');
        $resolver = new X5cIssuerKeys([$intermediate['pem']]);

        // act + assert
        fact(openssl_x509_fingerprint($resolver->resolve(null, (object) self::header($leaf))->certificate()))
            ->is(openssl_x509_fingerprint($leaf['cert']));
    }

    public function testResolvesAnExplicitlyTrustedLeaf(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['leaf']['pem']]);

        // act + assert
        fact(openssl_x509_fingerprint($resolver->resolve(null, (object) self::header($pki['leaf']))->certificate()))
            ->is(openssl_x509_fingerprint($pki['leaf']['cert']));
    }

    public function testRejectsANonCaIntermediate(): void
    {
        // arrange
        $pki = self::pki();
        $child = self::makeCertificate('Forged leaf', $pki['leaf'], 'leaf');
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($child, $pki['leaf'])))
            ->throws(IssuerKeyResolutionFailed::class, 'certificate path');
    }

    public function testRejectsAChainExceedingThePathLengthConstraint(): void
    {
        // arrange
        $root = self::makeCertificate('Root', null, 'ca_zero');
        $intermediate = self::makeCertificate('Intermediate', $root);
        $leaf = self::makeCertificate('Leaf', $intermediate, 'leaf');
        $resolver = new X5cIssuerKeys([$root['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($leaf, $intermediate)))
            ->throws(IssuerKeyResolutionFailed::class, 'certificate path');
    }

    public function testRejectsAnIntermediateWithoutCertificateSigningUsage(): void
    {
        // arrange
        $root = self::makeCertificate('Root');
        $intermediate = self::makeCertificate('Intermediate', $root, 'ca_no_cert_sign');
        $leaf = self::makeCertificate('Leaf', $intermediate, 'leaf');
        $resolver = new X5cIssuerKeys([$root['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($leaf, $intermediate)))
            ->throws(IssuerKeyResolutionFailed::class, 'certificate path');
    }

    public function testRejectsANameOutsideThePermittedSubtree(): void
    {
        // arrange
        $root = self::makeCertificate('Root', null, 'ca_dns');
        $leaf = self::makeCertificate('Leaf', $root, 'leaf_excluded_dns');
        $resolver = new X5cIssuerKeys([$root['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($leaf)))
            ->throws(IssuerKeyResolutionFailed::class, 'certificate path');
    }

    #[DataProvider('invalidLeafProfiles')]
    public function testRejectsAnUnsuitableEndEntityCertificate(string $profile, string $message): void
    {
        // arrange
        $pki = self::pki();
        $leaf = self::makeCertificate('Leaf', $pki['root'], $profile);
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($leaf)))
            ->throws(IssuerKeyResolutionFailed::class, $message);
    }

    public static function invalidLeafProfiles(): array
    {
        return [
            'CA'                    => ['ca', 'CA certificate'],
            'missing signing usage' => ['leaf_encipherment', 'digital signatures'],
            'unknown critical'      => ['leaf_unknown_critical', 'certificate path'],
        ];
    }

    public function testMissingX5cHeaderFails(): void
    {
        // act + assert
        fact(static fn () => (new X5cIssuerKeys([self::pki()['root']['pem']]))->resolve(null, (object) []))
            ->throws(IssuerKeyResolutionFailed::class, 'x5c');
    }

    public function testUntrustedChainFails(): void
    {
        // arrange
        $pki = self::pki();
        $otherCa = self::makeCertificate('Other CA');
        $resolver = new X5cIssuerKeys([$otherCa['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($pki['leaf'], $pki['root'])))
            ->throws(IssuerKeyResolutionFailed::class, 'trust anchor');
    }

    public function testDoesNotFallBackToTheSystemTrustDirectory(): void
    {
        // arrange
        $pki = self::pki();
        $otherCa = self::makeCertificate('Other CA');
        $directory = sys_get_temp_dir() . '/k2gl-x5c-system-' . bin2hex(random_bytes(16));
        fact(mkdir($directory, 0700))->true();
        $hash = openssl_x509_parse($pki['root']['cert'])['hash'];
        $systemRoot = $directory . '/' . $hash . '.0';
        $otherRoot = $directory . '/other.pem';
        $previous = getenv('SSL_CERT_DIR');

        try {
            file_put_contents($systemRoot, $pki['root']['pem']);
            file_put_contents($otherRoot, $otherCa['pem']);
            putenv('SSL_CERT_DIR=' . $directory);

            // assert: PHP's native check loads the system directory when omitted.
            fact(openssl_x509_checkpurpose($pki['leaf']['cert'], X509_PURPOSE_ANY, [$otherRoot]))->true();

            // act + assert
            $resolver = new X5cIssuerKeys([$otherCa['pem']]);
            fact(static fn () => $resolver->resolve(null, (object) self::header($pki['leaf'])))
                ->throws(IssuerKeyResolutionFailed::class, 'trust anchor');
        } finally {
            putenv($previous === false ? 'SSL_CERT_DIR' : 'SSL_CERT_DIR=' . $previous);
            @unlink($systemRoot);
            @unlink($otherRoot);
            @rmdir($directory);
        }
    }

    public function testRejectsTrailingDerData(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']]);
        $tampered = base64_encode(base64_decode($pki['leaf']['base64'], true) . 'trailing');

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) ['x5c' => [$tampered]]))
            ->throws(IssuerKeyResolutionFailed::class, 'complete X.509');
    }

    public function testRejectsCertificatesOutsideTheConfiguredVerificationTime(): void
    {
        // arrange
        $pki = self::pki();
        $resolver = new X5cIssuerKeys([$pki['root']['pem']], clock: time() + 400 * 86400);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) self::header($pki['leaf'])))
            ->throws(IssuerKeyResolutionFailed::class, 'expired or not yet valid');
    }

    public function testGarbageChainFails(): void
    {
        // arrange
        $resolver = new X5cIssuerKeys([self::pki()['root']['pem']]);

        // act + assert
        fact(static fn () => $resolver->resolve(null, (object) ['x5c' => ['bm90IGEgY2VydA==']]))
            ->throws(IssuerKeyResolutionFailed::class);
    }

    public function testNoAnchorsIsRejectedUpFront(): void
    {
        // act + assert
        fact(static fn () => new X5cIssuerKeys([]))->throws(IssuerKeyResolutionFailed::class);
    }
}

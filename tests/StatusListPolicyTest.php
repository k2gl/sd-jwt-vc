<?php

declare(strict_types=1);

namespace K2gl\SdJwtVc\Tests;

use K2gl\Dsse\EcdsaP256Signer;
use K2gl\Dsse\PublicKey;
use K2gl\SdJwt\Exception\SdJwtException;
use K2gl\SdJwt\KeyBinding;
use K2gl\SdJwt\SdJwt;
use K2gl\SdJwtVc\Exception\CredentialStatusRejected;
use K2gl\SdJwtVc\SdJwtVcIssuer;
use K2gl\SdJwtVc\SdJwtVcVerifier;
use K2gl\SdJwtVc\StaticIssuerKeys;
use K2gl\SdJwtVc\StatusListPolicy;
use K2gl\SdJwtVc\Tests\Support\SdJwtVcTestCase;
use K2gl\SdJwtVc\VerifiedSdJwtVc;
use K2gl\TokenStatusList\Status;
use K2gl\TokenStatusList\StatusList;
use K2gl\TokenStatusList\StatusListResolver;
use K2gl\TokenStatusList\StatusListTokenIssuer;
use K2gl\TokenStatusList\StatusListTokenVerifier;
use K2gl\TokenStatusList\StatusReference;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use LogicException;

use function K2gl\PHPUnitFluentAssertions\fact;

#[CoversClass(StatusListPolicy::class)]
#[CoversClass(SdJwtVcVerifier::class)]
final class StatusListPolicyTest extends SdJwtVcTestCase
{
    private const LIST_URI = 'https://status.example.com/list/1';

    private const CLOCK = 1_800_000_000;

    public function testAcceptsAValidStatusForAnAuthorizedIssuer(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient(new Response(200, ['Content-Type' => StatusListResolver::MEDIA_TYPE], self::listToken(Status::valid()))));
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act
        $credential = $verifier->verifyPresentation(
            presentation: self::credential(),
            issuerKeys: self::issuerKeys(),
            keyBinding: KeyBinding::notRequired(),
        );

        // assert
        fact($credential->issuer())->is(self::DRAFT_ISSUER);
        fact($credential->status()->status_list->uri)->is(self::LIST_URI);
    }

    #[DataProvider('rejectedStatuses')]
    public function testRejectsEveryStatusOtherThanValid(int $status, string $message): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient(new Response(200, ['Content-Type' => StatusListResolver::MEDIA_TYPE], self::listToken(Status::of($status)))));
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, $message);
    }

    /** @return array<string, array{int, string}> */
    public static function rejectedStatuses(): array
    {
        return [
            'revoked' => [Status::INVALID, 'INVALID'],
            'suspended' => [Status::SUSPENDED, 'SUSPENDED'],
            'unknown' => [3, 'status is 3'],
        ];
    }

    public function testRejectsUnavailableStatus(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient(new Response(503)));
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'HTTP 503');
    }

    public function testRejectsAListSignedByTheCredentialIssuerWhenAnotherKeyIsAuthorized(): void
    {
        // arrange: a valid signature from a key that is not authorized to sign the status list
        $list = StatusList::create(size: 4, bits: 2);
        $compact = (new StatusListTokenIssuer(EcdsaP256Signer::fromPem(self::localKey()['pem'])))->issue(
            uri: self::LIST_URI,
            statusList: $list,
            issuedAt: self::CLOCK - 60,
            expiresAt: self::CLOCK + 60,
        );
        $resolver = self::resolver($this->httpClient(new Response(200, ['Content-Type' => StatusListResolver::MEDIA_TYPE], $compact)));
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'signature is invalid');
    }

    public function testRejectsAnUnauthorizedIssuerBeforeFetchingStatus(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient());
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy(['https://other.example/issuer' => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'No authorized status list resolver');
    }

    public function testRejectsAnUntrustedListBeforeFetchingStatus(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient());
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));
        $credential = self::credential(['status' => (new StatusReference('https://other.example/list', 0))->toClaim()]);

        // act + assert
        fact(fn () => $verifier->verify($credential, self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'is not trusted');
    }

    public function testRejectsMissingAndUnsupportedStatusBeforeFetching(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient());
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(['status' => null]), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'no status object');
        fact(fn () => $verifier->verify(self::credential(['status' => ['other' => 'test']]), self::issuerKeys()))
            ->throws(CredentialStatusRejected::class, 'no "status_list" object');
    }

    public function testDoesNotFetchStatusWhenCredentialHasExpiredOrKeyBindingIsMissing(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient());
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy([self::DRAFT_ISSUER => $resolver]));

        // act + assert
        fact(fn () => $verifier->verify(self::credential(['exp' => self::CLOCK - 1]), self::issuerKeys()))
            ->throws(SdJwtException::class, 'expired');
        fact(fn () => $verifier->verifyPresentation(
            presentation: self::credential(),
            issuerKeys: self::issuerKeys(),
            keyBinding: KeyBinding::required(audience: 'https://rp.example', nonce: 'nonce'),
        ))->throws(SdJwtException::class);
    }

    public function testSelectsResolverUsingVerifiedCredential(): void
    {
        // arrange
        $resolver = self::resolver($this->httpClient(new Response(200, ['Content-Type' => StatusListResolver::MEDIA_TYPE], self::listToken(Status::valid()))));
        $policy = new StatusListPolicy(static function (VerifiedSdJwtVc $credential) use ($resolver): ?StatusListResolver {
            fact($credential->issuer())->is(self::DRAFT_ISSUER);
            fact($credential->vct())->is('urn:example:credential');

            return $resolver;
        });

        // act + assert
        fact((new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: $policy))->verify(self::credential(), self::issuerKeys())->issuer())
            ->is(self::DRAFT_ISSUER);
    }

    #[DataProvider('cachedStatuses')]
    public function testVerifiesPresentationUsingOnlyCachedStatus(?int $status, int $fetchedAt, ?string $error): void
    {
        // arrange
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('get')->willReturn($status === null ? null : [
            'compact' => self::listToken(Status::of($status)),
            'fetchedAt' => $fetchedAt,
        ]);
        $http = $this->createMock(ClientInterface::class);
        $http->expects($this->never())->method('sendRequest');
        $resolver = self::resolver($http, $cache);
        $verifier = new SdJwtVcVerifier(clock: self::CLOCK, statusPolicy: new StatusListPolicy(
            [self::DRAFT_ISSUER => $resolver],
            cacheOnly: true,
        ));
        $verify = fn () => $verifier->verifyPresentation(self::credential(), self::issuerKeys(), KeyBinding::notRequired());

        // act + assert
        if ($error === null) {
            fact($verify()->issuer())->is(self::DRAFT_ISSUER);
        } else {
            fact($verify)->throws(CredentialStatusRejected::class, $error);
        }
    }

    /** @return array<string, array{?int, int, ?string}> */
    public static function cachedStatuses(): array
    {
        return [
            'valid' => [Status::VALID, self::CLOCK, null],
            'revoked' => [Status::INVALID, self::CLOCK, 'INVALID'],
            'missing' => [null, self::CLOCK, 'cache'],
            'future fetch' => [Status::VALID, self::CLOCK + 1, 'cache'],
            'expired TTL' => [Status::VALID, self::CLOCK - 60, 'cache'],
        ];
    }

    /** @param array<string, mixed> $claims */
    private static function credential(array $claims = []): SdJwt
    {
        return (new SdJwtVcIssuer(self::localSigner()))->issue($claims + [
            'iss' => self::DRAFT_ISSUER,
            'vct' => 'urn:example:credential',
            'exp' => self::CLOCK + 600,
            'status' => (new StatusReference(self::LIST_URI, 0))->toClaim(),
        ]);
    }

    private static function issuerKeys(): StaticIssuerKeys
    {
        return (new StaticIssuerKeys)->add(self::DRAFT_ISSUER, self::localVerifier());
    }

    private static function listToken(Status $status): string
    {
        $list = StatusList::create(size: 4, bits: 2);
        $list->set(0, $status);

        return (new StatusListTokenIssuer(EcdsaP256Signer::fromPem(self::statusKey()['pem'])))->issue(
            uri: self::LIST_URI,
            statusList: $list,
            issuedAt: self::CLOCK - 60,
            expiresAt: self::CLOCK + 60,
            ttl: 60,
        );
    }

    private static function resolver(ClientInterface $http, ?CacheInterface $cache = null): StatusListResolver
    {
        return new StatusListResolver(
            httpClient: $http,
            requestFactory: new Psr17Factory,
            key: PublicKey::fromPem(self::statusKey()['public']),
            allowedUris: [self::LIST_URI],
            verifier: new StatusListTokenVerifier(clock: self::CLOCK),
            cache: $cache,
        );
    }

    /** @return array{pem: string, public: string} */
    private static function statusKey(): array
    {
        static $key = null;

        if ($key === null) {
            $resource = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
            fact($resource)->notFalse();
            openssl_pkey_export($resource, $pem);
            $details = openssl_pkey_get_details($resource);
            fact($details)->notFalse();

            $key = ['pem' => (string) $pem, 'public' => (string) $details['key']];
        }

        return $key;
    }

    private function httpClient(?ResponseInterface $response = null): ClientInterface
    {
        return new class ($response) implements ClientInterface {
            public function __construct(private readonly ?ResponseInterface $response) {}

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                if ($this->response === null) {
                    throw new LogicException('Unexpected status request.');
                }

                fact((string) $request->getUri())->is('https://status.example.com/list/1');

                return $this->response;
            }
        };
    }
}

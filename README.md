# k2gl/sd-jwt-vc

[![CI](https://img.shields.io/github/actions/workflow/status/k2gl/sd-jwt-vc/ci.yml?branch=main&label=CI&logo=github)](https://github.com/k2gl/sd-jwt-vc/actions)
[![Latest Stable Version](https://img.shields.io/packagist/v/k2gl/sd-jwt-vc)](https://packagist.org/packages/k2gl/sd-jwt-vc)
[![Total Downloads](https://img.shields.io/packagist/dt/k2gl/sd-jwt-vc)](https://packagist.org/packages/k2gl/sd-jwt-vc)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%209-2a5ea7)](https://phpstan.org/)
[![License](https://img.shields.io/packagist/l/k2gl/sd-jwt-vc)](https://packagist.org/packages/k2gl/sd-jwt-vc)

SD-JWT-based Verifiable Credentials
([draft-ietf-oauth-sd-jwt-vc-19](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-19))
in pure PHP: issue and verify `dc+sd-jwt` credentials — the format HAIP and the EU Digital
Identity Wallet build on. RFC 9901 processing is provided by
[k2gl/sd-jwt](https://github.com/k2gl/sd-jwt); this package adds the credential layer:
the `typ`/`vct` rules, the protected-claims rules, and Issuer key discovery.

The implementation tracks **draft -19**. The test suite verifies the draft's own worked
examples byte for byte. The `typ` is `dc+sd-jwt`; the pre-2024 `vc+sd-jwt` is refused unless
you opt in (`acceptLegacyType: true`) — draft -19 ended the transition period.

## Install

```bash
composer require k2gl/sd-jwt-vc
```

Requires PHP 8.1+. The JWT VC Issuer Metadata resolver speaks PSR-18/PSR-17, so bring any
HTTP client (or none, if you pin keys or use x5c).

## Usage

### Verify a presentation (Verifier / relying party)

```php
use K2gl\SdJwt\KeyBinding;
use K2gl\SdJwtVc\JwtVcIssuerMetadata;
use K2gl\SdJwtVc\SdJwtVcVerifier;

$verifier = new SdJwtVcVerifier;

$credential = $verifier->verifyPresentation(
    $compact,
    new JwtVcIssuerMetadata(
        httpClient: $psr18Client,
        requestFactory: $psr17RequestFactory,
        allowedIssuers: [$expectedIssuer],
    ),
    KeyBinding::required(audience: 'https://verifier.example.org', nonce: $nonce),
);

$credential->vct();      // "https://credentials.example.com/identity_credential"
$credential->claims();   // the Processed SD-JWT Payload
$credential->status();   // the status claim, if any (e.g. Token Status List reference)
```

Key discovery mechanisms (Section 2.5), all pluggable via `IssuerKeyResolver`:

- `JwtVcIssuerMetadata` — web-based resolution from `/.well-known/jwt-vc-issuer`, `jwks`
  or `jwks_uri`, kid-aware, `issuer`⇔`iss` identity enforced. Set `allowedIssuers`
  to restrict discovery to exact permitted issuer identifiers before any HTTP request.
- `X5cIssuerKeys` — the `x5c` header chain, validated by OpenSSL against your
  configured trust anchors. The end-entity certificate identifies the issuer,
  and an accompanying `iss` claim requires an explicit certificate binding.
- `StaticIssuerKeys` — keys pinned in configuration.
- Any k2gl/dsse `Verifier` directly, when there is exactly one trusted key.

Choose the resolver according to your trust policy. `JwtVcIssuerMetadata` can
restrict discovery using `allowedIssuers`. For certificate-based issuance, bind
issuer identifiers to permitted end-entity certificates (PEM strings).

```php
use K2gl\SdJwtVc\X5cIssuerKeys;

$keys = new X5cIssuerKeys(
    trustedCertificates: [$rootPem],
    issuerCertificates: ['https://issuer.example.com' => [$issuerCertificatePem]],
);

$credential = (new SdJwtVcVerifier)->verify($compact, $keys);
$certificate = $credential->issuerCertificate(); // validated end-entity certificate
$issuer = $credential->issuer();                 // bound iss claim, if present
```

With no `issuerCertificates` mapping, certificate-based credentials may omit
`iss`. If the mapping is configured, certificate-only credentials must use a
certificate in that mapping as well. An `iss` claim always requires an exact
certificate binding. Bindings match the entire certificate, so configure old
and new certificates together during rotation. `issuerCertificate()` returns
`null` for other key discovery mechanisms. The raw claims are still available
through `claims()`.

The path validator uses the local OpenSSL trust store built from the supplied
certificates (including explicitly trusted intermediates), checks the supplied
order, CA constraints, path length, and leaf signing usage. An explicitly pinned
end-entity certificate is a local trust anchor and requires no issuer path. The
OpenSSL check uses current time; an optional `clock` adds a validity check at
that time. It does not perform historical path validation. Revocation, certificate policy OIDs and application-specific certificate-purpose
requirements must be enforced by the relying party. See [verification policy](docs/relying-party-policy.md) for details.

### Issue a credential

```php
use K2gl\SdJwt\Jws\JwsSigner;
use K2gl\SdJwt\Sd;
use K2gl\SdJwtVc\SdJwtVcIssuer;

$issuer = new SdJwtVcIssuer(JwsSigner::es256FromPem($pem));

$credential = $issuer->issue([
    'vct' => 'https://credentials.example.com/identity_credential',
    'iss' => 'https://issuer.example.com',
    'iat' => time(),
    'cnf' => ['jwk' => $holderJwk],
    'given_name' => Sd::hide('John'),
    'birthdate' => Sd::hide('1983-07-29'),
]);

$compact = $credential->toCompact();
```

The `typ` header is always `dc+sd-jwt`; `vct` is required; the claims that the draft
forbids disclosing selectively (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`,
`aka_vcts`, `status`) are rejected if wrapped in `Sd::hide()`, sub-claims included — and
rejected again at verification time if a foreign issuer tried it. `aka_vcts`, the additional
types a credential is also known as, is validated on both sides and read back with
`$credential->alsoKnownAsTypes()`.

Presentation building (selecting disclosures, Key Binding) is the Holder side and lives in
k2gl/sd-jwt's `Presentation`.

### Fetching metadata safely

`JwtVcIssuerMetadata` dereferences URLs derived from the credential's `iss` claim, so it
follows the draft's Section 3 retrieval rules rather than trusting the network: a document
counts only when the response is 2xx *and* `application/json`; redirects are followed by
hand (three at most) so that every hop, like the original URL, passes the `UrlPolicy` —
HTTPS only, no loopback, link-local or private address, and DNS names resolved and checked
the same way; the body is read up to a size limit (1 MiB by default). Time limits are the
PSR-18 client's job — configure its timeout. Tune the policy per deployment:

```php
new JwtVcIssuerMetadata(
    $psr18Client,
    $psr17RequestFactory,
    urlPolicy: new UrlPolicy(resolveHosts: false), // e.g. behind an egress proxy that enforces this itself
    maxRedirects: 1,
    maxBytes: 256 * 1024,
);
```

Issuer key discovery can optionally retain fresh metadata in memory, on a
per-resolver basis:

```php
$resolver = new JwtVcIssuerMetadata(
    $psr18Client,
    $psr17RequestFactory,
    allowedIssuers: ['https://issuer.example.com'],
    maxCacheAgeSeconds: 300,
);
```

Caching is disabled by default. When enabled, both the metadata and any external
JWKS must have explicit, fresh HTTP `Cache-Control: max-age` values. The local
limit and the shorter of the two freshness periods apply, accounting for
`Age` and `Date`. Responses with caching restrictions, redirects, or `Vary`
are fetched again. The cache retains at most 64 issuers by default
(`maxCachedIssuers`). If key selection fails, discovery refreshes once,
including when a rotated `kid` is missing. Expired metadata is never used
after a failed refresh. Publishers should assign a new `kid` when rotating keys;
keys already in a fresh set remain usable until it expires.

### Type Metadata

A credential type can publish Type Metadata (Section 5): a human-readable name, display
and rendering hints for wallets, and per-claim rules — which claims must or must not be
selectively disclosable (`sd`), which are mandatory. Give the verifier a
`TypeMetadataResolver` and it processes the metadata for every credential: the `extends`
chain is resolved (extended types first, circular chains refused), `vct#integrity` and
`extends#integrity` are checked as W3C SRI digests, and the presentation is validated
against the effective claim metadata. A credential whose metadata cannot be obtained is
rejected, as Section 5.7 requires once metadata is part of the policy.

```php
use K2gl\SdJwtVc\HttpTypeMetadata;
use K2gl\SdJwtVc\StaticTypeMetadata;

// from the vct URL itself, under the same Section 3 retrieval rules and UrlPolicy
$verifier = new SdJwtVcVerifier(typeMetadata: new HttpTypeMetadata($psr18Client, $psr17RequestFactory));

// or from documents you hold — a registry, a cache filled ahead of time, non-URL types
$verifier = new SdJwtVcVerifier(typeMetadata: (new StaticTypeMetadata)->add($vct, $typeMetadataJson));

$credential = $verifier->verifyPresentation($compact, $issuerKeys, $keyBinding);

$metadata = $credential->typeMetadata();   // ResolvedTypeMetadata
$metadata->claims();                       // ClaimMetadata after extension: path, sd(), mandatory(), display, svgId
$metadata->display();                      // the display entries of the nearest type that defines any
$metadata->chain();                        // the documents, the type itself first
```

What is validated: every claim path must evaluate against the credential (a string
component on a non-object, or an index on a non-array, is an error), and every claim a
path selects must be selectively disclosable exactly as its `sd` says — "disclosable"
meaning directly represented as a Disclosure, not merely inside one; array positions
count the elements as issued, so a withheld element still satisfies `"sd": "always"`.
`mandatory` is not checked by a Verifier: the draft forbids reading the absence of a
selectively disclosable claim from a presentation as the Issuer having left it out.
Display and rendering metadata are handed out as data; rendering is the wallet's job.
The draft's own example type (Appendix A.2) is a fixture of the test suite.

### Check revocation

A verified credential can still have been revoked. Install the optional status-list
package to enforce a status requirement within the verification pipeline:

```bash
composer require k2gl/token-status-list:^2.0
```

```php
use K2gl\SdJwt\KeyBinding;
use K2gl\SdJwtVc\SdJwtVcVerifier;
use K2gl\SdJwtVc\StatusListPolicy;
use K2gl\TokenStatusList\StatusListResolver;

$resolver = new StatusListResolver(
    httpClient: $psr18Client,
    requestFactory: $psr17RequestFactory,
    key: $statusIssuerKey,
    allowedUris: ['https://status.example.com/statuslists/1'],
    cache: $psr16Cache,
);

$verifier = new SdJwtVcVerifier(
    statusPolicy: new StatusListPolicy([
        'https://issuer.example.com' => $resolver,
    ]),
);

$credential = $verifier->verifyPresentation(
    $compact,
    $trustedIssuerKeys,
    KeyBinding::required(audience: 'https://verifier.example.org', nonce: $nonce),
);
```

Configure the authorized list URLs and status issuer keys for each credential
issuer. Use a trusted credential issuer resolver, such as `StaticIssuerKeys`
or `JwtVcIssuerMetadata` with an issuer allowlist. The HTTP client must verify
TLS, disable automatic redirects and enforce suitable timeouts and download
limits. For certificate-only credentials, pass a closure to `StatusListPolicy`
that selects a resolver using `VerifiedSdJwtVc::issuerCertificate()` and the
application's certificate identity policy.

With the policy enabled, both verification entry points require a status
reference and accept only the registered `VALID` value. Missing or unsupported
status, an unauthorized issuer or list, an unavailable or invalid list, revoked,
suspended and unknown statuses all reject the credential. Lookup happens after
signature, key binding (when required), protected claims and configured type
metadata checks. A status failure raises `CredentialStatusRejected`.

For offline status verification, install k2gl/token-status-list ^2.1.
Configure the aggregation URL and each list URL in the resolver's
`allowedUris`, and use a PSR-16 cache shared by the prefetch job and verifier.

```php
// While connected:
$prefetched = $resolver->prefetch('https://status.example.com/aggregation');
// Inspect $prefetched->failures and schedule refreshes before expiry.

// At presentation time:
$verifier = new SdJwtVcVerifier(
    statusPolicy: new StatusListPolicy([
        'https://issuer.example.com' => $resolver,
    ], cacheOnly: true),
);
```

Cache-only mode rejects missing, expired or invalid cached tokens without
fetching a status list. Use local trusted issuer keys, status signing keys
and any configured type metadata for a fully offline verifier.

Without a status policy, `VerifiedSdJwtVc::status()` remains available for
applications that handle status separately.

## Scope

- `dc+sd-jwt` issuance and verification, compact and JWS JSON serialization
  (via k2gl/sd-jwt 1.2).
- Key discovery: JWT VC Issuer Metadata (PSR-18, Section 3 retrieval rules), x5c chains,
  pinned keys.
- Optional mandatory status verification via `StatusListPolicy` and k2gl/token-status-list 2.x.
- Type Metadata (Section 5): retrieval from the `vct` URL or a local registry, integrity
  metadata, `extends` chains, claim metadata validation (`sd`); display and rendering
  metadata as data. Not covered: `mandatory` (a Verifier cannot check it) and rendering.

## Further reading

- [Relying party verification policy](docs/relying-party-policy.md)

## License

MIT © [Nick Harin](https://github.com/k2gl)

# Relying party verification policy

Before processing a presentation, establish the expected issuer, credential type,
audience and a fresh nonce. Select a permitted key discovery mechanism for the expected issuer.
For web-based discovery, pass `allowedIssuers` to the `JwtVcIssuerMetadata` constructor to reject unapproved issuers before HTTP requests. Require Key Binding where proof of possession
is part of the protocol.

After `verifyPresentation()` succeeds:

1. Match the credential's issuer and type against the application's allowlist.
   With `X5cIssuerKeys`, obtain the validated end-entity certificate using
   `issuerCertificate()`. The resolver requires any `iss` claim to match an
   explicit certificate binding. Apply the relying party's certificate identity,
   purpose, and revocation requirements. A locally pinned end-entity certificate
   is trusted directly. The OpenSSL path check uses only configured anchors and
   validates against current time. An optional `clock` adds a validity check.
2. Check that the claims needed to authorize the requested operation are present
   and have the expected values. A selectively disclosed claim can be withheld.
3. If your policy requires Type Metadata, configure a `TypeMetadataResolver` and
   use an HTTP client with a suitable outbound request policy.
4. Configure `StatusListPolicy` on the verifier when status information is required.
   Map each credential issuer to its authorized status-list resolver, including the
   signing key and trusted HTTPS list URLs. Certificate-only deployments can select
   a resolver using the validated certificate through a callback. The policy runs
   before the verifier returns a credential and rejects every result except VALID,
   including a failed lookup, missing reference or unknown value.
5. Consume the nonce according to the protocol's replay-protection policy.

The [README](../README.md#verify-a-presentation-verifier--relying-party) describes
issuer key resolution, presentation verification and status checking.

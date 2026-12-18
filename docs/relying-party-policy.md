# Relying party verification policy

Before processing a presentation, establish the expected issuer, credential type,
audience and a fresh nonce. Select trusted issuer keys or an issuer metadata
resolver according to that policy. Require Key Binding where proof of possession
is part of the protocol.

After `verifyPresentation()` succeeds:

1. Match the credential's issuer and type against the application's allowlist.
   When using `X5cIssuerKeys`, establish the issuer identity from the certificate
   and verify its binding to the `iss` claim. Apply any required certificate path
   and revocation policy.
2. Check that the claims needed to authorize the requested operation are present
   and have the expected values. A selectively disclosed claim can be withheld.
3. If your policy requires Type Metadata, configure a `TypeMetadataResolver` and
   use an HTTP client with a suitable outbound request policy.
4. Check credential status using a trusted status-list issuer key when status
   information is required. A revoked or suspended credential must not authorize
   the operation.
5. Consume the nonce according to the protocol's replay-protection policy.

The [README](../README.md#verify-a-presentation-verifier--relying-party) describes
issuer key resolution, presentation verification and status checking.

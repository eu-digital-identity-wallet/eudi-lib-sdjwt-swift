# EUDI SD-JWT

:heavy_exclamation_mark: **Important!** Before you proceed, please read
the [EUDI Wallet Reference Implementation project description](https://github.com/eu-digital-identity-wallet/.github/blob/main/profile/reference-implementation.md)

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

## Table of contents

* [Overview](#overview)
* [DSL Examples](#dsl-examples)
* [Privacy: metadata caching](#privacy-metadata-caching)
* [How to contribute](#how-to-contribute)
* [License](#license)

## Overview

This is a library offering a DSL (domain-specific language) for defining how a set of claims should be made selectively
disclosable.

Library implements [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html)
is implemented in Swift.

## Use cases supported

- [Issuance](#issuance): As an Issuer use the library to issue a SD-JWT (in Combined Issuance Format)
- [Holder Verification](#holder-verification): As Holder verifies a SD-JWT (in Combined Issuance Format) issued by an
  Issuer
- [Holder Presentation](#holder-presentation): As Holder creates a presentation
- [Presentation Verification](#presentation-verification): As a Verifier verify SD-JWT in Combined Presentation Format 
- [Recreate initial claims](#recreate-original-claims): Given a SD-JWT recreate the original claims
* [SD-JWT VC support](#sd-jwt-vc-support)

## Issuance

To issue a SD-JWT, an `Issuer` should have:

- Decided on how the issued claims will be selectively disclosed (check [DSL examples](#dsl-examples))
- Whether to use decoy digests or not (and if so, which configuration strategy)
- An appropriate signing key pair
- optionally, decided if and how will include holder's public key to the SD-JWT

In the example bellow, Issuer decides to issue an SD-JWT as follows:

- Includes in plain standard JWT claims (`sub`,`iss`, `iat`, `exp`)
- Makes selectively disclosable a claim named `address` using structured disclosure. This allows to individually
  disclose every subclaim of `address`
- Uses his key pair to sign the SD-JWT

```Swift
let issuersKeyPair: KeyPair!

let signedSDJWT = try SDJWTIssuer.issue(issuersPrivateKey: issuersKeyPair.private,
                                        decoys: 0, // Can be omitted
                                        header: .init(algorithm: .ES256)) {
  ConstantClaims.sub(subject: "6c5c0a49-b589-431d-bae7-219122a9ec2c")
  ConstantClaims.iss(domain: "https://example.com/issuer")
  ConstantClaims.iat(time: 1516239022)
  ConstantClaims.exp(time: 1516239022)
  ObjectClaim("address") {
    FlatDisclosedClaim("street_address", "Schulstr. 12")
    FlatDisclosedClaim("locality", "Schulpforta")
    FlatDisclosedClaim("region", "Sachsen-Anhalt")
    FlatDisclosedClaim("country", "DE")
  }
}

```

### Enhanced Decoy Configuration

For improved privacy, use `DecoyConfiguration` with per-object decoy generation:

```Swift
// Recommended: Ensure at least 3 decoys per object for better privacy
let decoyConfig = DecoyConfiguration.perObject(minimum: 3)

// With randomization: 3-7 decoys per object using secure random
let decoyConfig = DecoyConfiguration.perObject(minimum: 3, maximum: 7)

let signedSDJWT = try SDJWTIssuer.issue(
  issuersPrivateKey: issuersKeyPair.private,
  decoyConfiguration: decoyConfig,
  header: .init(algorithm: .ES256)
) {
  // Claims...
}
```

**Note**: The global decoy limit (e.g., `decoys: 10`) is deprecated but still supported for backward compatibility. Use `DecoyConfiguration.perObject` for better privacy guarantees.

## Holder Verification

In this case, the SD-JWT is expected to be in serialized form.

Holder must know:

the public key of the Issuer and the algorithm used by the Issuer to sign the SD-JWT

```swift
let unverifiedSdJwtString = "..."
let issuersKeyPair: KeyPair!

SDJWTVerifier(parser: CompactParser(serialisedString: unverifiedSdJwtString))
  .verifyIssuance { jws in
    SignatureVerifier(signedJWT: jws, publicKey: issuersKeyPair.public)
}
```

## Holder Presentation

In this case, a `Holder` of an SD-JWT issued by an `Issuer`, wants to create a presentation for a `Verifier`.
The `Holder` should know which of the selectively disclosed claims to include in the presentation.
The selectively disclosed claims to include in the presentation are expressed using Claim Paths as per 
[SD-JWT VC draft 13](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-13.html#name-claim-path).

You can find comprehensive examples [here](Tests/EndToEnd/EndToEndTest.swift)


## Presentation Verification

In this case, the SD-JWT is expected to be in Combined Presentation format. Verifier should know the public key of the Issuer and the algorithm used by the Issuer to sign the SD-JWT. Also, if verification includes Key Binding, the Verifier must also know a how the public key of the Holder was included in the SD-JWT and which algorithm the Holder used to sign the Key Binding JWT
```swift
// Issue a SDJWT to passed to a holder from an issuer
// Including Holders Public key
let issuerSignedSDJWT = try SDJWTIssuer
    .issue(issuersPrivateKey: issuersKeyPair.private,
           header: .init(algorithm: .ES256)) {
  // Claims disclosed or plain
  ...
  // add holders public key in the payload
  ObjectClaim("cnf") {
    ObjectClaim("jwk") {
      PlainClaim("kty", "EC")
      PlainClaim("x", "EOid5YEjFXpCzaqyEqckcA5TBGxWEVYCiKz05qO5r_c")
      PlainClaim("y", "7TTgK6fW5oxaN8m22f_HPVJ9Ny3KBKIvLcBIpUpk-7A")
      PlainClaim("crv", "P-256")
    }
  }
}

// Issue a SDJWT for presentation to a verifier
// Expect a verifier Challenge in json format to sign
// And prove identity
// Chose the subset of disclosures to present if needed
let holderSDJWTRepresentation = try SDJWTIssuer
  .presentation(holdersPrivateKey: holdersKeyPair.private,
                signedSDJWT: issuerSignedSDJWT,
                disclosuresToPresent: issuerSignedSDJWT.disclosures.filter({ _ in true }),
                keyBindingJWT: KBJWT(header: .init(algorithm: .ES256),
                                     kbJwtPayload: VerifiersChallenge.json)

SDJWTVerifier(sdJwt: holderSDJWTRepresentation)
.verifyPresentation { jws in
    try SignatureVerifier(signedJWT: jws, publicKey: issuersKeyPair.public)
  } keyBindingVerifier: { jws, holdersPublicKey in
    try KeyBindingVerifier(challenge: jws, extractedKey: holdersPublicKey)
}
```

## Recreate original claims
Given a complex structure as per [Example 3: Complex Structured SD-JWT](docs/examples/example3-complex-structured.md)
and a subset of claims we can recreate the initial JSON of the SD-JWT.

```
["2GLC42sKQveCfGfryNRN9w", "time", "2012-04-23T18:25Z"]
["Pc33JM2LchcU_lHggv_ufQ", {"_sd": ["9wpjVPWuD7PK0nsQDL8B06lmdgV3LVybhHydQpTNyLI", "G5EnhOAOoU9X_6QMNvzFXjpEA_Rc-AEtm1bG_wcaKIk", "IhwFrWUB63RcZq9yvgZ0XPc7Gowh3O2kqXeBIswg1B4", "WpxQ4HSoEtcTmCCKOeDslB_emucYLz2oO8oHNr1bEVQ"]}]
["eI8ZWm9QnKPpNPeNenHdhQ", "method", "pipp"]
["G02NSrQfjFXQ7Io09syajA", "given_name", "Max"]
["lklxF5jMYlGTPUovMNIvCA", "family_name", "M\u00fcller"]
["y1sVU5wdfJahVdgwPgS7RQ", "address", {"locality": "Maxstadt", "postal_code": "12344", "country": "DE", "street_address": "Weidenstra\u00dfe 22"}]
```

```swift
let example3SDJWTSerialisedFormat = "..."
let sdjwt = CompactParser(serialisedString: example3SDJWTSerialisedFormat).getSignedSdJwt()

// array of digests of disclosures found on payload for collision 
sdjwt.recreateClaims().digestsFoundOnPayload checking
// the recreated JSON
sdjwt.recreateClaims().recreatedClaims 
```
The recreated JSON output 
```json
{
  "iat" : 1683000000,
  "verified_claims" : {
    "claims" : {
      "given_name" : "Max",
      "family_name" : "Müller",
      "address" : {
        "country" : "DE",
        "locality" : "Maxstadt",
        "street_address" : "Weidenstraße 22",
        "postal_code" : "12344"
      }
    },
    "verification" : {
      "trust_framework" : "de_aml",
      "time" : "2012-04-23T18:25Z",
      "evidence" : [
        {
          "method" : "pipp"
        }
      ]
    }
  },
  "iss" : "https://example.com/issuer",
  "exp" : 1883000000
}
```

## DSL Examples

All examples assume that we have the following claim set

```json
{
  "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
  "address": {
    "street_address": "Schulstr. 12",
    "locality": "Schulpforta",
    "region": "Sachsen-Anhalt",
    "country": "DE"
  }
}
```

- [Option 1: Flat SD-JWT](Docs/examples/option1-flat-sd-jwt.md)
- [Option 2: Structured SD-JWT](Docs/examples/option2-structured-sd-jwt.md)
- [Option 3: SD-JWT with Recursive Disclosures](Docs/examples/option3-recursive-sd-jwt.md)
- [Example 2a: Handling Structured Claims](Docs/examples/example2a-handling-structure-claims.md)
- [Example 3: Complex Structured SD-JWT](Docs/examples/example3-complex-structured.md)
- [Example 4: W3C Verifiable Credentials Data Model v2.0 SD-JWT](Docs/examples/example4-w3c.md)

## SD-JWT VC support

The library supports verifying [SD-JWT-based Verifiable Credentials](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-13.html).
More specifically, Issuer-signed JWT Verification Key Validation support is provided by [SDJWTVerifier](Sources/Verifier/SDJWTVerifier.swift). 

Please check [PresentationTest](Tests/Presentation/PresentationTest.swift) for code examples on creating a holder presentation.

Please check [VcVerifierTest](Tests/Verification/VcVerifierTest.swift) for code examples on verifying an Issuance SD-JWT VC and a Presentation SD-JWT VC (including verification of the Key Binding JWT).

## SD-JWT VC Type Metadata Verification

This library supports verification of [SD-JWT VC Type Metadata](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-13.html#name-sd-jwt-vc-type-metadata)
Type metadata Verification is supported through [SDJWTVCVerifier](Sources/Verifier/SDJWTVCVerifier.swift) and a [TypeMetadataVerifier](Sources/Verifier/SDJWTVCVerifier.swift)

Please check [TypeMetadataVerifierTests](Tests/TypeMetadata/TypeMetadataVerifierTests.swift) for code examples on verifying SD-JWT VC Type Metadata.

### How it works

When `TypeMetadataVerifier.verifyTypeMetadata(sdJwt:)` is invoked, it performs the following steps:

1. **Retrieves type metadata** using a user-provided `TypeMetadataLookup`.
2. **Merges multiple metadata documents** into a unified `ResolvedTypeMetadata`, giving precedence to child metadata entries.
3. **Validates claim disclosures** (e.g. required, allowed, or disallowed).

## Privacy: metadata caching

Verifying an SD-JWT VC pulls two kinds of metadata from the network:

- The issuer's public-key metadata via `SdJwtVcIssuerMetaDataFetching`.
- The SD-JWT VC type metadata (and its extension chain) via `TypeMetadataFetching` /
  `TypeMetadataLookup`.

The library does **not** cache either of them by default — a fresh request is made on every
verification. The [SD-JWT VC specification](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-13.html)
recommends local caching so the issuer (and any on-path observer) cannot correlate network
traffic with holder presentations.

All three retrieval points are protocols. Callers that care about this privacy property should
wrap the stock fetchers with their own cache and inject it into `SDJWTVCVerifier`. A minimal
TTL cache around `TypeMetadataFetching`:

```swift
public final class CachingTypeMetadataFetcher: TypeMetadataFetching {
    public let session: Networking
    private let inner: TypeMetadataFetching
    private let ttl: TimeInterval
    private var cache: [URL: (metadata: SdJwtVcTypeMetadata, expiry: Date)] = [:]

    public init(wrapping inner: TypeMetadataFetching, ttl: TimeInterval = 15 * 60) {
        self.session = inner.session
        self.inner = inner
        self.ttl = ttl
    }

    public func fetchTypeMetadata(
        from url: URL,
        expectedIntegrityHash: String?
    ) async throws -> SdJwtVcTypeMetadata {
        if let entry = cache[url], entry.expiry > Date() {
            return entry.metadata
        }
        let fresh = try await inner.fetchTypeMetadata(
            from: url,
            expectedIntegrityHash: expectedIntegrityHash
        )
        cache[url] = (fresh, Date().addingTimeInterval(ttl))
        return fresh
    }
}
```

Wire it in:

```swift
let fetcher = CachingTypeMetadataFetcher(
    wrapping: TypeMetadataFetcher(session: URLSession.shared)
)
let lookup = TypeMetadataLookupDefault(fetcher: fetcher)
```

The same pattern applies to `SdJwtVcIssuerMetaDataFetching` and `TypeMetadataLookup`.

Guidance when writing your cache:

- **Keep SRI mandatory.** Cache hits must still honour the issuer-provided integrity hash. A
  mismatched hash should invalidate the cache entry and re-fetch.
- **Prefer HTTP `Cache-Control` / `ETag` over fixed TTLs** when available — they let the issuer
  signal correct freshness. A fixed TTL is a reasonable fallback.
- **Watch key rotation.** If an issuer rotates signing keys inside the TTL window, cached issuer
  metadata becomes stale. Make the TTL short enough that stale metadata cannot keep an attacker
  with a compromised key viable longer than your incident-response window.
- **Synchronise access.** The example above omits locking for readability; production code should
  wrap the cache dictionary in an actor, `NSLock`, or similar.

## How to contribute

We welcome contributions to this project. To ensure that the process is smooth for everyone
involved, follow the guidelines found in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

### Third-party component licenses

* JOSE Support: [jose-swift](https://github.com/beatt83/jose-swift)
* JSON Support: [SwiftyJSON](https://github.com/SwiftyJSON/SwiftyJSON)

### License details

Copyright (c) 2023 European Commission

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

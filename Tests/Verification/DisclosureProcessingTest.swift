/*
 * Copyright (c) 2023 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import CryptoKit
import Foundation
import SwiftyJSON
import XCTest

@testable import eudi_lib_sdjwt_swift

/// Disclosure processing as RFC 9901, section 7.1 specifies (issue #194).
final class DisclosureProcessingTest: XCTestCase {

  // Decoy digests are unique, like real ones (RFC 9901, section 4.2.5)
  private let decoys = [
    "decoyDecoyDecoyDecoyDecoyDecoyDecoyDecoy001",
    "decoyDecoyDecoyDecoyDecoyDecoyDecoyDecoy002",
  ]

  // MARK: - Step 5

  func testUnreferencedDisclosureIsRejected() throws {
    let given = disclosure(["s1", "given_name", "Max"])
    let family = disclosure(["s2", "family_name", "Mustermann"])

    XCTAssertThrowsError(try verify(["_sd": [digest(given)]], [given, family])) { error in
      guard case .missingDigests(let disclosures) = error as? SDJWTVerifierError else {
        return XCTFail("Unexpected error \(error)")
      }
      XCTAssertEqual(disclosures, [family])
    }
  }

  // MARK: - Step 3.c.ii

  func testTwoElementDisclosureReferencedFromSdIsRejected() throws {
    let twoElements = disclosure(["salt", "only_two"])
    let given = disclosure(["s1", "given_name", "Max"])

    XCTAssertThrowsError(try verify(["_sd": [digest(twoElements), digest(given)]], [twoElements, given])) { error in
      guard case .invalidDisclosure = error as? SDJWTVerifierError else {
        return XCTFail("Unexpected error \(error)")
      }
    }
  }

  func testSdInsideAnArrayElementIsProcessed() throws {
    let city = disclosure(["s1", "city", "Berlin"])

    let claims = try verify(["addresses": [["_sd": [digest(city)]]]], [city])

    XCTAssertEqual(claims, ["addresses": [["city": "Berlin"]]])
  }

  func testObjectDisclosureIsProcessedRecursively() throws {
    let city = disclosure(["s1", "city", "Berlin"])
    let address = disclosure(["s2", "address", ["_sd": [digest(city)]]])

    let claims = try verify(["_sd": [digest(address)]], [address, city])

    XCTAssertEqual(claims, ["address": ["city": "Berlin"]])
  }

  // MARK: - Step 3.c.iii

  func testArrayElementDisclosingAnObjectIsReplaced() throws {
    let street = disclosure(["s1", ["street": "Main"]])

    let claims = try verify(["addr": [["...": digest(street)]]], [street])

    XCTAssertEqual(claims, ["addr": [["street": "Main"]]])
  }

  func testArrayElementDisclosingAnArrayIsProcessedRecursively() throws {
    let inner = disclosure(["s1", "x"])
    let outer = disclosure(["s2", [["...": digest(inner)]]])

    let claims = try verify(["arr": [["...": digest(outer)]]], [outer, inner])

    XCTAssertEqual(claims, ["arr": [["x"]]])
  }

  func testObjectDisclosureUsedAsArrayElementIsRejected() throws {
    let property = disclosure(["s1", "key", "value"])

    XCTAssertThrowsError(try verify(["a": [["...": digest(property)]]], [property])) { error in
      guard case .invalidDisclosure = error as? SDJWTVerifierError else {
        return XCTFail("Unexpected error \(error)")
      }
    }
  }

  // MARK: - Step 3.d

  func testDecoyDigestsAreRemoved() throws {
    let nationality = disclosure(["s1", "DE"])
    let given = disclosure(["s2", "given_name", "Max"])

    let claims = try verify(
      [
        "_sd": [digest(given), decoys[0]],
        "nationalities": [["...": digest(nationality)], ["...": decoys[1]]],
      ],
      [given, nationality]
    )

    XCTAssertEqual(claims, ["given_name": "Max", "nationalities": ["DE"]])
  }

  // MARK: - Claim paths

  func testDisclosuresPerClaimPathIncludesTheEnclosingArrayElement() throws {
    let city = disclosure(["s1", "city", "Berlin"])
    let address = disclosure(["s2", ["_sd": [digest(city)]]])

    let visitor = ClaimVisitor()
    let sdJwt = try CompactParser().getSignedSdJwt(
      serialisedString: serialise(["addresses": [["...": digest(address)]]], [address, city])
    ).toSDJWT()
    _ = try sdJwt.recreateClaims(visitor: visitor)

    let cityPath = try XCTUnwrap(ClaimPath(path: "/addresses/0/city"))
    XCTAssertEqual(visitor.disclosuresPerClaimPath[cityPath], [address, city])
  }

  // MARK: - Helpers

  private func verify(_ payload: [String: Any], _ disclosures: [Disclosure]) throws -> JSON {
    let signedSDJWT = try CompactParser().getSignedSdJwt(serialisedString: serialise(payload, disclosures))
    return try DisclosuresVerifier(signedSDJWT: signedSDJWT).verify().recreatedClaims
  }

  /// An SD-JWT with an unchecked signature: DisclosuresVerifier does not verify it.
  private func serialise(_ payload: [String: Any], _ disclosures: [Disclosure]) throws -> String {
    var payload = payload
    payload["_sd_alg"] = "sha-256"
    let header = base64URL(try JSONSerialization.data(withJSONObject: ["alg": "ES256", "typ": "dc+sd-jwt"]))
    let body = base64URL(try JSONSerialization.data(withJSONObject: payload))
    let signature = base64URL(Data(repeating: 1, count: 64))
    return "\(header).\(body).\(signature)~" + disclosures.map { $0 + "~" }.joined()
  }

  private func disclosure(_ elements: [Any]) -> Disclosure {
    base64URL(try! JSONSerialization.data(withJSONObject: elements))
  }

  private func digest(_ disclosure: Disclosure) -> DisclosureDigest {
    base64URL(Data(SHA256.hash(data: Data(disclosure.utf8))))
  }

  private func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}

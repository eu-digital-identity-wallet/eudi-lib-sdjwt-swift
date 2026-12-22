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
import Foundation
import SwiftyJSON

public struct DisclosuresVerifierOutput {
  var digestsFoundOnPayload: [DigestType]
  var disclosedSDJWT: SDJWT
  var recreatedClaims: JSON
}

public final class DisclosuresVerifier: VerifierProtocol {

  // MARK: - Properties

  let disclosuresReceivedInSDJWT: [Disclosure]
  let digestCreator: DigestCreator
  
  let digestsOfDisclosuresDict: [DisclosureDigest: Disclosure]
  let digestsFoundOnPayload: [DigestType]

  private let sdJwt: SDJWT
  private let recreatedClaims: JSON

  // MARK: - Lifecycle

  public init(signedSDJWT: SignedSDJWT) throws {
    self.sdJwt = try signedSDJWT.toSDJWT()

    // Retrieve hashing algorithm from payload
    digestCreator = try self.sdJwt.extractDigestCreator()

    self.disclosuresReceivedInSDJWT = sdJwt.disclosures

    var dict: [DisclosureDigest: Disclosure] = [:]
    for disclosure in disclosuresReceivedInSDJWT {
      let hashed = digestCreator.hashAndBase64Encode(input: disclosure)
      if let hashed {
        dict[hashed] = disclosure
      } else {
        throw SDJWTVerifierError.failedToCreateVerifier
      }
    }
    digestsOfDisclosuresDict = dict
    
    try DigestCollector.validateUniqueness(in: sdJwt.jwt.payload, disclosures: digestsOfDisclosuresDict)

    let claimExtractor =
    try ClaimExtractor(
      digestsOfDisclosuresDict: digestsOfDisclosuresDict
    ).findDigests(payload: sdJwt.jwt.payload, disclosures: sdJwt.disclosures)

    digestsFoundOnPayload = claimExtractor.digestsFoundOnPayload
    recreatedClaims = claimExtractor.recreatedClaims
  }

  convenience init(parser: ParserProtocol, serialisedString: String) throws {
    try self.init(signedSDJWT: try parser.getSignedSdJwt(serialisedString: serialisedString))
  }

  // MARK: - Methods
  @discardableResult
  public func verify() throws -> DisclosuresVerifierOutput {
    // Create the digest for the provided disclosures
    // Convert the base64 string to the hash, Digests we got passed
    // Base64 [salt, key, value]

    let digestsOfDisclosures = Array(digestsOfDisclosuresDict.keys)
    let disclosureForDigestDict = try matchDigests(disclosuresDigestsInPayload: digestsFoundOnPayload, digestsOfDisclosures: digestsOfDisclosures)

    try digestsFoundOnPayload.forEach { digestType in
      if let disclosureForDigest = disclosureForDigestDict[digestType.rawValue] {
        try verifyDigestsStructure(digestType: digestType, disclosure: disclosureForDigest)
      }
    }

    return DisclosuresVerifierOutput(digestsFoundOnPayload: digestsFoundOnPayload, disclosedSDJWT: sdJwt, recreatedClaims: recreatedClaims)
  }

  private func matchDigests(disclosuresDigestsInPayload: [DigestType], digestsOfDisclosures: [DisclosureDigest]) throws -> [DisclosureDigest: Disclosure] {

    // Retrieve the value for each collected digest and create a set to remove
    // any potential duplicates
    // Digests found in JSON
    let setOfCollectedDigests = Set(disclosuresDigestsInPayload.compactMap({$0.rawValue}))
    guard setOfCollectedDigests.count == disclosuresDigestsInPayload.count else {
      throw SDJWTVerifierError.nonUniqueDisclosureDigests
    }
    // Create a set of the digests of the provided disclosures
    // Digests we got passed
    let setOfDisclosuresDigests = Set(digestsOfDisclosures)

    guard setOfDisclosuresDigests.count == digestsOfDisclosures.count else {
      throw SDJWTVerifierError.nonUniqueDisclosures
    }
    // Find the common elements
    let commonElements = setOfCollectedDigests.intersection(setOfDisclosuresDigests)

    // https://www.rfc-editor.org/rfc/rfc9901#section-7.1 step 5:
    // every disclosure must be referenced by a digest in the payload or in another disclosure
    let unreferencedDigests = setOfDisclosuresDigests.subtracting(commonElements)
    guard unreferencedDigests.isEmpty else {
      throw SDJWTVerifierError.missingDigests(
        disclosures: unreferencedDigests.compactMap { digestsOfDisclosuresDict[$0] }
      )
    }

    return try dictionaryOfCommonElements(commonElements)
  }

  private func dictionaryOfCommonElements(_ commonElements: Set<DisclosureDigest>) throws -> [DisclosureDigest: Disclosure] {
    let digestsOfDisclosuresDict = try disclosuresReceivedInSDJWT.reduce(into: [DisclosureDigest: Disclosure]()) { partialResult, string in
      guard let digest = digestCreator.hashAndBase64Encode(input: string) else {
        throw SDJWTVerifierError.failedToCreateVerifier
      }

      partialResult[digest] = string
    }

    return commonElements.reduce(into: [DisclosureDigest: Disclosure]()) { partialResult, key in
      partialResult[key] = digestsOfDisclosuresDict[key]
    }
  }

  private func verifyDigestsStructure(digestType: DigestType, disclosure: Disclosure) throws {
    // Decode the base64 string
    guard let decodedFromBase64 = disclosure.base64URLDecode() else {
      throw SDJWTVerifierError.invalidDisclosure(disclosures: [disclosure])
    }
    // form an array of the components
    let jsonArray = JSON(parseJSON: decodedFromBase64)
    // compare against the expected components for each use case
    guard jsonArray.arrayValue.count == digestType.components else {
      throw SDJWTVerifierError.invalidDisclosure(disclosures: [disclosure])
    }
  }

}

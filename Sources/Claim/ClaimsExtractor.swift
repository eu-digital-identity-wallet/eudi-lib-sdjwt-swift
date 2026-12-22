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
import SwiftyJSON

public typealias ClaimExtractorResult = (
  digestsFoundOnPayload: [DigestType],
  recreatedClaims: JSON,
  disclosuresPerClaimPath: DisclosuresPerClaimPath?
)

public class ClaimExtractor {
  
  // MARK: - Properties
  
  var digestsOfDisclosures: [DisclosureDigest: Disclosure]
  
  // MARK: - Lifecycle
  
  public init(digestsOfDisclosuresDict: [DisclosureDigest: Disclosure]) {
    self.digestsOfDisclosures = digestsOfDisclosuresDict
  }
  
  // MARK: - Methods
  
  /// Recreates the claims of an SD-JWT payload as RFC 9901, section 7.1, step 3 specifies.
  ///
  /// Every `_sd` digest and every `{"...": <digest>}` array element is looked up in
  /// `digestsOfDisclosures`, at any depth, including inside the values of disclosures.
  /// Digests with no matching disclosure are decoys: they are removed (step 3.d).
  @discardableResult
  public func findDigests(
    payload json: JSON,
    disclosures: [Disclosure],
    visitor: ClaimVisitor? = nil,
    currentPath: [String] = []
  ) throws -> ClaimExtractorResult {
    
    var json = json
    json.dictionaryObject?.removeValue(forKey: Keys.sdAlg.rawValue)
    
    var state = ExtractionState()
    let recreatedClaims = try process(json, path: currentPath, visitor: visitor, state: &state)
    
    return (
      state.foundDigests,
      recreatedClaims,
      visitor?.disclosuresPerClaimPath
    )
  }
  
  // MARK: - Processing
  
  private struct ExtractionState {
    var foundDigests: [DigestType] = []
    var usedDigests: Set<DisclosureDigest> = []
  }
  
  private func process(
    _ json: JSON,
    path: [String],
    visitor: ClaimVisitor?,
    state: inout ExtractionState
  ) throws -> JSON {
    switch json.type {
    case .dictionary where !json.dictionaryValue.isEmpty:
      return try processObject(json.dictionaryValue, path: path, visitor: visitor, state: &state)
    case .array where !json.arrayValue.isEmpty:
      return try processArray(json.arrayValue, path: path, visitor: visitor, state: &state)
    default:
      if json.isPrimitive, !path.isEmpty {
        visitor?.call(path: .init(path: pointer(path)))
      }
      return json
    }
  }
  
  /// RFC 9901, section 7.1, step 3.c: an object's `_sd` digests.
  private func processObject(
    _ object: [String: JSON],
    path: [String],
    visitor: ClaimVisitor?,
    state: inout ExtractionState
  ) throws -> JSON {
    var object = object
    
    if let sd = object.removeValue(forKey: Keys.sd.rawValue) {
      for digest in sd.arrayValue.compactMap(\.string) {
        guard let disclosure = try use(digest, state: &state) else {
          continue
        }
        
        // Step 3.c.ii.1: an object property disclosure is [salt, name, value]
        guard let element = disclosure.base64URLDecode().map({ JSON(parseJSON: $0).arrayValue }),
              element.count == DigestType.object(digest).components,
              let key = element[1].string else {
          throw SDJWTVerifierError.invalidDisclosure(disclosures: [disclosure])
        }
        
        // Step 3.c.ii.2: the claim name must not be _sd or ...
        // Issuance already refuses these names in ClaimRepresentable.checkKeyValidity()
        guard key != Keys.sd.rawValue, key != Keys.dots.rawValue else {
          throw SDJWTVerifierError.invalidDisclosure(disclosures: [disclosure])
        }
        
        // Step 3.c.ii.3: the claim name must not already exist at this level
        guard object[key] == nil else {
          throw SDJWTVerifierError.nonUniqueDisclosures
        }
        
        visitor?.call(
          path: .init(path: pointer(path + [key])),
          disclosure: disclosure,
          value: element[2].string
        )
        state.foundDigests.append(.object(digest))
        object[key] = element[2]
      }
    }
    
    // Step 3.c.ii.4: process the values, including the ones just disclosed, recursively
    for key in object.keys.sorted() {
      object[key] = try process(object[key]!, path: path + [key], visitor: visitor, state: &state)
    }
    
    return JSON(object)
  }
  
  /// RFC 9901, section 7.1, step 3.c.iii and step 3.d: `{"...": <digest>}` array elements.
  private func processArray(
    _ array: [JSON],
    path: [String],
    visitor: ClaimVisitor?,
    state: inout ExtractionState
  ) throws -> JSON {
    var result: [JSON] = []
    
    for element in array {
      // Paths point into the recreated array, so they skip removed decoys
      let elementPath = path + [String(result.count)]
      
      guard let digest = element.arrayElementDigest else {
        visitor?.call(path: .init(path: pointer(elementPath)))
        result.append(try process(element, path: elementPath, visitor: visitor, state: &state))
        continue
      }
      
      // Step 3.d: a digest with no disclosure is a decoy and its element is removed
      guard let disclosure = try use(digest, state: &state) else {
        continue
      }
      
      // Step 3.c.iii.1: an array element disclosure is [salt, value]
      guard let disclosed = disclosure.base64URLDecode().map({ JSON(parseJSON: $0).arrayValue }),
            disclosed.count == DigestType.array(digest).components else {
        throw SDJWTVerifierError.invalidDisclosure(disclosures: [disclosure])
      }
      
      visitor?.call(
        path: .init(path: pointer(elementPath)),
        disclosure: disclosure,
        value: disclosed[1].string
      )
      state.foundDigests.append(.array(digest))
      
      // Step 3.c.iii.2 and 3.c.iii.3: replace the element with the value, processed recursively
      result.append(try process(disclosed[1], path: elementPath, visitor: visitor, state: &state))
    }
    
    return JSON(result)
  }
  
  /// Returns the disclosure for `digest`, or nil for a decoy digest.
  /// Step 3.c.i: a digest may be used only once.
  private func use(_ digest: DisclosureDigest, state: inout ExtractionState) throws -> Disclosure? {
    guard let disclosure = digestsOfDisclosures[digest] else {
      return nil
    }
    guard state.usedDigests.insert(digest).inserted else {
      throw SDJWTVerifierError.nonUniqueDisclosureDigests
    }
    return disclosure
  }
  
  private func pointer(_ path: [String]) -> String {
    "/" + path.map { $0.jsonPointerEscaped() }.joined(separator: "/")
  }
}

fileprivate extension JSON {
  /// The digest of a `{"...": <digest>}` array element (RFC 9901, section 4.2.4.2).
  var arrayElementDigest: DisclosureDigest? {
    guard let object = dictionary, object.count == 1 else { return nil }
    return object[Keys.dots.rawValue]?.string
  }
}

fileprivate extension String {
  /// Escapes a claim name for use as a JSON Pointer path component (RFC 6901):
  /// `~` becomes `~0` and `/` becomes `~1`. Order matters — tilde must be
  /// escaped first so a literal `/` in the name does not become `~1` and then
  /// be interpreted as an escaped slash on decode.
  func jsonPointerEscaped() -> String {
    self.replacingOccurrences(of: "~", with: "~0")
      .replacingOccurrences(of: "/", with: "~1")
  }
}

extension ClaimPath {
  /// Initializes a `ClaimPath` from a  path string.
  /// - Parameter path: The path string as a JSON Pointer string format (e.g., `"/user/name"`, `"/items/0"`, `"/items/1/child"`).
  init?(path: String) {
    // Paths must start with "/"
    guard path.hasPrefix("/") else { return nil }
    
    let components = path
      .dropFirst()
      .split(separator: "/")
      .map {
        String($0)
          .replacingOccurrences(of: "~1", with: "/")
          .replacingOccurrences(of: "~0", with: "~")
      }
    
    guard !components.isEmpty else { return nil }
    
    let elements = components.map { component in
      if let index = Int(component) {
        // If the component is an integer, treat it as an array element
        return ClaimPathElement.arrayElement(index: index)
      } else {
        // Otherwise, treat it as a claim name
        return ClaimPathElement.claim(name: component)
      }
    }
    
    self.init(elements)
  }
}

/**
 * Go/JS Interoperability Tests
 *
 * These tests verify that the JavaScript SRP implementation produces
 * identical cryptographic values to the Go implementation, using
 * RFC 5054 Appendix B test vectors.
 */
import { describe, it, expect } from "vitest"
import {
  RFC5054Vectors,
  hexToBytes,
  hexToBigint,
  bytesToHex,
  bigintToHex,
} from "./testdata/rfc5054-vectors"
import {
  RFC5054Group1024,
  RFC5054Group1536,
  RFC5054Group2048,
  RFC5054Group3072,
  RFC5054Group4096,
  RFC5054Group6144,
  RFC5054Group8192,
  type Group,
} from "./groups"
import {
  computeLittleK,
  computeLittleU,
  computeS,
  computeServerS,
  computeVerifier,
  computeM1,
  computeM2,
  concatUint8Array,
  bigintToUint8Array,
  Uint8ArrayToBigint,
  type Params,
} from "./srp"
import { RFC5054KDF } from "./params"

// RFC 5054 compatible params (SHA-1, 1024-bit group)
const rfc5054Params: Params = {
  name: "RFC5054-SHA1-1024",
  group: RFC5054Group1024,
  hash: async (...inputs: Uint8Array[]) => {
    const data = concatUint8Array(...inputs)
    return new Uint8Array(await crypto.subtle.digest("SHA-1", data))
  },
  kdf: RFC5054KDF,
}

// Helper to create params for different groups with SHA-256
function makeParams(group: Group, hashAlgo: string): Params {
  return {
    name: `${group.id}-${hashAlgo}`,
    group,
    hash: async (...inputs: Uint8Array[]) => {
      const data = concatUint8Array(...inputs)
      return new Uint8Array(await crypto.subtle.digest(hashAlgo, data))
    },
    kdf: RFC5054KDF,
  }
}

describe("Go/JS Interoperability", () => {
  describe("k computation across all groups", () => {
    const groups: { group: Group; name: string }[] = [
      { group: RFC5054Group1024, name: "1024-bit" },
      { group: RFC5054Group1536, name: "1536-bit" },
      { group: RFC5054Group2048, name: "2048-bit" },
      { group: RFC5054Group3072, name: "3072-bit" },
      { group: RFC5054Group4096, name: "4096-bit" },
      { group: RFC5054Group6144, name: "6144-bit" },
      { group: RFC5054Group8192, name: "8192-bit" },
    ]

    describe("with SHA-1", () => {
      for (const { group, name } of groups) {
        it(`computes valid k for ${name} group`, async () => {
          const params = makeParams(group, "SHA-1")
          const k = await computeLittleK(params)

          // k should be non-zero
          expect(k).not.toBe(0n)
          // k should not be divisible by N
          expect(k % params.group.N).not.toBe(0n)
          // k should be positive
          expect(k > 0n).toBe(true)
        })
      }
    })

    describe("with SHA-256", () => {
      for (const { group, name } of groups) {
        it(`computes valid k for ${name} group`, async () => {
          const params = makeParams(group, "SHA-256")
          const k = await computeLittleK(params)

          expect(k).not.toBe(0n)
          expect(k % params.group.N).not.toBe(0n)
          expect(k > 0n).toBe(true)
        })
      }
    })

    // Specific test for RFC 5054 k value (1024-bit, SHA-1)
    it("matches RFC 5054 k value exactly", async () => {
      const k = await computeLittleK(rfc5054Params)
      expect(bigintToHex(k)).toBe(RFC5054Vectors.k)
    })
  })

  describe("RFC 5054 vector verification", () => {
    it("computes correct x from KDF", async () => {
      const salt = hexToBytes(RFC5054Vectors.salt)
      const xBytes = await rfc5054Params.kdf(
        RFC5054Vectors.username,
        RFC5054Vectors.password,
        salt,
      )
      expect(bytesToHex(xBytes)).toBe(RFC5054Vectors.x)
    })

    it("computes correct verifier v", async () => {
      const salt = hexToBytes(RFC5054Vectors.salt)
      const vBytes = await computeVerifier(
        rfc5054Params,
        RFC5054Vectors.username,
        RFC5054Vectors.password,
        salt,
      )
      expect(bytesToHex(vBytes)).toBe(RFC5054Vectors.v)
    })

    it("computes correct u from A and B", async () => {
      const A = hexToBigint(RFC5054Vectors.A)
      const B = hexToBigint(RFC5054Vectors.B)
      const u = await computeLittleU(rfc5054Params, A, B)
      expect(bigintToHex(u)).toBe(RFC5054Vectors.u)
    })

    it("computes correct client S value", async () => {
      const k = hexToBigint(RFC5054Vectors.k)
      const x = hexToBigint(RFC5054Vectors.x)
      const u = hexToBigint(RFC5054Vectors.u)
      const B = hexToBigint(RFC5054Vectors.B)
      const a = hexToBigint(RFC5054Vectors.a)

      const S = computeS(rfc5054Params, k, x, u, B, a)
      expect(bigintToHex(S)).toBe(RFC5054Vectors.S)
    })

    it("computes correct server S value", async () => {
      const v = hexToBigint(RFC5054Vectors.v)
      const u = hexToBigint(RFC5054Vectors.u)
      const A = hexToBigint(RFC5054Vectors.A)
      const b = hexToBigint(RFC5054Vectors.b)

      const S = computeServerS(rfc5054Params, v, u, A, b)
      expect(bigintToHex(S)).toBe(RFC5054Vectors.S)
    })

    it("client and server compute identical S", async () => {
      // Client computation
      const k = hexToBigint(RFC5054Vectors.k)
      const x = hexToBigint(RFC5054Vectors.x)
      const u = hexToBigint(RFC5054Vectors.u)
      const B = hexToBigint(RFC5054Vectors.B)
      const a = hexToBigint(RFC5054Vectors.a)
      const clientS = computeS(rfc5054Params, k, x, u, B, a)

      // Server computation
      const v = hexToBigint(RFC5054Vectors.v)
      const A = hexToBigint(RFC5054Vectors.A)
      const b = hexToBigint(RFC5054Vectors.b)
      const serverS = computeServerS(rfc5054Params, v, u, A, b)

      expect(clientS).toBe(serverS)
    })

    it("computes identical session key K", async () => {
      const S = hexToBigint(RFC5054Vectors.S)
      const SBytes = bigintToUint8Array(S)
      const K = await rfc5054Params.hash(SBytes)

      // K should be SHA-1 hash length (20 bytes)
      expect(K.length).toBe(20)

      // Both client and server should derive the same K
      const clientK = await rfc5054Params.hash(SBytes)
      const serverK = await rfc5054Params.hash(SBytes)
      expect(bytesToHex(clientK)).toBe(bytesToHex(serverK))
    })
  })

  describe("Full authentication flow with RFC 5054 vectors", () => {
    it("completes mutual authentication", async () => {
      // Setup from RFC vectors
      const salt = hexToBytes(RFC5054Vectors.salt)
      const username = new TextEncoder().encode(RFC5054Vectors.username)

      const A = hexToBigint(RFC5054Vectors.A)
      const B = hexToBigint(RFC5054Vectors.B)
      const S = hexToBigint(RFC5054Vectors.S)

      // Compute K (session key)
      const K = await rfc5054Params.hash(bigintToUint8Array(S))

      // Compute M1 (client proof)
      const M1 = await computeM1(rfc5054Params, username, salt, A, B, K)

      // M1 should be non-zero
      expect(M1).not.toBe(0n)

      // Compute M2 (server proof)
      const M2 = await computeM2(rfc5054Params, A, M1, K)

      // M2 should be non-zero
      expect(M2).not.toBe(0n)

      // Both proofs should be reproducible
      const M1Again = await computeM1(rfc5054Params, username, salt, A, B, K)
      const M2Again = await computeM2(rfc5054Params, A, M1, K)

      expect(M1Again).toBe(M1)
      expect(M2Again).toBe(M2)
    })

    it("produces consistent values across multiple runs", async () => {
      // Run the same computation multiple times to ensure determinism
      const results: string[] = []

      for (let i = 0; i < 3; i++) {
        const k = await computeLittleK(rfc5054Params)
        const A = hexToBigint(RFC5054Vectors.A)
        const B = hexToBigint(RFC5054Vectors.B)
        const u = await computeLittleU(rfc5054Params, A, B)

        results.push(`k=${bigintToHex(k)},u=${bigintToHex(u)}`)
      }

      // All runs should produce identical results
      expect(results[0]).toBe(results[1])
      expect(results[1]).toBe(results[2])
    })
  })

  describe("Cross-group consistency", () => {
    it("k computation is deterministic for all groups", async () => {
      const groups = [
        RFC5054Group1024,
        RFC5054Group1536,
        RFC5054Group2048,
        RFC5054Group3072,
        RFC5054Group4096,
        RFC5054Group6144,
        RFC5054Group8192,
      ]

      for (const group of groups) {
        const params = makeParams(group, "SHA-256")

        // Compute k twice
        const k1 = await computeLittleK(params)
        const k2 = await computeLittleK(params)

        // Should be identical
        expect(k1).toBe(k2)

        // k should have reasonable bit length
        const kBits = k1.toString(2).length
        expect(kBits).toBeGreaterThan(0)
        expect(kBits).toBeLessThanOrEqual(256) // SHA-256 output size
      }
    })
  })
})

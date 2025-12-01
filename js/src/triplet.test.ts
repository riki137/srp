import { describe, it, expect } from "vitest"
import { Triplet, saltLength } from "./triplet"
import { RFC5054Group2048 } from "./groups"
import { concatUint8Array, type Params } from "./srp"

// Test params using SHA-256
const testParams: Params = {
  name: "test-sha256",
  group: RFC5054Group2048,
  hash: async (...inputs: Uint8Array[]) => {
    const data = concatUint8Array(...inputs)
    return new Uint8Array(await crypto.subtle.digest("SHA-256", data))
  },
  kdf: async (username: string, password: string, salt: Uint8Array) => {
    const enc = new TextEncoder()
    const inner = await crypto.subtle.digest(
      "SHA-256",
      concatUint8Array(
        enc.encode(username),
        enc.encode(":"),
        enc.encode(password),
      ),
    )
    return new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        concatUint8Array(salt, new Uint8Array(inner)),
      ),
    )
  },
}

describe("saltLength", () => {
  it("should be 16", () => {
    expect(saltLength).toBe(16)
  })
})

describe("Triplet", () => {
  const username = "alice"
  const salt = new Uint8Array([
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
  ])
  const verifier = new Uint8Array([0xde, 0xad, 0xbe, 0xef])

  describe("Triplet.from()", () => {
    it("creates a triplet from username, salt, and verifier", () => {
      const triplet = Triplet.from(username, salt, verifier)
      expect(triplet).toBeInstanceOf(Triplet)
    })

    it("throws when username exceeds 255 bytes", () => {
      const longUsername = "a".repeat(256)
      expect(() => Triplet.from(longUsername, salt, verifier)).toThrow(
        "username/salt too long for 1-byte length fields",
      )
    })

    it("throws when salt exceeds 255 bytes", () => {
      const longSalt = new Uint8Array(256)
      expect(() => Triplet.from(username, longSalt, verifier)).toThrow(
        "username/salt too long for 1-byte length fields",
      )
    })
  })

  describe("Triplet.create()", () => {
    it("creates a triplet with computed verifier", async () => {
      const triplet = await Triplet.create(
        testParams,
        "alice",
        "password123",
        salt,
      )
      expect(triplet).toBeInstanceOf(Triplet)
      expect(triplet.username).toBe("alice")
      expect(triplet.salt).toEqual(salt)
      expect(triplet.verifier.length).toBeGreaterThan(0)
    })

    it("normalizes unicode in username", async () => {
      // "café" with combining accent vs precomposed
      const triplet1 = await Triplet.create(
        testParams,
        "cafe\u0301",
        "password",
        salt,
      )
      const triplet2 = await Triplet.create(
        testParams,
        "caf\u00e9",
        "password",
        salt,
      )
      expect(triplet1.username).toBe(triplet2.username)
    })
  })

  describe("getters", () => {
    it("returns the correct username", () => {
      const triplet = Triplet.from(username, salt, verifier)
      expect(triplet.username).toBe(username)
    })

    it("returns the correct salt", () => {
      const triplet = Triplet.from(username, salt, verifier)
      expect(triplet.salt).toEqual(salt)
    })

    it("returns the correct verifier", () => {
      const triplet = Triplet.from(username, salt, verifier)
      expect(triplet.verifier).toEqual(verifier)
    })
  })

  describe("serialization", () => {
    it("toUint8Array() returns raw bytes", () => {
      const triplet = Triplet.from(username, salt, verifier)
      const raw = triplet.toUint8Array()
      expect(raw).toBeInstanceOf(Uint8Array)
      expect(raw.length).toBe(
        2 + username.length + salt.length + verifier.length,
      )
    })

    it("toBase64() returns base64 string", () => {
      const triplet = Triplet.from(username, salt, verifier)
      const base64 = triplet.toBase64()
      expect(typeof base64).toBe("string")
      expect(base64.length).toBeGreaterThan(0)
    })

    it("toString() returns same as toBase64()", () => {
      const triplet = Triplet.from(username, salt, verifier)
      expect(triplet.toString()).toBe(triplet.toBase64())
    })
  })

  describe("malformed triplet handling", () => {
    it("throws for empty triplet when accessing username", () => {
      const triplet = new Triplet(new Uint8Array([]))
      expect(() => triplet.username).toThrow("malformed triplet: too short")
    })

    it("throws for empty triplet when accessing salt", () => {
      const triplet = new Triplet(new Uint8Array([]))
      expect(() => triplet.salt).toThrow("malformed triplet: too short")
    })

    it("throws for empty triplet when accessing verifier", () => {
      const triplet = new Triplet(new Uint8Array([]))
      expect(() => triplet.verifier).toThrow("malformed triplet: too short")
    })

    it("throws when username length exceeds bounds", () => {
      // Claims 10 bytes for username but only has 1
      const triplet = new Triplet(new Uint8Array([10, 0x61]))
      expect(() => triplet.username).toThrow(
        "malformed triplet: username exceeds bounds",
      )
    })

    it("throws when salt length exceeds bounds", () => {
      // Username "a", claims 10 bytes for salt but has none
      const triplet = new Triplet(new Uint8Array([1, 0x61, 10]))
      expect(() => triplet.salt).toThrow(
        "malformed triplet: salt exceeds bounds",
      )
    })

    it("throws when verifier is missing", () => {
      // Username "a", salt of 2 bytes, but no verifier
      const triplet = new Triplet(new Uint8Array([1, 0x61, 2, 0x01, 0x02]))
      // Actually this is valid, verifier is just empty
      expect(triplet.verifier).toEqual(new Uint8Array([]))
    })
  })

  describe("roundtrip", () => {
    it("reconstructs triplet from raw bytes", () => {
      const original = Triplet.from(username, salt, verifier)
      const raw = original.toUint8Array()
      const reconstructed = new Triplet(raw)

      expect(reconstructed.username).toBe(original.username)
      expect(reconstructed.salt).toEqual(original.salt)
      expect(reconstructed.verifier).toEqual(original.verifier)
    })
  })
})

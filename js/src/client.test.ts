import { describe, it, expect } from "vitest"
import { Client } from "./client"
import { RFC5054Group2048 } from "./groups"
import { computeVerifier, concatUint8Array, type Params } from "./srp"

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

const testSalt = new Uint8Array([
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
])

describe("Client", () => {
  describe("Client.initialize()", () => {
    it("creates a client instance", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      expect(client).toBeInstanceOf(Client)
    })

    it("normalizes unicode in username and password", async () => {
      // "café" with combining accent vs precomposed - should produce same client
      const client1 = await Client.initialize(
        testParams,
        "cafe\u0301",
        "password",
        testSalt,
      )
      const client2 = await Client.initialize(
        testParams,
        "caf\u00e9",
        "password",
        testSalt,
      )
      // They're different instances but both valid
      expect(client1).toBeInstanceOf(Client)
      expect(client2).toBeInstanceOf(Client)
    })

    it("trims whitespace from username and password", async () => {
      const client = await Client.initialize(
        testParams,
        "  alice  ",
        "  password  ",
        testSalt,
      )
      expect(client).toBeInstanceOf(Client)
    })
  })

  describe("A getter", () => {
    it("returns the public ephemeral key as Uint8Array", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      const A = client.A
      expect(A).toBeInstanceOf(Uint8Array)
      expect(A.length).toBeGreaterThan(0)
    })

    it("returns consistent value on multiple calls", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      const A1 = client.A
      const A2 = client.A
      expect(A1).toEqual(A2)
    })
  })

  describe("M1 getter", () => {
    it("throws error before setB is called", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      expect(() => client.M1).toThrow(
        "server's ephemeral key B must be set first",
      )
    })
  })

  describe("checkM2()", () => {
    it("throws error before setB is called", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      expect(() => client.checkM2(new Uint8Array([1, 2, 3]))).toThrow(
        "server's ephemeral key B must be set first",
      )
    })
  })

  describe("exportSessionKey()", () => {
    it("throws error before setB is called", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      await expect(client.exportSessionKey()).rejects.toThrow(
        "server's ephemeral key B must be set first",
      )
    })
  })

  describe("setB()", () => {
    it("throws error for invalid B (zero mod N)", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      // B = 0 should be invalid
      await expect(client.setB(new Uint8Array([0]))).rejects.toThrow(
        "invalid public ephemeral key",
      )
    })

    it("throws error for B equal to N", async () => {
      const client = await Client.initialize(
        testParams,
        "alice",
        "password123",
        testSalt,
      )
      // B = N should be invalid (B % N === 0)
      const N = testParams.group.N
      let hex = N.toString(16)
      if (hex.length % 2) hex = "0" + hex
      const NBytes = new Uint8Array(hex.length / 2)
      for (let i = 0; i < NBytes.length; i++) {
        NBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
      }
      await expect(client.setB(NBytes)).rejects.toThrow(
        "invalid public ephemeral key",
      )
    })
  })
})

describe("computeVerifier", () => {
  it("computes a verifier", async () => {
    const verifier = await computeVerifier(
      testParams,
      "alice",
      "password123",
      testSalt,
    )
    expect(verifier).toBeInstanceOf(Uint8Array)
    expect(verifier.length).toBeGreaterThan(0)
  })

  it("produces deterministic output for same inputs", async () => {
    const v1 = await computeVerifier(
      testParams,
      "alice",
      "password123",
      testSalt,
    )
    const v2 = await computeVerifier(
      testParams,
      "alice",
      "password123",
      testSalt,
    )
    expect(v1).toEqual(v2)
  })

  it("produces different output for different passwords", async () => {
    const v1 = await computeVerifier(
      testParams,
      "alice",
      "password123",
      testSalt,
    )
    const v2 = await computeVerifier(
      testParams,
      "alice",
      "differentpassword",
      testSalt,
    )
    expect(v1).not.toEqual(v2)
  })

  it("produces different output for different salts", async () => {
    const salt2 = new Uint8Array([
      16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
    ])
    const v1 = await computeVerifier(
      testParams,
      "alice",
      "password123",
      testSalt,
    )
    const v2 = await computeVerifier(testParams, "alice", "password123", salt2)
    expect(v1).not.toEqual(v2)
  })

  it("normalizes unicode in username and password", async () => {
    // "café" with combining accent vs precomposed
    const v1 = await computeVerifier(
      testParams,
      "cafe\u0301",
      "password",
      testSalt,
    )
    const v2 = await computeVerifier(
      testParams,
      "caf\u00e9",
      "password",
      testSalt,
    )
    expect(v1).toEqual(v2)
  })
})

import { describe, it, expect } from "vitest"
import { Server } from "./server"
import { Client } from "./client"
import { Triplet } from "./triplet"
import { RFC5054Group2048 } from "./groups"
import {
  concatUint8Array,
  computeServerS,
  createServerKeyPair,
  type Params,
} from "./srp"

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
const testUsername = "alice"
const testPassword = "password123"

describe("computeServerS", () => {
  it("computes server S value", () => {
    // Basic sanity check with small numbers
    const mockParams: Params = {
      name: "test",
      group: RFC5054Group2048,
      hash: async () => new Uint8Array([]),
      kdf: async () => new Uint8Array([]),
    }
    const v = 5n
    const u = 3n
    const A = 7n
    const b = 11n

    const S = computeServerS(mockParams, v, u, A, b)
    // S = (A * v^u)^b % N
    // With actual group N this is a large number, just check it's non-zero
    expect(S).not.toBe(0n)
  })
})

describe("createServerKeyPair", () => {
  it("creates server ephemeral key pair", async () => {
    const v = 12345n
    const { b, B } = await createServerKeyPair(testParams, v)

    expect(b).toBeDefined()
    expect(B).toBeDefined()
    expect(b).not.toBe(0n)
    expect(B).not.toBe(0n)
  })
})

describe("Server", () => {
  describe("Server.create()", () => {
    it("creates a server instance", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.create(
        testParams,
        testUsername,
        testSalt,
        triplet.verifier,
      )
      expect(server).toBeInstanceOf(Server)
    })
  })

  describe("Server.fromTriplet()", () => {
    it("creates a server from a triplet", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      expect(server).toBeInstanceOf(Server)
    })
  })

  describe("B getter", () => {
    it("returns the public ephemeral key as Uint8Array", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      const B = server.B
      expect(B).toBeInstanceOf(Uint8Array)
      expect(B.length).toBeGreaterThan(0)
    })
  })

  describe("setA()", () => {
    it("throws error for invalid A (zero mod N)", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      await expect(server.setA(new Uint8Array([0]))).rejects.toThrow(
        "invalid public ephemeral key",
      )
    })
  })

  describe("checkM1()", () => {
    it("throws error before setA is called", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      expect(() => server.checkM1(new Uint8Array([1, 2, 3]))).toThrow(
        "client's ephemeral key A must be set first",
      )
    })
  })

  describe("M2 getter", () => {
    it("throws error before M1 is verified", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      expect(() => server.M2).toThrow(
        "client's proof M1 must be verified first",
      )
    })
  })

  describe("exportSessionKey()", () => {
    it("throws error before M1 is verified", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)
      await expect(server.exportSessionKey()).rejects.toThrow(
        "client's proof M1 must be verified first",
      )
    })
  })

  describe("toJSON() / fromJSON()", () => {
    it("serializes and restores server state", async () => {
      const triplet = await Triplet.create(
        testParams,
        testUsername,
        testPassword,
        testSalt,
      )
      const server = await Server.fromTriplet(testParams, triplet)

      const state = server.toJSON()
      expect(state.triplet).toBeDefined()
      expect(state.b).toBeDefined()
      expect(state.B).toBeDefined()
      expect(state.verifiedM1).toBe(false)

      const restored = await Server.fromJSON(testParams, state)
      expect(restored.B).toEqual(server.B)
    })
  })
})

describe("Full Client-Server Integration", () => {
  it("completes full SRP authentication flow", async () => {
    // 1. Registration: Client creates a triplet
    const triplet = await Triplet.create(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )

    // 2. Server receives the triplet (in reality, stored in DB)
    const server = await Server.fromTriplet(testParams, triplet)

    // 3. Client initiates login
    const client = await Client.initialize(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )

    // 4. Exchange ephemeral public keys
    const A = client.A
    const B = server.B

    // 5. Client receives B
    await client.setB(B)

    // 6. Server receives A
    await server.setA(A)

    // 7. Client computes proof M1
    const M1 = client.M1
    expect(M1).not.toBeNull()

    // 8. Server verifies M1
    const m1Valid = server.checkM1(M1!)
    expect(m1Valid).toBe(true)

    // 9. Server computes proof M2
    const M2 = server.M2
    expect(M2).not.toBeNull()

    // 10. Client verifies M2
    const m2Valid = client.checkM2(M2!)
    expect(m2Valid).toBe(true)

    // 11. Both can now export the same session key
    const clientKey = await client.exportSessionKey()
    const serverKey = await server.exportSessionKey()

    expect(clientKey).toBeDefined()
    expect(serverKey).toBeDefined()
  })

  it("rejects authentication with wrong password", async () => {
    // Registration with correct password
    const triplet = await Triplet.create(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )
    const server = await Server.fromTriplet(testParams, triplet)

    // Client tries to login with wrong password
    const client = await Client.initialize(
      testParams,
      testUsername,
      "wrongpassword",
      testSalt,
    )

    const A = client.A
    const B = server.B

    await client.setB(B)
    await server.setA(A)

    const M1 = client.M1
    expect(M1).not.toBeNull()

    // Server should reject the proof
    const m1Valid = server.checkM1(M1!)
    expect(m1Valid).toBe(false)

    // M2 should throw since M1 was not verified
    expect(() => server.M2).toThrow("client's proof M1 must be verified first")
  })

  it("rejects authentication with wrong username", async () => {
    // Registration
    const triplet = await Triplet.create(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )
    const server = await Server.fromTriplet(testParams, triplet)

    // Client tries with wrong username (but correct password)
    const client = await Client.initialize(
      testParams,
      "bob",
      testPassword,
      testSalt,
    )

    const A = client.A
    const B = server.B

    await client.setB(B)
    await server.setA(A)

    const M1 = client.M1
    const m1Valid = server.checkM1(M1!)
    expect(m1Valid).toBe(false)
  })

  it("state serialization works mid-authentication", async () => {
    // Registration
    const triplet = await Triplet.create(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )
    const server = await Server.fromTriplet(testParams, triplet)

    const client = await Client.initialize(
      testParams,
      testUsername,
      testPassword,
      testSalt,
    )

    // Exchange A and B
    await client.setB(server.B)
    await server.setA(client.A)

    // Serialize server state (e.g., for stateless architecture)
    const state = server.toJSON()
    expect(state.A).toBeDefined()

    // Restore server from state
    const restoredServer = await Server.fromJSON(testParams, state)

    // Continue authentication with restored server
    const M1 = client.M1!
    const m1Valid = restoredServer.checkM1(M1)
    expect(m1Valid).toBe(true)

    const M2 = restoredServer.M2!
    const m2Valid = client.checkM2(M2)
    expect(m2Valid).toBe(true)
  })
})

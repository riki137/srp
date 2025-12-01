import { Triplet } from "./triplet"
import {
  nfkd,
  bigintToUint8Array,
  Uint8ArrayToBigint,
  createServerKeyPair,
  isValidEphemeralKey,
  computeLittleU,
  computeServerS,
  computeM1,
  computeM2,
  checkProof,
  type Params,
} from "./srp"

/**
 * State object for serializing/restoring a Server instance.
 */
export interface ServerState {
  triplet: string // base64-encoded triplet
  b: string // hex-encoded private ephemeral
  B: string // hex-encoded public ephemeral
  A?: string // hex-encoded client's public ephemeral (if set)
  verifiedM1: boolean
}

/**
 * SRP server.
 */
export class Server {
  private params: Params
  private triplet: Triplet
  private b: bigint
  private _B: bigint
  private A?: bigint
  private _M1?: bigint
  private _M2?: bigint
  private S?: bigint
  private K?: Uint8Array
  private _verifiedM1: boolean = false

  private constructor(params: Params, triplet: Triplet, b: bigint, B: bigint) {
    this.params = params
    this.triplet = triplet
    this.b = b
    this._B = B
  }

  /**
   * Creates a new Server instance.
   */
  static async create(
    params: Params,
    username: string,
    salt: Uint8Array,
    verifier: Uint8Array,
  ): Promise<Server> {
    const triplet = Triplet.from(nfkd(username), salt, verifier)
    return Server.fromTriplet(params, triplet)
  }

  /**
   * Creates a new Server instance from a Triplet.
   */
  static async fromTriplet(params: Params, triplet: Triplet): Promise<Server> {
    const v = Uint8ArrayToBigint(triplet.verifier)
    const { b, B } = await createServerKeyPair(params, v)
    return new Server(params, triplet, b, B)
  }

  /**
   * Restores a Server instance from a previously saved state.
   */
  static async fromJSON(params: Params, state: ServerState): Promise<Server> {
    // Decode triplet from base64
    const tripletBytes = Uint8Array.from(atob(state.triplet), (c) =>
      c.charCodeAt(0),
    )
    const triplet = new Triplet(tripletBytes)

    const b = BigInt("0x" + state.b)
    const B = BigInt("0x" + state.B)

    const server = new Server(params, triplet, b, B)
    server._verifiedM1 = state.verifiedM1

    // If A was set, restore the session state
    if (state.A) {
      // Pad hex string to even length to avoid dropping the last nibble
      let hex = state.A
      if (hex.length % 2 === 1) {
        hex = "0" + hex
      }
      const ABytes = new Uint8Array(
        hex.match(/.{2}/g)!.map((h) => parseInt(h, 16)),
      )
      await server.setA(ABytes)
      // Restore verifiedM1 after setA (which resets it)
      server._verifiedM1 = state.verifiedM1
    }

    return server
  }

  /**
   * Returns the public ephemeral key of this server.
   */
  get B(): Uint8Array {
    return bigintToUint8Array(this._B)
  }

  /**
   * Configures the client's public ephemeral key.
   * @param A Client's public ephemeral key
   */
  async setA(A: Uint8Array): Promise<void> {
    const ABigint = Uint8ArrayToBigint(A)
    if (!isValidEphemeralKey(this.params, ABigint)) {
      throw new Error("invalid public ephemeral key")
    }

    const v = Uint8ArrayToBigint(this.triplet.verifier)
    const u = await computeLittleU(this.params, ABigint, this._B)
    if (u === 0n) {
      throw new Error('invalid "u" value')
    }

    this.S = computeServerS(this.params, v, u, ABigint, this.b)
    this.K = await this.params.hash(bigintToUint8Array(this.S))

    const enc = new TextEncoder()
    const username = enc.encode(this.triplet.username)

    this._M1 = await computeM1(
      this.params,
      username,
      this.triplet.salt,
      ABigint,
      this._B,
      this.K,
    )
    this._M2 = await computeM2(this.params, ABigint, this._M1, this.K)

    this.A = ABigint
    this._verifiedM1 = false
  }

  /**
   * Checks the validity of the client's proof M1.
   * @param M1
   * @returns true if M1 checks out.
   */
  checkM1(M1: Uint8Array): boolean {
    if (this._M1 === undefined) {
      throw new Error("client's ephemeral key A must be set first")
    }
    const valid = checkProof(this._M1, M1, this.params.group.bitLength)
    this._verifiedM1 = valid
    return valid
  }

  /**
   * Returns the server's proof M2 that should be sent to the client.
   * Only available after checkM1() returns true.
   * @returns M2
   * @throws Error if M1 has not been verified
   */
  get M2(): Uint8Array {
    if (!this._verifiedM1) {
      throw new Error("client's proof M1 must be verified first")
    }
    if (!this._M2) {
      throw new Error("client's ephemeral key A must be set first")
    }
    return bigintToUint8Array(this._M2)
  }

  /**
   * Exports the key shared with the client.
   * Only available after checkM1() returns true.
   * @param alg Key Algorithm
   * @param usages Key usage
   * @returns a ready-to-use CryptoKey.
   */
  async exportSessionKey(
    alg: globalThis.AlgorithmIdentifier = { name: "AES-GCM" },
    usages: globalThis.KeyUsage[] = ["encrypt", "decrypt"],
  ): Promise<CryptoKey> {
    if (!this._verifiedM1) {
      throw new Error("client's proof M1 must be verified first")
    }
    if (this.K === undefined) {
      throw new Error("client's ephemeral key A must be set first")
    }
    return crypto.subtle.importKey(
      "raw",
      this.K.buffer as ArrayBuffer,
      alg,
      false,
      usages,
    )
  }

  /**
   * Serializes the server state for storage.
   * WARNING: The returned state contains sensitive cryptographic
   * material including the user's verifier. It MUST be encrypted
   * before storage or transmission.
   */
  toJSON(): ServerState {
    const state: ServerState = {
      triplet: btoa(String.fromCharCode(...this.triplet.toUint8Array())),
      b: this.b.toString(16),
      B: this._B.toString(16),
      verifiedM1: this._verifiedM1,
    }
    if (this.A !== undefined) {
      state.A = this.A.toString(16)
    }
    return state
  }
}

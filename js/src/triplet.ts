import {
  nfkd,
  b64encode,
  computeVerifier,
  saltLength,
  minSaltLength,
  maxUsernameLength,
  maxPasswordLength,
  type Params,
} from "./srp"

// Re-export constants for convenience
export { saltLength, minSaltLength, maxUsernameLength, maxPasswordLength }

// Triplet structure:
//  +------------------------+
//  | usernameLen (1)        |
//  +------------------------+
//  | username (usernameLen) |
// 	+------------------------+
//  | saltLen (1)            |
// 	+------------------------+
//  | salt (saltLen)         |
// 	+------------------------+
//  | verifier               |
// 	+------------------------+

/**
 * Represents a byte array storing a triplet consisting
 * of the username, salt and verifier associated with
 * a given user.
 */
export class Triplet {
  private dec = new TextDecoder()
  private raw: Uint8Array

  constructor(raw: Uint8Array) {
    this.raw = raw
  }

  /**
   * Assembles a triplet from a username, salt and verifier.
   */
  static from(
    username: string,
    salt: Uint8Array,
    verifier: Uint8Array,
  ): Triplet {
    const userBuf = new TextEncoder().encode(nfkd(username))
    if (userBuf.length > 255 || salt.length > 255) {
      throw new Error("username/salt too long for 1-byte length fields")
    }
    const size = 2 + userBuf.length + salt.length + verifier.length
    const raw = new Uint8Array(size)
    let off = 0
    raw[off++] = userBuf.length
    raw.set(userBuf, off)
    off += userBuf.length
    raw[off++] = salt.length
    raw.set(salt, off)
    off += salt.length
    raw.set(verifier, off)
    return new Triplet(raw)
  }

  /**
   * Creates a new triplet by computing a verifier with the given
   * parameters.
   */
  static async create(
    params: Params,
    username: string,
    password: string,
    salt: Uint8Array = crypto.getRandomValues(new Uint8Array(saltLength)),
  ): Promise<Triplet> {
    const verifier = await computeVerifier(params, username, password, salt)
    return Triplet.from(username, salt, verifier)
  }

  /**
   * Username in the triplet.
   */
  get username(): string {
    if (this.raw.length < 1) {
      throw new Error("malformed triplet: too short")
    }
    const usernameLen = this.raw[0]!
    if (this.raw.length < 1 + usernameLen) {
      throw new Error("malformed triplet: username exceeds bounds")
    }
    return this.dec.decode(this.raw.slice(1, 1 + usernameLen))
  }

  /**
   * Salt in the triplet.
   */
  get salt(): Uint8Array {
    if (this.raw.length < 1) {
      throw new Error("malformed triplet: too short")
    }
    const usernameLen = this.raw[0]!
    if (this.raw.length < usernameLen + 2) {
      throw new Error("malformed triplet: username exceeds bounds")
    }
    const saltLen = this.raw[usernameLen + 1]!
    if (this.raw.length < usernameLen + 2 + saltLen) {
      throw new Error("malformed triplet: salt exceeds bounds")
    }
    return this.raw.slice(usernameLen + 2, usernameLen + 2 + saltLen)
  }

  /**
   * Verifier in the triplet.
   */
  get verifier(): Uint8Array {
    if (this.raw.length < 1) {
      throw new Error("malformed triplet: too short")
    }
    const usernameLen = this.raw[0]!
    if (this.raw.length < usernameLen + 2) {
      throw new Error("malformed triplet: username exceeds bounds")
    }
    const saltLen = this.raw[usernameLen + 1]!
    if (this.raw.length < usernameLen + saltLen + 2) {
      throw new Error("malformed triplet: salt exceeds bounds")
    }
    return this.raw.slice(usernameLen + saltLen + 2)
  }

  /**
   * Returns the triplet as a typed array.
   */
  toUint8Array(): Uint8Array {
    return new Uint8Array(this.raw)
  }

  /**
   * Returns this triplet formatted as a base64 string.
   */
  toBase64(): string {
    return b64encode(this.raw)
  }

  /**
   * Returns this triplet formatted as a base64 string.
   */
  toString(): string {
    return this.toBase64()
  }
}

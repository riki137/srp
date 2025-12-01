import { modPow, gcd } from "bigint-mod-arith"
import type { Group } from "./groups"

/**
 * Default salt length in bytes.
 */
export const saltLength = 16

/**
 * Minimum recommended salt length in bytes.
 */
export const minSaltLength = 8

/**
 * Maximum allowed username length in bytes.
 */
export const maxUsernameLength = 255

/**
 * Maximum allowed password length in bytes to prevent DoS attacks.
 */
export const maxPasswordLength = 1024

/**
 * Returns a new random salt of the default length (16 bytes).
 */
export function generateSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(saltLength))
}

/**
 * Returns a new random salt of the specified length.
 * The length should be at least minSaltLength (8 bytes).
 */
export function generateSaltWithLength(length: number): Uint8Array {
  if (length < minSaltLength) {
    length = minSaltLength
  }
  return crypto.getRandomValues(new Uint8Array(length))
}

/**
 * Holds the parameters the server
 * and client jointly agreed to use.
 */
export interface Params {
  name: string
  group: Group
  hash(...input: Uint8Array[]): Promise<Uint8Array> // eslint-disable-line no-unused-vars
  kdf(username: string, password: string, salt: Uint8Array): Promise<Uint8Array> // eslint-disable-line no-unused-vars
}

/**
 * Normalizes str to a NFKD unicode string,
 * trimmed of leading and trailing spaces.
 */
export function nfkd(str: string): string {
  return str.normalize("NFKD").trim()
}

/**
 * Encode the given bytes to base64.
 */
export const b64encode: (_data: Uint8Array) => string = await (async () => {
  try {
    const { Buffer } = await import("node:buffer")
    return (data: Uint8Array) => {
      return Buffer.from(data).toString("base64")
    }
  } catch {
    return (data: Uint8Array) => {
      const bin = Array.from(data, (b) => String.fromCharCode(b))
      return window.btoa(bin.join(""))
    }
  }
})()

/**
 * Constant-time byte comparison. Defaults to Node's
 * crypto.subtle.timingSafeEqual when available.
 */
export const timingSafeEqual: (a: Uint8Array, b: Uint8Array) => boolean = // eslint-disable-line no-unused-vars
  await (async () => {
    try {
      const crypto = await import("node:crypto")
      const { Buffer } = await import("node:buffer")
      return (a: Uint8Array, b: Uint8Array) => {
        return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))
      }
    } catch {
      return (a: Uint8Array, b: Uint8Array): boolean => {
        if (a.length !== b.length) {
          return false
        }

        let result = 0
        for (let i = 0; i < a.length; i++) {
          result |= a[i]! ^ b[i]!
        }
        return result === 0
      }
    }
  })()

/**
 * Converts a bigint to bytes (BigEndian).
 */
export function bigintToUint8Array(i: bigint): Uint8Array {
  if (i === 0n) return new Uint8Array([0])

  let hex = i.toString(16)
  if (hex.length % 2) {
    hex = "0" + hex // ensure even length
  }

  const bytes = new Uint8Array(hex.length / 2)
  for (let j = 0; j < bytes.length; j++) {
    bytes[j] = parseInt(hex.slice(j * 2, j * 2 + 2), 16)
  }
  return bytes
}

/**
 * Converts bytes to a bigint (BigEndian).
 */
export function Uint8ArrayToBigint(bytes: Uint8Array): bigint {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0"))
  return BigInt(`0x${hex.join("")}`)
}

/**
 * Left-pads arr with zeros until it reaches the given length in bits
 * and returns the result.
 * @param arr Array to pad.
 * @param bits Length in bits
 */
export function pad(arr: Uint8Array, bits: number): Uint8Array {
  const len = bits / 8
  if (arr.length == len) {
    return arr
  }

  const padding = len - arr.length
  if (padding < 0) {
    throw new Error("padding cannot be negative")
  }
  const zeros = new Uint8Array(padding).fill(0)
  return concatUint8Array(zeros, arr)
}

/**
 * Returns the result of a XOR b.
 */
export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) {
    throw new Error("a and b must be of equal length")
  }
  const output = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) {
    output[i] = a[i]! ^ b[i]!
  }
  return output
}

/**
 * Concatenates arrays into a new one.
 */
export function concatUint8Array(...items: Uint8Array[]): Uint8Array {
  const size: number = items.map((v) => v.length).reduce((sum, v) => sum + v)
  const merged = new Uint8Array(size)

  let offset = 0
  for (const arr of items) {
    if (!arr.length) {
      continue
    }
    merged.set(arr, offset)
    offset += arr.length
  }

  return merged
}

/**
 * Computes the value of S as:
 *  S = (B - (k * g ^ x)) ^ (a + (u * x)) % N
 * @returns S
 */
export function computeS(
  params: Params,
  k: bigint,
  x: bigint,
  u: bigint,
  B: bigint,
  a: bigint,
): bigint {
  const { g, N } = params.group
  const product = k * modPow(g, x, N)
  const base = B - product
  const exp = a + u * x
  return modPow(base, exp, N)
}

/**
 * Computes the value of k as:
 *  k = H(N | PAD(g))
 * @param params
 * @returns
 */
export async function computeLittleK(params: Params): Promise<bigint> {
  const N = bigintToUint8Array(params.group.N)
  const g = bigintToUint8Array(params.group.g)
  const k = await params.hash(N, pad(g, params.group.bitLength))
  return Uint8ArrayToBigint(k)
}

/**
 * Computes the value of u as:
 *  u = HASH(PAD(A) | PAD(B))
 */
export async function computeLittleU(
  params: Params,
  A: bigint,
  B: bigint,
): Promise<bigint> {
  const bytesA = pad(bigintToUint8Array(A), params.group.bitLength)
  const bytesB = pad(bigintToUint8Array(B), params.group.bitLength)
  const hash = await params.hash(bytesA, bytesB)
  return Uint8ArrayToBigint(hash)
}

/**
 * Returns false if the public ephemeral key i is invalid.
 */
export function isValidEphemeralKey(params: Params, i: bigint): boolean {
  if (i % params.group.N === 0n) {
    return false
  }

  if (gcd(i, params.group.N) !== 1n) {
    return false
  }

  return true
}

/**
 * Computes M1 as:
 *  M1 = H(H(N) XOR H(g) | H(U) | s | A | B | K)
 */
export async function computeM1(
  params: Params,
  username: Uint8Array,
  salt: Uint8Array,
  A: bigint,
  B: bigint,
  K: Uint8Array,
): Promise<bigint> {
  const { g, N } = params.group
  const [hN, hg, hI] = await Promise.all([
    params.hash(bigintToUint8Array(N)),
    params.hash(bigintToUint8Array(g)),
    params.hash(username),
  ])
  const groupXOR = xorBytes(hN, hg)
  const hash = await params.hash(
    groupXOR,
    hI,
    salt,
    bigintToUint8Array(A),
    bigintToUint8Array(B),
    K,
  )
  return Uint8ArrayToBigint(hash)
}

/**
 * Computes M2 as:
 *  M2 = H(A | M | K)
 */
export async function computeM2(
  params: Params,
  A: bigint,
  M1: bigint,
  K: Uint8Array,
): Promise<bigint> {
  const hash = await params.hash(
    bigintToUint8Array(A),
    bigintToUint8Array(M1),
    K,
  )
  return Uint8ArrayToBigint(hash)
}

/**
 * Performs a time-constant comparison between mx and proof.
 * @returns true if Mx === proof.
 */
export function checkProof(
  mx: bigint,
  proof: Uint8Array,
  bitLen: number,
): boolean {
  const left = pad(bigintToUint8Array(mx), bitLen)
  const right = pad(proof, bitLen)
  return timingSafeEqual(left, right)
}

/**
 * Generates and returns a pair of client ephemeral keys
 * a and A, with a being random, and A as:
 *  A = g^a % N
 */
export function createClientKeyPair(params: Params): {
  a: bigint
  A: bigint
} {
  const minEphemeralKeySize = 32
  let size = params.group.exponent
  if (params.group.exponent < minEphemeralKeySize) {
    size = minEphemeralKeySize
  }

  const a = Uint8ArrayToBigint(crypto.getRandomValues(new Uint8Array(size)))
  const A = modPow(params.group.g, a, params.group.N)
  return {
    a: a,
    A: A,
  }
}

/**
 * Computes a verifier value with the given parameters.
 * @throws Error if username is empty or exceeds maxUsernameLength bytes
 * @throws Error if password is empty or exceeds maxPasswordLength bytes
 * @throws Error if salt is shorter than minSaltLength bytes
 */
export async function computeVerifier(
  params: Params,
  username: string,
  password: string,
  salt: Uint8Array = crypto.getRandomValues(new Uint8Array(saltLength)),
): Promise<Uint8Array> {
  username = nfkd(username)
  password = nfkd(password)

  const enc = new TextEncoder()
  const usernameBytes = enc.encode(username)
  const passwordBytes = enc.encode(password)

  if (usernameBytes.length === 0) {
    throw new Error("username cannot be empty")
  }
  if (usernameBytes.length > maxUsernameLength) {
    throw new Error(
      `username exceeds maximum length of ${maxUsernameLength} bytes`,
    )
  }
  if (passwordBytes.length === 0) {
    throw new Error("password cannot be empty")
  }
  if (passwordBytes.length > maxPasswordLength) {
    throw new Error(
      `password exceeds maximum length of ${maxPasswordLength} bytes`,
    )
  }
  if (salt.length < minSaltLength) {
    throw new Error(`salt must be at least ${minSaltLength} bytes`)
  }

  const x = Uint8ArrayToBigint(await params.kdf(username, password, salt))
  const v = modPow(params.group.g, x, params.group.N)
  return bigintToUint8Array(v)
}

/**
 * Computes the server's value of S as:
 *  S = (A * v^u) ^ b % N
 * @returns S
 */
export function computeServerS(
  params: Params,
  v: bigint,
  u: bigint,
  A: bigint,
  b: bigint,
): bigint {
  const { N } = params.group
  // base = A * v^u
  const base = (A * modPow(v, u, N)) % N
  // S = base ^ b % N
  return modPow(base, b, N)
}

/**
 * Generates and returns a pair of server ephemeral keys
 * b and B, with b being random, and B as:
 *  B = k*v + g^b % N
 */
export async function createServerKeyPair(
  params: Params,
  v: bigint,
): Promise<{ b: bigint; B: bigint }> {
  const minEphemeralKeySize = 32
  let size = params.group.exponent
  if (params.group.exponent < minEphemeralKeySize) {
    size = minEphemeralKeySize
  }

  const k = await computeLittleK(params)
  const b = Uint8ArrayToBigint(crypto.getRandomValues(new Uint8Array(size)))

  const { g, N } = params.group
  // B = k*v + g^b % N
  const term1 = (k * v) % N
  const term2 = modPow(g, b, N)
  const B = (term1 + term2) % N

  return { b: b, B: B }
}

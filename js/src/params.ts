import { concatUint8Array } from "./srp"

/**
 * RFC5054KDF is the KDF defined in RFC5054.
 *
 *   x = SHA(s | SHA(U | ":" | p))
 *
 * @deprecated This KDF function is only provided for compatibility
 * with RFC5054 and for testing purposes. It is not recommended
 * for production use. Instead, use a key derivation function
 * designed for password hashing such as Argon2, Scrypt or PBKDF2.
 */
export async function RFC5054KDF(
  username: string,
  password: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const enc = new TextEncoder()
  const inner = await crypto.subtle.digest(
    "SHA-1",
    enc.encode(`${username}:${password}`),
  )
  const outer = await crypto.subtle.digest(
    "SHA-1",
    concatUint8Array(salt, new Uint8Array(inner)) as Uint8Array<ArrayBuffer>,
  )
  return new Uint8Array(outer)
}

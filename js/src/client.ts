import {
  nfkd,
  bigintToUint8Array,
  Uint8ArrayToBigint,
  createClientKeyPair,
  isValidEphemeralKey,
  computeLittleK,
  computeLittleU,
  computeS,
  computeM1,
  computeM2,
  checkProof,
  minSaltLength,
  maxUsernameLength,
  maxPasswordLength,
  type Params,
} from "./srp"

/**
 * SRP client.
 */
export class Client {
  private enc = new TextEncoder()
  private params: Params
  private username: Uint8Array
  private salt: Uint8Array
  private x: bigint
  private a: bigint
  private _A: bigint
  private B?: bigint
  private _M1?: bigint
  private M2?: bigint
  private S?: bigint
  private K?: Uint8Array

  private constructor(
    params: Params,
    username: string,
    salt: Uint8Array,
    x: bigint,
  ) {
    const { a, A } = createClientKeyPair(params)
    this.a = a
    this._A = A
    this.x = x
    this.params = params
    this.username = this.enc.encode(username)
    this.salt = salt
  }

  /**
   * Initializes a new instance of Client.
   * @throws Error if username is empty or exceeds maxUsernameLength bytes
   * @throws Error if password is empty or exceeds maxPasswordLength bytes
   * @throws Error if salt is shorter than minSaltLength bytes
   */
  static async initialize(
    params: Params,
    username: string,
    password: string,
    salt: Uint8Array,
  ): Promise<Client> {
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
    return new Client(params, username, salt, x)
  }

  /**
   * Represents the public ephemeral key of
   * this client.
   */
  get A(): Uint8Array {
    return bigintToUint8Array(this._A)
  }

  /**
   * Configures the server's public ephemeral key.
   * @param B Server's public ephemeral key
   */
  async setB(B: Uint8Array): Promise<void> {
    this.B = Uint8ArrayToBigint(B)
    if (!isValidEphemeralKey(this.params, this.B)) {
      this.B = undefined
      throw new Error("invalid public ephemeral key")
    }

    const k = await computeLittleK(this.params)
    const u = await computeLittleU(this.params, this._A, this.B)
    if (u === 0n) {
      throw new Error('invalid "u" value')
    }
    this.S = computeS(this.params, k, this.x, u, this.B, this.a)
    this.K = await this.params.hash(bigintToUint8Array(this.S))
    this._M1 = await computeM1(
      this.params,
      this.username,
      this.salt,
      this._A,
      this.B,
      this.K,
    )
    this.M2 = await computeM2(this.params, this._A, this._M1, this.K)
  }

  /**
   * Computes the client's proof M1 that should be sent to the server.
   * @returns M1
   * @throws Error if B has not been set
   */
  get M1(): Uint8Array {
    if (!this._M1) {
      throw new Error("server's ephemeral key B must be set first")
    }
    return bigintToUint8Array(this._M1)
  }

  /**
   * Checks the validity of the server's proof M2.
   * @param M2
   * @returns true if M2 checks out.
   */
  checkM2(M2: Uint8Array): boolean {
    if (this.M2 === undefined) {
      throw new Error("server's ephemeral key B must be set first")
    }
    return checkProof(this.M2, M2, this.params.group.bitLength)
  }

  /**
   * Exports the key shared with the server.
   * @param alg: Key Algorithm
   * @param usage: Key usage
   * @returns a ready-to-use CryptoKey.
   */
  async exportSessionKey(
    alg: globalThis.AlgorithmIdentifier = { name: "AES-GCM" },
    usages: globalThis.KeyUsage[] = ["encrypt", "decrypt"],
  ): Promise<CryptoKey> {
    if (this.K === undefined) {
      throw new Error("server's ephemeral key B must be set first")
    }
    return crypto.subtle.importKey(
      "raw",
      this.K.buffer as ArrayBuffer,
      alg,
      false,
      usages,
    )
  }
}

import { describe, it, expect } from "vitest"
import {
  RFC5054Group1024,
  computeLittleK,
  computeLittleU,
  computeS,
  computeServerS,
  computeVerifier,
  Uint8ArrayToBigint,
  bigintToUint8Array,
  concatUint8Array,
  type Params,
} from "./index"
import { RFC5054KDF } from "./params"

/**
 * RFC 5054 Appendix B test vectors.
 * https://datatracker.ietf.org/doc/html/rfc5054#appendix-B
 */

// Helper to parse hex strings with spaces
function hexToBigint(...lines: string[]): bigint {
  const hex = lines
    .map((str: string) => str.replace(/\s|\r|\n|\t/g, ""))
    .join("")
  return BigInt(`0x${hex}`)
}

function hexToBytes(...lines: string[]): Uint8Array {
  const hex = lines
    .map((str: string) => str.replace(/\s|\r|\n|\t/g, ""))
    .join("")
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

// Test vectors from RFC 5054 Appendix B
const I = "alice"
const P = "password123"

const expectedX = hexToBigint("94B7555A ABE9127C C58CCF49 93DB6CF8 4D16C124")
const expectedSalt = hexToBytes("BEB25379 D1A8581E B5A72767 3A2441EE")
const expectedK = hexToBigint("7556AA04 5AEF2CDD 07ABAF0F 665C3E81 8913186F")
const expectedV = hexToBigint(
  "7E273DE8 696FFC4F 4E337D05 B4B375BE B0DDE156 9E8FA00A 9886D812",
  "9BADA1F1 822223CA 1A605B53 0E379BA4 729FDC59 F105B478 7E5186F5",
  "C671085A 1447B52A 48CF1970 B4FB6F84 00BBF4CE BFBB1681 52E08AB5",
  "EA53D15C 1AFF87B2 B9DA6E04 E058AD51 CC72BFC9 033B564E 26480D78",
  "E955A5E2 9E7AB245 DB2BE315 E2099AFB",
)

const expectedA = hexToBigint(
  "61D5E490 F6F1B795 47B0704C 436F523D D0E560F0 C64115BB 72557EC4",
  "4352E890 3211C046 92272D8B 2D1A5358 A2CF1B6E 0BFCF99F 921530EC",
  "8E393561 79EAE45E 42BA92AE ACED8251 71E1E8B9 AF6D9C03 E1327F44",
  "BE087EF0 6530E69F 66615261 EEF54073 CA11CF58 58F0EDFD FE15EFEA",
  "B349EF5D 76988A36 72FAC47B 0769447B",
)

const expectedB = hexToBigint(
  "BD0C6151 2C692C0C B6D041FA 01BB152D 4916A1E7 7AF46AE1 05393011",
  "BAF38964 DC46A067 0DD125B9 5A981652 236F99D9 B681CBF8 7837EC99",
  "6C6DA044 53728610 D0C6DDB5 8B318885 D7D82C7F 8DEB75CE 7BD4FBAA",
  "37089E6F 9C6059F3 88838E7A 00030B33 1EB76840 910440B1 B27AAEAE",
  "EB4012B7 D7665238 A8E3FB00 4B117B58",
)

const expectedU = hexToBigint("CE38B959 3487DA98 554ED47D 70A7AE5F 462EF019")

const expectedS = hexToBigint(
  "B0DC82BA BCF30674 AE450C02 87745E79 90A3381F 63B387AA F271A10D",
  "233861E3 59B48220 F7C4693C 9AE12B0A 6F67809F 0876E2D0 13800D6C",
  "41BB59B6 D5979B5C 00A172B4 A2A5903A 0BDCAF8A 709585EB 2AFAFA8F",
  "3499B200 210DCC1F 10EB3394 3CD67FC8 8A2F39A4 BE5BEC4E C0A3212D",
  "C346D7E4 74B29EDE 8A469FFE CA686E5A",
)

// Private ephemeral keys from RFC test vectors
const a = hexToBigint(
  "60975527 035CF2AD 1989806F 0407210B C81EDC04 E2762A56 AFD529DD",
  "DA2D4393",
)
const b = hexToBigint(
  "E487CB59 D31AC550 471E81F0 0F6928E0 1DDA08E9 74A004F4 9E61F5D1",
  "05284D20",
)

// RFC5054-compatible params using SHA-1
const rfc5054Params: Params = {
  name: "RFC5054-SHA1-1024",
  group: RFC5054Group1024,
  hash: async (...inputs: Uint8Array[]) => {
    const data = concatUint8Array(...inputs)
    return new Uint8Array(await crypto.subtle.digest("SHA-1", data))
  },
  kdf: RFC5054KDF,
}

describe("RFC 5054 Appendix B Test Vectors", () => {
  it("computes correct x value from KDF", async () => {
    const xBytes = await rfc5054Params.kdf(I, P, expectedSalt)
    const x = Uint8ArrayToBigint(xBytes)
    expect(x).toBe(expectedX)
  })

  it("computes correct k value", async () => {
    const k = await computeLittleK(rfc5054Params)
    expect(k).toBe(expectedK)
  })

  it("computes correct verifier v", async () => {
    const vBytes = await computeVerifier(rfc5054Params, I, P, expectedSalt)
    const v = Uint8ArrayToBigint(vBytes)
    expect(v).toBe(expectedV)
  })

  it("computes correct u value", async () => {
    const u = await computeLittleU(rfc5054Params, expectedA, expectedB)
    expect(u).toBe(expectedU)
  })

  it("computes correct client S value", () => {
    const S = computeS(
      rfc5054Params,
      expectedK,
      expectedX,
      expectedU,
      expectedB,
      a,
    )
    expect(S).toBe(expectedS)
  })

  it("computes correct server S value", () => {
    const S = computeServerS(
      rfc5054Params,
      expectedV,
      expectedU,
      expectedA,
      b,
    )
    expect(S).toBe(expectedS)
  })

  it("client and server compute same S value", () => {
    const clientS = computeS(
      rfc5054Params,
      expectedK,
      expectedX,
      expectedU,
      expectedB,
      a,
    )
    const serverS = computeServerS(
      rfc5054Params,
      expectedV,
      expectedU,
      expectedA,
      b,
    )
    expect(clientS).toBe(serverS)
  })
})

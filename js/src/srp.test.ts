import { describe, it, expect } from "vitest"
import {
  nfkd,
  bigintToUint8Array,
  Uint8ArrayToBigint,
  pad,
  xorBytes,
  concatUint8Array,
  isValidEphemeralKey,
  type Params,
} from "./srp"
import {
  RFC5054Group1024,
  RFC5054Group1536,
  RFC5054Group2048,
  RFC5054Group3072,
  RFC5054Group4096,
  RFC5054Group6144,
  RFC5054Group8192,
  RFC5054Groups,
} from "./groups"

describe("nfkd", () => {
  it("normalizes unicode strings to NFKD form", () => {
    // "café" with combining accent vs precomposed
    const withCombining = "cafe\u0301" // e + combining acute
    const precomposed = "caf\u00e9" // é as single char

    expect(nfkd(withCombining)).toBe(nfkd(precomposed))
  })

  it("trims leading and trailing whitespace", () => {
    expect(nfkd("  hello  ")).toBe("hello")
    expect(nfkd("\t\nworld\t\n")).toBe("world")
  })

  it("handles empty strings", () => {
    expect(nfkd("")).toBe("")
    expect(nfkd("   ")).toBe("")
  })
})

describe("bigintToUint8Array", () => {
  it("converts 0n to [0]", () => {
    expect(bigintToUint8Array(0n)).toEqual(new Uint8Array([0]))
  })

  it("converts small bigints correctly", () => {
    expect(bigintToUint8Array(1n)).toEqual(new Uint8Array([1]))
    expect(bigintToUint8Array(255n)).toEqual(new Uint8Array([255]))
    expect(bigintToUint8Array(256n)).toEqual(new Uint8Array([1, 0]))
  })

  it("converts large bigints correctly", () => {
    const large = 0xdeadbeefcafen
    const result = bigintToUint8Array(large)
    expect(result).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]))
  })
})

describe("Uint8ArrayToBigint", () => {
  it("converts [0] to 0n", () => {
    expect(Uint8ArrayToBigint(new Uint8Array([0]))).toBe(0n)
  })

  it("converts small arrays correctly", () => {
    expect(Uint8ArrayToBigint(new Uint8Array([1]))).toBe(1n)
    expect(Uint8ArrayToBigint(new Uint8Array([255]))).toBe(255n)
    expect(Uint8ArrayToBigint(new Uint8Array([1, 0]))).toBe(256n)
  })

  it("roundtrips with bigintToUint8Array", () => {
    const values = [0n, 1n, 255n, 256n, 0xdeadbeefn, 0xfffffffffffffffffn]
    for (const v of values) {
      expect(Uint8ArrayToBigint(bigintToUint8Array(v))).toBe(v)
    }
  })
})

describe("pad", () => {
  it("pads array to specified bit length", () => {
    const arr = new Uint8Array([1, 2, 3])
    const padded = pad(arr, 64) // 64 bits = 8 bytes
    expect(padded.length).toBe(8)
    expect(padded).toEqual(new Uint8Array([0, 0, 0, 0, 0, 1, 2, 3]))
  })

  it("returns original if already correct length", () => {
    const arr = new Uint8Array([1, 2, 3, 4])
    const padded = pad(arr, 32) // 32 bits = 4 bytes
    expect(padded).toEqual(arr)
  })

  it("throws if array is larger than target", () => {
    const arr = new Uint8Array([1, 2, 3, 4, 5])
    expect(() => pad(arr, 32)).toThrow("padding cannot be negative")
  })
})

describe("xorBytes", () => {
  it("XORs two arrays of equal length", () => {
    const a = new Uint8Array([0xff, 0x00, 0xaa])
    const b = new Uint8Array([0x00, 0xff, 0x55])
    const result = xorBytes(a, b)
    expect(result).toEqual(new Uint8Array([0xff, 0xff, 0xff]))
  })

  it("throws if arrays have different lengths", () => {
    const a = new Uint8Array([1, 2, 3])
    const b = new Uint8Array([1, 2])
    expect(() => xorBytes(a, b)).toThrow("a and b must be of equal length")
  })

  it("XOR with self produces zeros", () => {
    const a = new Uint8Array([0xde, 0xad, 0xbe, 0xef])
    const result = xorBytes(a, a)
    expect(result).toEqual(new Uint8Array([0, 0, 0, 0]))
  })
})

describe("concatUint8Array", () => {
  it("concatenates multiple arrays", () => {
    const a = new Uint8Array([1, 2])
    const b = new Uint8Array([3, 4])
    const c = new Uint8Array([5])
    const result = concatUint8Array(a, b, c)
    expect(result).toEqual(new Uint8Array([1, 2, 3, 4, 5]))
  })

  it("handles empty arrays", () => {
    const a = new Uint8Array([1, 2])
    const b = new Uint8Array([])
    const c = new Uint8Array([3])
    const result = concatUint8Array(a, b, c)
    expect(result).toEqual(new Uint8Array([1, 2, 3]))
  })

  it("handles single array", () => {
    const a = new Uint8Array([1, 2, 3])
    const result = concatUint8Array(a)
    expect(result).toEqual(new Uint8Array([1, 2, 3]))
  })
})

describe("isValidEphemeralKey", () => {
  const mockParams: Params = {
    name: "test",
    group: RFC5054Group2048,
    hash: async () => new Uint8Array([]),
    kdf: async () => new Uint8Array([]),
  }

  it("returns false for 0", () => {
    expect(isValidEphemeralKey(mockParams, 0n)).toBe(false)
  })

  it("returns false for N (B % N === 0)", () => {
    expect(isValidEphemeralKey(mockParams, mockParams.group.N)).toBe(false)
  })

  it("returns false for 2N", () => {
    expect(isValidEphemeralKey(mockParams, mockParams.group.N * 2n)).toBe(false)
  })

  it("returns true for valid ephemeral keys", () => {
    expect(isValidEphemeralKey(mockParams, 2n)).toBe(true)
    expect(isValidEphemeralKey(mockParams, 12345n)).toBe(true)
  })
})

describe("RFC5054 Groups", () => {
  describe("RFC5054Groups mapping", () => {
    it("maps group ID '2' to 1024-bit group", () => {
      expect(RFC5054Groups["2"]).toBe(RFC5054Group1024)
    })

    it("maps group ID '5' to 1536-bit group", () => {
      expect(RFC5054Groups["5"]).toBe(RFC5054Group1536)
    })

    it("maps group ID '14' to 2048-bit group", () => {
      expect(RFC5054Groups["14"]).toBe(RFC5054Group2048)
    })

    it("maps group ID '15' to 3072-bit group", () => {
      expect(RFC5054Groups["15"]).toBe(RFC5054Group3072)
    })

    it("maps group ID '16' to 4096-bit group", () => {
      expect(RFC5054Groups["16"]).toBe(RFC5054Group4096)
    })

    it("maps group ID '17' to 6144-bit group", () => {
      expect(RFC5054Groups["17"]).toBe(RFC5054Group6144)
    })

    it("maps group ID '18' to 8192-bit group", () => {
      expect(RFC5054Groups["18"]).toBe(RFC5054Group8192)
    })
  })

  describe("Group properties", () => {
    const groups = [
      {
        group: RFC5054Group1024,
        id: "2",
        bitLength: 1024,
        g: 2n,
        exponent: 32,
      },
      {
        group: RFC5054Group1536,
        id: "5",
        bitLength: 1536,
        g: 2n,
        exponent: 23,
      },
      {
        group: RFC5054Group2048,
        id: "14",
        bitLength: 2048,
        g: 2n,
        exponent: 27,
      },
      {
        group: RFC5054Group3072,
        id: "15",
        bitLength: 3072,
        g: 5n,
        exponent: 32,
      },
      {
        group: RFC5054Group4096,
        id: "16",
        bitLength: 4096,
        g: 5n,
        exponent: 38,
      },
      {
        group: RFC5054Group6144,
        id: "17",
        bitLength: 6144,
        g: 5n,
        exponent: 43,
      },
      {
        group: RFC5054Group8192,
        id: "18",
        bitLength: 8192,
        g: 19n,
        exponent: 48,
      },
    ]

    for (const { group, id, bitLength, g, exponent } of groups) {
      describe(`RFC5054Group${bitLength}`, () => {
        it(`has id '${id}'`, () => {
          expect(group.id).toBe(id)
        })

        it(`has bitLength ${bitLength}`, () => {
          expect(group.bitLength).toBe(bitLength)
        })

        it(`has generator ${g}`, () => {
          expect(group.g).toBe(g)
        })

        it(`has exponent ${exponent}`, () => {
          expect(group.exponent).toBe(exponent)
        })

        it("has N with correct bit length", () => {
          const nBitLength = group.N.toString(2).length
          // N should be close to bitLength (within a few bits)
          expect(nBitLength).toBeGreaterThanOrEqual(bitLength - 8)
          expect(nBitLength).toBeLessThanOrEqual(bitLength)
        })
      })
    }
  })
})

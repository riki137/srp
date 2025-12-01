// Re-export everything from submodules
export * from "./groups"
export * from "./srp"
export * from "./params"
export * from "./triplet"
export * from "./client"
export * from "./server"

// Import for default export
import { Client } from "./client"
import { Server } from "./server"
import {
  computeVerifier,
  generateSalt,
  generateSaltWithLength,
  saltLength,
  minSaltLength,
  maxUsernameLength,
  maxPasswordLength,
  type Params,
} from "./srp"
import { Triplet } from "./triplet"

const api: {
  Client: typeof Client
  Server: typeof Server
  computeVerifier: typeof computeVerifier
  Triplet: typeof Triplet
  generateSalt: typeof generateSalt
  generateSaltWithLength: typeof generateSaltWithLength
  saltLength: number
  minSaltLength: number
  maxUsernameLength: number
  maxPasswordLength: number
} = {
  Client: Client,
  Server: Server,
  computeVerifier: computeVerifier,
  Triplet: Triplet,
  generateSalt: generateSalt,
  generateSaltWithLength: generateSaltWithLength,
  saltLength: saltLength,
  minSaltLength: minSaltLength,
  maxUsernameLength: maxUsernameLength,
  maxPasswordLength: maxPasswordLength,
}

export default api
export type { Params }

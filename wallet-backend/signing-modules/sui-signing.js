import { readFile } from "node:fs/promises";
import {
  scryptSync,
  createDecipheriv,
} from "node:crypto";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";

function decryptSecret(encrypted, password) {
  if (
    encrypted?.algorithm !== "aes-256-gcm" ||
    encrypted?.kdf !== "scrypt"
  ) {
    throw new Error("Unsupported keystore encryption format.");
  }

  const salt = Buffer.from(encrypted.salt, "base64");
  const iv = Buffer.from(encrypted.iv, "base64");
  const authTag = Buffer.from(encrypted.authTag, "base64");
  const ciphertext = Buffer.from(encrypted.ciphertext, "base64");
  const key = scryptSync(password, salt, 32);

  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);

  return Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);
}

export async function signSUI({
  password,
  transactionBytesBase64,
  keystorePath = "./sui-signing-keystore.json",
}) {
  if (!password) {
    throw new Error("Keystore password is required.");
  }

  if (!transactionBytesBase64) {
    throw new Error("Transaction bytes are required.");
  }

  const keystore = JSON.parse(
    await readFile(keystorePath, "utf8")
  );

  if (
    keystore.network !== "SUI" ||
    keystore.scheme !== "ED25519" ||
    !keystore.encryptedPrivateKey
  ) {
    throw new Error("Invalid SUI keystore.");
  }

  const secretKey = decryptSecret(
    keystore.encryptedPrivateKey,
    password
  );

  const keypair = Ed25519Keypair.fromSecretKey(
    new Uint8Array(secretKey)
  );

  if (keypair.toSuiAddress() !== keystore.address) {
    throw new Error("Keystore address verification failed.");
  }

  const transactionBytes = Uint8Array.from(
    Buffer.from(transactionBytesBase64, "base64")
  );

  const result = await keypair.signTransaction(transactionBytes);

  return {
    network: "SUI",
    signerAddress: keystore.address,
    transactionBytes: result.bytes,
    signature: result.signature,
  };
}
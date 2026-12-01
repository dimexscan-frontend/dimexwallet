"use strict";

// Tezos transaction signing module.
// Signs operation bytes prepared by the existing backend.
// This module does NOT build or broadcast the transaction.

const { InMemorySigner } = require("@taquito/signer");
const {
  scryptSync,
  createDecipheriv
} = require("node:crypto");
const { readFile } = require("node:fs/promises");

function decryptSecret(encrypted, password) {
  if (
    encrypted?.algorithm !== "aes-256-gcm" ||
    encrypted?.kdf !== "scrypt"
  ) {
    throw new Error("Unsupported keystore encryption format");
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
    decipher.final()
  ]).toString("utf8");
}

async function signXtz({
  operationBytes,
  password,
  watermark,
  keystorePath = "./tezos-signing-keystore.json"
}) {
  if (
    typeof operationBytes !== "string" ||
    !/^(?:[0-9a-fA-F]{2})+$/.test(operationBytes)
  ) {
    throw new Error("Tezos operation bytes are missing or invalid");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Keystore password is required");
  }

  const keystore = JSON.parse(
    await readFile(keystorePath, "utf8")
  );

  if (
    keystore.networkId !== "tezos" ||
    !keystore.encryptedSecretKey
  ) {
    throw new Error("Invalid Tezos keystore");
  }

  let secretKey;

  try {
    secretKey = decryptSecret(keystore.encryptedSecretKey, password);
  } catch {
    throw new Error("Could not decrypt Tezos keystore; check the password");
  }

  let signer;

  try {
    signer = await InMemorySigner.fromSecretKey(secretKey);
  } catch {
    throw new Error("Invalid Tezos secret key in keystore");
  }

  let signed;

  try {
    signed = await signer.sign(
      operationBytes,
      watermark ? Buffer.from(watermark, "hex") : undefined
    );
  } catch {
    throw new Error("Tezos operation signing failed");
  }

  if (!signed || !signed.sig || !signed.sbytes) {
    throw new Error("Tezos signature was not created");
  }

  return {
    networkId: "tezos",
    signature: signed.sig,
    signedOperationBytes: signed.sbytes,
    status: "signed"
  };
}

module.exports = { signXtz };
import { Address, Secp256k1, Transaction } from "@vechain/sdk-core";
import readlineSync from "readline-sync";
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
} from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const KEYSTORE_FILE = resolve("vet-signing-keystore.json");
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;

function askPassword(prompt) {
  const password = readlineSync.question(prompt, { hideEchoBack: true });
  if (password.length < 12) {
    throw new Error("Password குறைந்தது 12 characters இருக்க வேண்டும்.");
  }
  return password;
}

function deriveEncryptionKey(password, salt) {
  return scryptSync(password, salt, KEY_BYTES);
}

function encryptPrivateKey(privateKeyHex, password) {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const encryptionKey = deriveEncryptionKey(password, salt);
  const cipher = createCipheriv("aes-256-gcm", encryptionKey, iv);

  const ciphertext = Buffer.concat([
    cipher.update(privateKeyHex, "utf8"),
    cipher.final(),
  ]);

  return {
    version: 1,
    coin: "VET",
    network: "VeChainThor",
    kdf: "scrypt",
    cipher: "aes-256-gcm",
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    ciphertext: ciphertext.toString("hex"),
  };
}

function decryptPrivateKey(keystore, password) {
  if (
    keystore.coin !== "VET" ||
    keystore.cipher !== "aes-256-gcm" ||
    keystore.kdf !== "scrypt"
  ) {
    throw new Error("இந்த keystore VET format-க்கு பொருந்தவில்லை.");
  }

  const salt = Buffer.from(keystore.salt, "hex");
  const iv = Buffer.from(keystore.iv, "hex");
  const authTag = Buffer.from(keystore.authTag, "hex");
  const ciphertext = Buffer.from(keystore.ciphertext, "hex");
  const encryptionKey = deriveEncryptionKey(password, salt);
  const decipher = createDecipheriv("aes-256-gcm", encryptionKey, iv);

  decipher.setAuthTag(authTag);

  return Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]).toString("utf8");
}

async function createWallet() {
  if (existsSync(KEYSTORE_FILE)) {
    throw new Error(
      `${KEYSTORE_FILE} ஏற்கனவே உள்ளது. அதை overwrite செய்யாமல் நிறுத்துகிறேன்.`
    );
  }

  const password = askPassword("புதிய keystore password: ");
  const confirmPassword = readlineSync.question(
    "Password-ஐ மீண்டும் உள்ளிடவும்: ",
    { hideEchoBack: true }
  );

  if (password !== confirmPassword) {
    throw new Error("Password-கள் ஒன்றாக இல்லை.");
  }

  const privateKey = await Secp256k1.generatePrivateKey();
  const address = Address.ofPrivateKey(privateKey).toString();
  const privateKeyHex = Buffer.from(privateKey).toString("hex");
  const keystore = encryptPrivateKey(privateKeyHex, password);

  writeFileSync(KEYSTORE_FILE, JSON.stringify(keystore, null, 2), {
    flag: "wx",
    mode: 0o600,
  });

  console.log("\nVET wallet உருவாக்கப்பட்டது.");
  console.log("Public address:", address);
  console.log("Encrypted keystore:", KEYSTORE_FILE);
  console.log("Private key keystore-ல் encrypted-ஆக சேமிக்கப்பட்டது.");
  console.log("Password அல்லது private key-ஐ யாரிடமும் பகிர வேண்டாம்.");
}

async function signTransaction() {
  if (!existsSync(KEYSTORE_FILE)) {
    throw new Error("Keystore இல்லை. முதலில் create command இயக்கவும்.");
  }

  const inputFile = resolve("unsigned-tx.hex");
  const outputFile = resolve("signed-tx.hex");

  if (!existsSync(inputFile)) {
    throw new Error(
      "unsigned-tx.hex இல்லை. Sign செய்ய வேண்டிய unsigned VeChain transaction hex-ஐ அந்த file-ல் வைக்கவும்."
    );
  }

  const password = askPassword("Keystore password: ");
  const keystore = JSON.parse(readFileSync(KEYSTORE_FILE, "utf8"));
  const privateKeyHex = decryptPrivateKey(keystore, password);
  const privateKey = Uint8Array.from(Buffer.from(privateKeyHex, "hex"));

  const rawHex = readFileSync(inputFile, "utf8").trim().replace(/^0x/i, "");

  if (!/^[0-9a-fA-F]+$/.test(rawHex) || rawHex.length % 2 !== 0) {
    throw new Error("unsigned-tx.hex-ல் valid hex bytes இருக்க வேண்டும்.");
  }

  const unsignedTransaction = Transaction.decode(
    Uint8Array.from(Buffer.from(rawHex, "hex")),
    false
  );

  const signedTransaction = unsignedTransaction.sign(privateKey);
  const signedHex = Buffer.from(signedTransaction.encoded).toString("hex");

  writeFileSync(outputFile, `0x${signedHex}\n`, {
    flag: "w",
    mode: 0o600,
  });

  console.log("\nTransaction local-ஆக sign செய்யப்பட்டது.");
  console.log("Signed transaction:", outputFile);
  console.log("இது network-க்கு broadcast செய்யப்படவில்லை.");
}

const command = process.argv[2];

try {
  if (command === "create") {
    await createWallet();
  } else if (command === "sign") {
    await signTransaction();
  } else {
    console.log("Commands:");
    console.log("  node vet-wallet.mjs create");
    console.log("  node vet-wallet.mjs sign");
  }
} catch (error) {
  console.error("Error:", error.message);
  process.exitCode = 1;
}
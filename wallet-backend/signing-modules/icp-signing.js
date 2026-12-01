import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const KEYSTORE_FILE = path.join(__dirname, "icp-signing-keystore.json");

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Run this script directly in an interactive terminal."));
      return;
    }

    let value = "";
    let finished = false;

    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    function finish(error) {
      if (finished) return;
      finished = true;

      process.stdin.removeListener("data", onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdout.write("\n");

      if (error) reject(error);
      else resolve(value);
    }

    function onData(chunk) {
      for (const char of chunk) {
        if (char === "\u0003") {
          finish(new Error("Cancelled."));
          return;
        }

        if (char === "\r" || char === "\n") {
          finish();
          return;
        }

        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          continue;
        }

        if (char >= " ") value += char;
      }
    }

    process.stdin.on("data", onData);
  });
}

function encryptIdentity(identityJson, password, salt) {
  const key = crypto.scryptSync(password, salt, 32, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const ciphertext = Buffer.concat([
    cipher.update(identityJson, "utf8"),
    cipher.final()
  ]);

  return {
    cipher: "aes-256-gcm",
    kdf: "scrypt",
    kdfParams: {
      N: 16384,
      r: 8,
      p: 1,
      dkLen: 32
    },
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    ciphertext: ciphertext.toString("hex")
  };
}

async function main() {
  if (fs.existsSync(KEYSTORE_FILE)) {
    throw new Error(
      `Keystore already exists: ${KEYSTORE_FILE}\n` +
      "It was not overwritten. Move or rename it before creating another."
    );
  }

  const password = await readHidden("Create ICP keystore password: ");
  const repeatPassword = await readHidden("Repeat ICP keystore password: ");

  if (password.length < 12) {
    throw new Error("Password must be at least 12 characters long.");
  }

  if (password !== repeatPassword) {
    throw new Error("Passwords do not match.");
  }

  const identity = Ed25519KeyIdentity.generate();
  const principal = identity.getPrincipal().toText();
  const identityJson = JSON.stringify(identity.toJSON());

  const salt = crypto.randomBytes(32);
  const encryptedIdentity = encryptIdentity(identityJson, password, salt);

  const keystore = {
    version: 1,
    coin: "Internet Computer",
    network: "mainnet",
    principal,
    crypto: encryptedIdentity
  };

  fs.writeFileSync(KEYSTORE_FILE, JSON.stringify(keystore, null, 2), {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600
  });

  console.log("ICP signing identity keystore created.");
  console.log(`ICP Principal: ${principal}`);
  console.log(`Keystore file: ${KEYSTORE_FILE}`);
  console.log("Private identity and password were not displayed.");
}

main().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});
"use strict";

// Solana wallet keystore + address + transaction signing.
// This file does not broadcast transactions.

const {
  Keypair,
  Transaction,
  VersionedTransaction
} = require("@solana/web3.js");

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const NETWORK_ID = "solana";
const KEYSTORE_PATH = path.join(__dirname, "solana-signing-keystore.json");

// Password input is hidden while typing.
function askHiddenPassword(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("Run this script in a terminal"));
      return;
    }

    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    let password = "";

    function cleanup() {
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdin.removeListener("data", onData);
      process.stdout.write("\n");
    }

    function onData(char) {
      if (char === "\u0003") {
        cleanup();
        reject(new Error("Cancelled"));
        return;
      }

      if (char === "\r" || char === "\n") {
        cleanup();
        resolve(password);
        return;
      }

      if (char === "\u007f" || char === "\b") {
        password = password.slice(0, -1);
        return;
      }

      password += char;
    }

    process.stdin.on("data", onData);
  });
}

function encryptSecretKey(secretKey, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(secretKey)),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedSecretKey: encrypted.toString("hex")
  };
}

function decryptSecretKey(data, password) {
  if (data.network !== NETWORK_ID) {
    throw new Error("Keystore network is not Solana");
  }

  const key = crypto.scryptSync(
    password,
    Buffer.from(data.salt, "hex"),
    32
  );

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(data.iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(data.authTag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(data.encryptedSecretKey, "hex")),
    decipher.final()
  ]);
}

function getPublicInfo(keypair) {
  return {
    networkId: NETWORK_ID,
    address: keypair.publicKey.toBase58(),
    publicKey: keypair.publicKey.toBase58()
  };
}

async function unlockOrCreateSolana(password) {
  let keypair;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const secretKey = decryptSecretKey(keystore, password);
    keypair = Keypair.fromSecretKey(new Uint8Array(secretKey));
  } else {
    keypair = Keypair.generate();

    const keystore = encryptSecretKey(keypair.secretKey, password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { mode: 0o600, flag: "wx" }
    );

    created = true;
  }

  return {
    keypair,
    created,
    ...getPublicInfo(keypair)
  };
}

/**
 * Sign a prepared Solana transaction using the encrypted keystore.
 * This function does not broadcast the transaction.
 */
async function signSolana({ transactionBase64, password }) {
  if (
    typeof transactionBase64 !== "string" ||
    !transactionBase64.trim()
  ) {
    throw new Error("Solana unsigned transaction is missing");
  }

  const keystore = JSON.parse(
    fs.readFileSync(KEYSTORE_PATH, "utf8")
  );

  const secretKey = decryptSecretKey(keystore, password);
  const keypair = Keypair.fromSecretKey(new Uint8Array(secretKey));

  const transactionBytes = Buffer.from(
    transactionBase64.trim(),
    "base64"
  );

  if (transactionBytes.length === 0) {
    throw new Error("Invalid Solana transaction Base64");
  }

  let signedTransaction;
  let isVersioned = false;

  // Try versioned transaction parsing first.
  try {
    signedTransaction =
      VersionedTransaction.deserialize(transactionBytes);
    isVersioned = true;
  } catch {
    // If it is not versioned, parse as a legacy transaction.
    try {
      signedTransaction = Transaction.from(transactionBytes);
    } catch {
      throw new Error("Invalid Solana transaction");
    }
  }

  try {
    if (isVersioned) {
      signedTransaction.sign([keypair]);
    } else {
      signedTransaction.partialSign(keypair);
    }
  } catch {
    throw new Error(
      "Solana signing failed: this key may not be a required signer"
    );
  }

  let serialized;

  try {
    serialized = isVersioned
      ? signedTransaction.serialize()
      : signedTransaction.serialize({
          requireAllSignatures: false,
          verifySignatures: false
        });
  } catch {
    throw new Error("Signed Solana transaction could not be serialized");
  }

  return {
    ...getPublicInfo(keypair),
    signedTransactionBase64: Buffer.from(serialized).toString("base64"),
    status: "signed"
  };
}

async function main() {
  const password = await askHiddenPassword(
    "Solana keystore password: "
  );

  if (password.length < 12) {
    throw new Error("Password must contain at least 12 characters");
  }

  const wallet = await unlockOrCreateSolana(password);

  console.log(
    wallet.created
      ? "New Solana signing key created."
      : "Existing Solana signing key unlocked."
  );

  console.log("Solana address:", wallet.address);
  console.log("Solana public key:", wallet.publicKey);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("Solana error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateSolana,
  signSolana
};
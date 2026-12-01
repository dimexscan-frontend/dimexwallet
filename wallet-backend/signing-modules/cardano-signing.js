"use strict";

// Cardano keystore + address + transaction signing.
// Creates a new signing key once, encrypts it with a password,
// and signs prepared transactions locally. It does NOT broadcast.

const Cardano = require("@emurgo/cardano-serialization-lib-nodejs");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const readline = require("readline");

const NETWORK_ID = 1; // Cardano mainnet
const KEYSTORE_PATH = path.join(__dirname, "cardano-signing-keystore.json");

function askPassword(prompt) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  return new Promise((resolve) => {
    rl.question(prompt, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

function encryptKey(privateKeyBech32, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(privateKeyBech32, "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: "cardano",
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedKey: encrypted.toString("hex")
  };
}

function decryptKey(keystore, password) {
  if (keystore.network !== "cardano") {
    throw new Error("Keystore network is not Cardano");
  }

  const key = crypto.scryptSync(
    password,
    Buffer.from(keystore.salt, "hex"),
    32
  );

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(keystore.iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(keystore.authTag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(keystore.encryptedKey, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function getAddress(privateKey) {
  const credential = Cardano.Credential.from_keyhash(
    privateKey.to_public().hash()
  );

  return Cardano.EnterpriseAddress
    .new(NETWORK_ID, credential)
    .to_address()
    .to_bech32();
}

async function unlockOrCreateCardano(password) {
  let privateKey;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const privateKeyBech32 = decryptKey(keystore, password);
    privateKey = Cardano.PrivateKey.from_bech32(privateKeyBech32);
  } else {
    privateKey = Cardano.PrivateKey.generate_ed25519();

    const privateKeyBech32 = privateKey.to_bech32();
    const keystore = encryptKey(privateKeyBech32, password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { flag: "wx", mode: 0o600 }
    );

    created = true;
  }

  return {
    privateKey,
    created,
    address: getAddress(privateKey),
    publicKey: Buffer.from(privateKey.to_public().as_bytes()).toString("hex")
  };
}

/**
 * Sign a prepared Cardano transaction using the encrypted keystore.
 * Pass the keystore password at runtime.
 */
async function signAda({
  unsignedTransactionHex,
  password
}) {
  if (
    typeof unsignedTransactionHex !== "string" ||
    !/^(?:[0-9a-fA-F]{2})+$/.test(unsignedTransactionHex)
  ) {
    throw new Error("Cardano unsigned transaction hex is missing or invalid");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Cardano keystore password is missing");
  }

  let privateKey;
  let transaction;

  try {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    privateKey = Cardano.PrivateKey.from_bech32(
      decryptKey(keystore, password)
    );

    transaction = Cardano.Transaction.from_bytes(
      Buffer.from(unsignedTransactionHex, "hex")
    );
  } catch {
    throw new Error("Could not unlock Cardano keystore or parse transaction");
  }

  let witness;

  try {
    witness = Cardano.make_vkey_witness(
      transaction.body(),
      privateKey
    );
  } catch {
    throw new Error("Cardano transaction signing failed");
  }

  const witnessSet = transaction.witness_set();
  let vkeyWitnesses = witnessSet.vkeys();

  if (!vkeyWitnesses) {
    vkeyWitnesses = Cardano.Vkeywitnesses.new();
  }

  vkeyWitnesses.add(witness);
  witnessSet.set_vkeys(vkeyWitnesses);

  const signedTransaction = Cardano.Transaction.new(
    transaction.body(),
    witnessSet,
    transaction.auxiliary_data()
  );

  return {
    networkId: "cardano",
    signedTransactionHex: Buffer
      .from(signedTransaction.to_bytes())
      .toString("hex"),
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askPassword("Cardano keystore password: ");
  } else {
    password = await askPassword("Create Cardano keystore password: ");

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askPassword(
      "Repeat Cardano keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const result = await unlockOrCreateCardano(password);

  console.log(
    result.created
      ? "New Cardano signing key created."
      : "Existing Cardano signing key unlocked."
  );

  console.log("Cardano address:", result.address);
  console.log("Cardano public key:", result.publicKey);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("Cardano error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateCardano,
  signAda
};

// Run in PowerShell:
// node "C:\DimeX-Admin\non-evm-signing\cardano-signing.js"
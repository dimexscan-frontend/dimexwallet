"use strict";

// Polkadot signing keystore generator.
// Creates a new sr25519 account, encrypts its JSON keystore,
// and prints the address. Password input is hidden.

const fs = require("fs");
const path = require("path");
const { Keyring } = require("@polkadot/keyring");
const { cryptoWaitReady, mnemonicGenerate } = require("@polkadot/util-crypto");

const KEYSTORE_PATH = path.join(__dirname, "polkadot-signing-keystore.json");

// Polkadot's default SS58 address prefix.
// Change this only if your target chain uses a different prefix.
const SS58_PREFIX = 0;

function readHiddenPassword(promptText) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;

    if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
      reject(new Error("Run this script in an interactive terminal"));
      return;
    }

    let password = "";

    process.stdout.write(promptText);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    function cleanup() {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stdout.write("\n");
    }

    function onData(key) {
      if (key === "\u0003") {
        cleanup();
        reject(new Error("Cancelled"));
        return;
      }

      if (key === "\r" || key === "\n") {
        cleanup();
        resolve(password);
        return;
      }

      if (key === "\u007f" || key === "\b") {
        password = password.slice(0, -1);
        return;
      }

      if (key >= " " && key !== "\u007f") {
        password += key;
      }
    }

    stdin.on("data", onData);
  });
}

async function main() {
  if (fs.existsSync(KEYSTORE_PATH)) {
    throw new Error("Polkadot keystore already exists. It was not overwritten.");
  }

  await cryptoWaitReady();

  const password = await readHiddenPassword(
    "Create Polkadot keystore password: "
  );

  if (password.length < 12) {
    throw new Error("Use a password with at least 12 characters");
  }

  const repeatPassword = await readHiddenPassword(
    "Repeat Polkadot keystore password: "
  );

  if (password !== repeatPassword) {
    throw new Error("Passwords do not match");
  }

  // Generate a new recovery phrase and derive an sr25519 account.
  const mnemonic = mnemonicGenerate(24);
  const keyring = new Keyring({
    type: "sr25519",
    ss58Format: SS58_PREFIX
  });

  const keypair = keyring.addFromUri(mnemonic);

  // Encrypt the account JSON using the confirmed password.
  const encryptedKeystore = JSON.stringify(
    keypair.toJson(password),
    null,
    2
  );

  // Create exclusively; do not overwrite an existing keystore.
  fs.writeFileSync(KEYSTORE_PATH, encryptedKeystore, {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600
  });

  console.log("New Polkadot signing keystore created.");
  console.log("Polkadot address:", keypair.address);
  console.log("Keystore file:", KEYSTORE_PATH);
  console.log("Recovery phrase is not displayed.");
}

main().catch((error) => {
  console.error("Polkadot keystore error:", error.message);
  process.exitCode = 1;
});
globalThis.WebSocket = require("websocket").w3cwebsocket;

const { Wallet, Resolver, AccountKind } = require("kaspa-wasm32-sdk");
const readlineSync = require("readline-sync");

const wallet = new Wallet({
  resident: false,
  networkId: "mainnet",
  resolver: new Resolver(),
});

const WALLET_FILENAME = "dimex-kaspa-wallet";

function askHidden(prompt) {
  return readlineSync.question(prompt, { hideEchoBack: true });
}

async function main() {
  const walletSecret = askHidden("Create Kaspa wallet password: ");

  if (walletSecret.length < 12) {
  throw new Error(`Password input length was ${walletSecret.length}; minimum is 12.`);
}

  const confirmSecret = askHidden("Confirm wallet password: ");

  if (walletSecret !== confirmSecret) {
    throw new Error("Passwords do not match.");
  }

  let walletIsOpen = false;

  try {
    const walletList = await wallet.walletEnumerate({});
    const alreadyExists = walletList.walletDescriptors.some(
      (item) => item.filename === WALLET_FILENAME
    );

    if (alreadyExists) {
      await wallet.walletOpen({
        walletSecret,
        filename: WALLET_FILENAME,
        accountDescriptors: false,
      });
    } else {
      await wallet.walletCreate({
        walletSecret,
        filename: WALLET_FILENAME,
        title: "DimeX Kaspa Wallet",
        overwriteWalletStorage: false,
      });
    }

    walletIsOpen = true;

    const result = await wallet.accountsEnsureDefault({
      walletSecret,
      type: new AccountKind("bip32"),
    });

    const account = result.accountDescriptor;
    const publicAddress = account.receiveAddress;

    if (!publicAddress) {
      throw new Error("Kaspa receive address was not returned.");
    }

    console.log("\nKaspa wallet is ready.");
    console.log("Public receive address:", publicAddress.toString());
    console.log("Wallet filename:", WALLET_FILENAME);
    console.log("Wallet is encrypted with the password you entered.");
    console.log("This script does not send or broadcast transactions.");
  } finally {
    if (walletIsOpen) {
      await wallet.walletClose({}).catch(() => {});
    }
  }
}

main().catch((error) => {
  console.error("\nKaspa wallet error:", error.message || error);
  process.exitCode = 1;
});
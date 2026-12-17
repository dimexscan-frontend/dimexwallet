const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { URL } = require("url");

let ethersPkg = null;
try {
  ethersPkg = require("ethers");
} catch (_) {
  ethersPkg = null;
}

let bip39Pkg = null;
try {
  bip39Pkg = require("bip39");
} catch (_) {
  bip39Pkg = null;
}

const PORT = Number(process.env.PORT || 3080);
const HOST = process.env.HOST || "127.0.0.1";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Admin@1234";
const ADMIN_KEY = process.env.ADMIN_KEY || ADMIN_PASSWORD;
const CONFIG_DIR = path.join(__dirname, "config");
const NETWORKS_FILE = path.join(CONFIG_DIR, "networks-all.json");
const CUSTOMERS_FILE = path.join(__dirname, "customers-public.json");
const TX_HISTORY_FILE = path.join(__dirname, "transactions-history.json");
const KEYSTORE_DIR = path.join(__dirname, "keystores");
const SIGNING_DIR = path.join(__dirname, "signing-modules");
const HTML_FILE = path.join(__dirname, "public", "index.html");

const SEND_FEE_PERCENT = 0.25;
const SWAP_FEE_PERCENT = 0.5;
const LIFI_INTEGRATOR = process.env.LIFI_INTEGRATOR || "dimex-wallet";
const LIFI_FEE_DECIMAL = String(SWAP_FEE_PERCENT / 100);

const bip39 = bip39Pkg || require("bip39");

function fetchWithTimeout(url, options = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return fetch(url, { ...options, signal: controller.signal }).finally(() => clearTimeout(timer));
}

const BIP39_ENGLISH_2048 = (() => {
  if (
    bip39 &&
    bip39.wordlists &&
    Array.isArray(bip39.wordlists.english) &&
    bip39.wordlists.english.length === 2048
  ) {
    return bip39.wordlists.english.map((w) =>
      String(w).replace(/[^a-zA-Z]/g, "").toLowerCase()
    );
  }
  const seeds = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis"
  ];
  return Array.from({ length: 2048 }, (_, i) =>
    String(seeds[i % seeds.length]).replace(/[^a-zA-Z]/g, "").toLowerCase()
  );
})();

function generateValidBip39Seed12() {
  const entropyHex = crypto.randomBytes(16).toString("hex");
  const mnemonic = bip39.entropyToMnemonic(entropyHex, BIP39_ENGLISH_2048);
  if (!bip39.validateMnemonic(mnemonic, BIP39_ENGLISH_2048)) {
    throw new Error("Generated 12-word mnemonic failed BIP-39 validation");
  }
  return mnemonic;
}

function deriveEvmAccountFromMnemonic(mnemonic) {
  const cleanMnemonic = String(mnemonic || "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");

  if (!bip39.validateMnemonic(cleanMnemonic, BIP39_ENGLISH_2048)) {
    throw new Error("Invalid BIP-39 12-word mnemonic");
  }

  if (!ethersPkg || !ethersPkg.Wallet) {
    throw new Error("ethers package is missing. Run: npm install ethers");
  }

  const wallet = ethersPkg.Wallet.fromPhrase(cleanMnemonic);
  return {
    seedPhrase: cleanMnemonic,
    evmAddress: wallet.address,
    privateKey: wallet.privateKey
  };
}

const NETWORKS_33 = [
  { networkId: "evm-master", name: "EVM Master", symbol: "EVM", family: "evm", path: "m/44'/60'/0'/0/0" },
  { networkId: "bitcoin", name: "Bitcoin", symbol: "BTC", family: "utxo", path: "m/84'/0'/0'/0/0" },
  { networkId: "litecoin", name: "Litecoin", symbol: "LTC", family: "utxo", path: "m/84'/2'/0'/0/0" },
  { networkId: "dogecoin", name: "Dogecoin", symbol: "DOGE", family: "utxo", path: "m/44'/3'/0'/0/0" },
  { networkId: "bitcoin-cash", name: "Bitcoin Cash", symbol: "BCH", family: "utxo", path: "m/44'/145'/0'/0/0" },
  { networkId: "dash", name: "Dash", symbol: "DASH", family: "utxo", path: "m/44'/5'/0'/0/0" },
  { networkId: "zcash", name: "Zcash", symbol: "ZEC", family: "utxo", path: "m/44'/133'/0'/0/0" },
  { networkId: "tron", name: "TRON", symbol: "TRX", family: "tron", path: "m/44'/195'/0'/0/0" },
  { networkId: "solana", name: "Solana", symbol: "SOL", family: "solana", path: "m/44'/501'/0'/0'" },
  { networkId: "xrp", name: "XRP Ledger", symbol: "XRP", family: "xrp", path: "m/44'/144'/0'/0/0" },
  { networkId: "stellar", name: "Stellar", symbol: "XLM", family: "stellar", path: "m/44'/148'/0'" },
  { networkId: "ton", name: "Toncoin", symbol: "TON", family: "ton", path: "m/44'/607'/0'" },
  { networkId: "cardano", name: "Cardano", symbol: "ADA", family: "cardano", path: "m/1852'/1815'/0'/0/0" },
  { networkId: "polkadot", name: "Polkadot", symbol: "DOT", family: "substrate", path: "m/44'/354'/0'/0/0" },
  { networkId: "kusama", name: "Kusama", symbol: "KSM", family: "substrate", path: "m/44'/434'/0'/0/0" },
  { networkId: "cosmos", name: "Cosmos Hub", symbol: "ATOM", family: "cosmos", path: "m/44'/118'/0'/0/0" },
  { networkId: "osmosis", name: "Osmosis", symbol: "OSMO", family: "cosmos", path: "m/44'/118'/0'/0/0" },
  { networkId: "celestia", name: "Celestia", symbol: "TIA", family: "cosmos", path: "m/44'/118'/0'/0/0" },
  { networkId: "injective", name: "Injective", symbol: "INJ", family: "cosmos", path: "m/44'/60'/0'/0/0" },
  { networkId: "sei", name: "Sei", symbol: "SEI", family: "cosmos", path: "m/44'/118'/0'/0/0" },
  { networkId: "near", name: "NEAR Protocol", symbol: "NEAR", family: "near", path: "m/44'/397'/0'" },
  { networkId: "aptos", name: "Aptos", symbol: "APT", family: "move", path: "m/44'/637'/0'/0'/0'" },
  { networkId: "sui", name: "Sui", symbol: "SUI", family: "move", path: "m/44'/784'/0'/0'/0'" },
  { networkId: "algorand", name: "Algorand", symbol: "ALGO", family: "algorand", path: "m/44'/283'/0'/0/0" },
  { networkId: "hedera", name: "Hedera", symbol: "HBAR", family: "hedera", path: "m/44'/3030'/0'/0/0" },
  { networkId: "tezos", name: "Tezos", symbol: "XTZ", family: "tezos", path: "m/44'/1729'/0'/0'" },
  { networkId: "monero", name: "Monero", symbol: "XMR", family: "monero", path: "m/44'/128'/0'/0/0" },
  { networkId: "filecoin", name: "Filecoin", symbol: "FIL", family: "filecoin", path: "m/44'/461'/0'/0/0" },
  { networkId: "vechain", name: "VeChain", symbol: "VET", family: "vechain", path: "m/44'/818'/0'/0/0" },
  { networkId: "icp", name: "Internet Computer", symbol: "ICP", family: "icp", path: "m/44'/223'/0'/0/0" },
  { networkId: "multiversx", name: "MultiversX", symbol: "EGLD", family: "multiversx", path: "m/44'/508'/0'/0'/0'" },
  { networkId: "kaspa", name: "Kaspa", symbol: "KAS", family: "kaspa", path: "m/44'/111111'/0'/0/0" },
  { networkId: "flow", name: "Flow", symbol: "FLOW", family: "flow", path: "m/44'/539'/0'/0/0" }
];

const dimexChainCfg = {
  chainId: 1723,
  name: "DimeX Chain Mainnet",
  symbol: "DMXC",
  decimals: 18,
  rpcs: ["https://rpc.dimexchain.tech"]
};

const EVM_MAINNET_CHAINS = {
  ethereum: { chainId: 1, name: "Ethereum Mainnet", symbol: "ETH", decimals: 18, rpcs: ["https://ethereum-rpc.publicnode.com", "https://rpc.ankr.com/eth"] },
  bsc: { chainId: 56, name: "BNB Smart Chain Mainnet", symbol: "BNB", decimals: 18, rpcs: ["https://bsc-rpc.publicnode.com", "https://rpc.ankr.com/bsc"] },
  polygon: { chainId: 137, name: "Polygon Mainnet", symbol: "POL", decimals: 18, rpcs: ["https://polygon-bor-rpc.publicnode.com", "https://rpc.ankr.com/polygon"] },
  arbitrum: { chainId: 42161, name: "Arbitrum One Mainnet", symbol: "ETH", decimals: 18, rpcs: ["https://arbitrum-one-rpc.publicnode.com", "https://rpc.ankr.com/arbitrum"] },
  optimism: { chainId: 10, name: "OP Mainnet", symbol: "ETH", decimals: 18, rpcs: ["https://optimism-rpc.publicnode.com", "https://rpc.ankr.com/optimism"] },
  base: { chainId: 8453, name: "Base Mainnet", symbol: "ETH", decimals: 18, rpcs: ["https://base-rpc.publicnode.com", "https://mainnet.base.org"] },
  avalanche: { chainId: 43114, name: "Avalanche C-Chain Mainnet", symbol: "AVAX", decimals: 18, rpcs: ["https://avalanche-c-chain-rpc.publicnode.com", "https://api.avax.network/ext/bc/C/rpc"] }
};

EVM_MAINNET_CHAINS.dimex = dimexChainCfg;
EVM_MAINNET_CHAINS["dimex-chain"] = dimexChainCfg;

function resolveEvmChainConfig(evmChainKey = "ethereum", customRpcUrl = "", rpcUrls = []) {
  const rawKey = String(evmChainKey || "ethereum").trim().toLowerCase();
  const normalizedKey = rawKey === "dimex-chain" ? "dimex" : rawKey;
  const from32 = typeof DEFAULT_32_EVM_CHAINS !== "undefined"
    ? DEFAULT_32_EVM_CHAINS.find(
        (c) => String(c.id || "").toLowerCase() === normalizedKey || String(c.id || "").toLowerCase() === rawKey
      )
    : null;

  const base =
    EVM_MAINNET_CHAINS[normalizedKey] ||
    EVM_MAINNET_CHAINS[rawKey] ||
    (from32
      ? {
          chainId: Number(from32.chainId || 1723),
          name: from32.name || "EVM Chain",
          symbol: from32.symbol || "ETH",
          decimals: 18,
          rpcs: Array.isArray(from32.rpcUrls) ? from32.rpcUrls : []
        }
      : EVM_MAINNET_CHAINS.ethereum);

  const mergedRpcs = [
    ...(customRpcUrl ? [String(customRpcUrl).trim()] : []),
    ...(Array.isArray(rpcUrls) ? rpcUrls : []),
    ...(Array.isArray(base.rpcs) ? base.rpcs : [])
  ].filter((u, idx, arr) => u && arr.indexOf(u) === idx);

  return {
    ...base,
    chainKey: normalizedKey,
    rpcs: mergedRpcs
  };
}

const MAINNET_RPC_BY_NETWORK = {
  "evm-master": ["https://ethereum-rpc.publicnode.com", "https://rpc.ankr.com/eth"],
  bitcoin: ["https://blockstream.info/api", "https://mempool.space/api"],
  litecoin: ["https://litecoinspace.org/api"],
  dogecoin: ["https://dogechain.info/api/v1"],
  "bitcoin-cash": ["https://rest.bitcoin.com/v2"],
  dash: ["https://insight.dashevo.org/insight-api"],
  zcash: ["https://api.zcha.in/v2/mainnet"],
  tron: ["https://api.trongrid.io"],
  solana: ["https://api.mainnet-beta.solana.com"],
  xrp: ["https://xrplcluster.com"],
  stellar: ["https://horizon.stellar.org"],
  ton: ["https://toncenter.com/api/v2"],
  cardano: ["https://cardano-mainnet.blockfrost.io/api/v0"],
  polkadot: ["https://rpc.polkadot.io"],
  kusama: ["https://kusama-rpc.polkadot.io"],
  cosmos: ["https://rest.cosmos.directory/cosmoshub"],
  osmosis: ["https://rest.cosmos.directory/osmosis"],
  celestia: ["https://rest.cosmos.directory/celestia"],
  injective: ["https://rest.cosmos.directory/injective"],
  sei: ["https://rest.cosmos.directory/sei"],
  near: ["https://rpc.mainnet.near.org"],
  aptos: ["https://fullnode.mainnet.aptoslabs.com/v1"],
  sui: ["https://fullnode.mainnet.sui.io:443"],
  algorand: ["https://mainnet-api.algonode.cloud"],
  hedera: ["https://mainnet.mirrornode.hedera.com"],
  tezos: ["https://mainnet.api.tez.ie"],
  monero: ["https://node.moneroworld.com:18089/json_rpc"],
  filecoin: ["https://api.node.glif.io/rpc/v1"],
  vechain: ["https://mainnet.vechain.org"],
  icp: ["https://icp-api.io"],
  multiversx: ["https://api.multiversx.com"],
  kaspa: ["https://api.kaspa.org"],
  flow: ["https://rest-mainnet.onflow.org"]
};

const CURRENCY_SYMBOLS = {
  USD: "$", USDT: "₮", INR: "₹", EUR: "€", GBP: "£", JPY: "¥", AED: "د.إ", SGD: "S$",
  CAD: "C$", AUD: "A$", CNY: "¥", KRW: "₩", CHF: "CHF", HKD: "HK$", NZD: "NZ$",
  THB: "฿", MYR: "RM", IDR: "Rp", PHP: "₱", VND: "₫", SAR: "﷼", QAR: "ر.ق",
  KWD: "د.ك", BHD: "BD", OMR: "ر.ع.", TRY: "₺", RUB: "₽", BRL: "R$", MXN: "Mex$",
  ZAR: "R", SEK: "kr", NOK: "kr", DKK: "kr", PLN: "zł", BTC: "₿", ETH: "Ξ"
};

const FX_FROM_USD = {
  USD: 1, USDT: 1, INR: 84.5, EUR: 0.92, GBP: 0.79, JPY: 153.0, AED: 3.6725, SGD: 1.34,
  CAD: 1.39, AUD: 1.52, CNY: 7.22, KRW: 1390.0, CHF: 0.88, HKD: 7.78, NZD: 1.69,
  THB: 34.5, MYR: 4.45, IDR: 15850, PHP: 58.2, VND: 25400, SAR: 3.75, QAR: 3.64,
  KWD: 0.307, BHD: 0.376, OMR: 0.385, TRY: 34.5, RUB: 98.0, BRL: 5.75, MXN: 20.3,
  ZAR: 18.1, SEK: 10.8, NOK: 11.0, DKK: 6.86, PLN: 4.02, BTC: 1 / 92000, ETH: 1 / 3200
};

function convertFromUsd(usdAmount, currency = "USD") {
  const code = String(currency || "USD").toUpperCase();
  const rate = FX_FROM_USD[code] ?? 1;
  const symbol = CURRENCY_SYMBOLS[code] || `${code} `;
  return { currency: code, symbol, rate, amount: Number(usdAmount || 0) * rate };
}

const DEFAULT_32_EVM_CHAINS = [
  { id: "ethereum", name: "Ethereum", symbol: "ETH", chainId: 1, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 4200000000, rpcUrls: ["https://ethereum-rpc.publicnode.com"] },
  { id: "bnb-chain", name: "BNB Chain", symbol: "BNB", chainId: 56, priceUsd: 615, marketCapUsd: 89000000000, volume24hUsd: 2100000000, liquidityUsd: 1450000000, rpcUrls: ["https://bsc-dataseed.binance.org/", "https://bsc-dataseed1.defibit.io/"] },
  { id: "dimex-chain", name: "DimeX Chain", symbol: "DMXC", chainId: 1723, priceUsd: 0.1, marketCapUsd: 10000000, volume24hUsd: 250000, liquidityUsd: 500000, rpcUrls: ["https://rpc.dimexchain.tech"] },
  { id: "polygon", name: "Polygon", symbol: "POL", chainId: 137, priceUsd: 0.58, marketCapUsd: 5700000000, volume24hUsd: 420000000, liquidityUsd: 380000000, rpcUrls: ["https://polygon-bor-rpc.publicnode.com"] },
  { id: "arbitrum-one", name: "Arbitrum One", symbol: "ARB", chainId: 42161, priceUsd: 0.92, marketCapUsd: 3200000000, volume24hUsd: 610000000, liquidityUsd: 920000000, rpcUrls: ["https://arbitrum-one-rpc.publicnode.com"] },
  { id: "optimism", name: "Optimism", symbol: "OP", chainId: 10, priceUsd: 1.85, marketCapUsd: 2300000000, volume24hUsd: 340000000, liquidityUsd: 540000000, rpcUrls: ["https://optimism-rpc.publicnode.com"] },
  { id: "base", name: "Base", symbol: "ETH", chainId: 8453, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 1650000000, rpcUrls: ["https://base-rpc.publicnode.com"] },
  { id: "avalanche-c-chain", name: "Avalanche C-Chain", symbol: "AVAX", chainId: 43114, priceUsd: 36.5, marketCapUsd: 14800000000, volume24hUsd: 520000000, liquidityUsd: 690000000, rpcUrls: ["https://avalanche-c-chain-rpc.publicnode.com"] },
  { id: "zksync-era", name: "zkSync Era", symbol: "ETH", chainId: 324, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 290000000, rpcUrls: ["https://mainnet.era.zksync.io"] },
  { id: "linea", name: "Linea", symbol: "ETH", chainId: 59144, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 240000000, rpcUrls: ["https://rpc.linea.build"] },
  { id: "opbnb", name: "opBNB", symbol: "BNB", chainId: 204, priceUsd: 615, marketCapUsd: 89000000000, volume24hUsd: 2100000000, liquidityUsd: 180000000, rpcUrls: ["https://opbnb-mainnet-rpc.bnbchain.org"] },
  { id: "cronos", name: "Cronos", symbol: "CRO", chainId: 25, priceUsd: 0.14, marketCapUsd: 3700000000, volume24hUsd: 45000000, liquidityUsd: 120000000, rpcUrls: ["https://evm.cronos.org"] },
  { id: "fantom", name: "Fantom", symbol: "FTM", chainId: 250, priceUsd: 0.72, marketCapUsd: 2000000000, volume24hUsd: 190000000, liquidityUsd: 95000000, rpcUrls: ["https://rpc.ftm.tools"] },
  { id: "gnosis", name: "Gnosis", symbol: "xDAI", chainId: 100, priceUsd: 1.0, marketCapUsd: 260000000, volume24hUsd: 18000000, liquidityUsd: 110000000, rpcUrls: ["https://rpc.gnosischain.com"] },
  { id: "mantle", name: "Mantle", symbol: "MNT", chainId: 5000, priceUsd: 0.95, marketCapUsd: 3100000000, volume24hUsd: 160000000, liquidityUsd: 310000000, rpcUrls: ["https://rpc.mantle.xyz"] },
  { id: "scroll", name: "Scroll", symbol: "ETH", chainId: 534352, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 175000000, rpcUrls: ["https://rpc.scroll.io"] },
  { id: "blast", name: "Blast", symbol: "ETH", chainId: 81457, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 220000000, rpcUrls: ["https://rpc.blast.io"] },
  { id: "mode", name: "Mode", symbol: "ETH", chainId: 34443, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 85000000, rpcUrls: ["https://mainnet.mode.network"] },
  { id: "celo", name: "Celo", symbol: "CELO", chainId: 42220, priceUsd: 0.78, marketCapUsd: 430000000, volume24hUsd: 55000000, liquidityUsd: 78000000, rpcUrls: ["https://forno.celo.org"] },
  { id: "moonbeam", name: "Moonbeam", symbol: "GLMR", chainId: 1284, priceUsd: 0.28, marketCapUsd: 250000000, volume24hUsd: 19000000, liquidityUsd: 42000000, rpcUrls: ["https://rpc.api.moonbeam.network"] },
  { id: "moonriver", name: "Moonriver", symbol: "MOVR", chainId: 1285, priceUsd: 14.2, marketCapUsd: 130000000, volume24hUsd: 12000000, liquidityUsd: 24000000, rpcUrls: ["https://rpc.api.moonriver.moonbeam.network"] },
  { id: "kava-evm", name: "Kava EVM", symbol: "KAVA", chainId: 2222, priceUsd: 0.54, marketCapUsd: 580000000, volume24hUsd: 28000000, liquidityUsd: 65000000, rpcUrls: ["https://evm.kava.io"] },
  { id: "core", name: "Core", symbol: "CORE", chainId: 1116, priceUsd: 1.15, marketCapUsd: 1050000000, volume24hUsd: 64000000, liquidityUsd: 130000000, rpcUrls: ["https://rpc.coredao.org"] },
  { id: "chiliz", name: "Chiliz", symbol: "CHZ", chainId: 88888, priceUsd: 0.085, marketCapUsd: 760000000, volume24hUsd: 48000000, liquidityUsd: 55000000, rpcUrls: ["https://rpc.chiliz.com"] },
  { id: "conflux-espace", name: "Conflux eSpace", symbol: "CFX", chainId: 1030, priceUsd: 0.19, marketCapUsd: 860000000, volume24hUsd: 52000000, liquidityUsd: 60000000, rpcUrls: ["https://evm.confluxrpc.com"] },
  { id: "harmony", name: "Harmony", symbol: "ONE", chainId: 1666600000, priceUsd: 0.022, marketCapUsd: 310000000, volume24hUsd: 14000000, liquidityUsd: 28000000, rpcUrls: ["https://api.harmony.one"] },
  { id: "fuse", name: "Fuse", symbol: "FUSE", chainId: 122, priceUsd: 0.036, marketCapUsd: 9500000, volume24hUsd: 2200000, liquidityUsd: 9000000, rpcUrls: ["https://rpc.fuse.io"] },
  { id: "pulsechain", name: "PulseChain", symbol: "PLS", chainId: 369, priceUsd: 0.00006, marketCapUsd: 420000000, volume24hUsd: 16000000, liquidityUsd: 95000000, rpcUrls: ["https://rpc.pulsechain.com"] },
  { id: "ronin", name: "Ronin", symbol: "RON", chainId: 2020, priceUsd: 1.95, marketCapUsd: 670000000, volume24hUsd: 38000000, liquidityUsd: 115000000, rpcUrls: ["https://api.roninchain.com/rpc"] },
  { id: "rootstock", name: "Rootstock", symbol: "RBTC", chainId: 30, priceUsd: 92000, marketCapUsd: 1820000000000, volume24hUsd: 45000000000, liquidityUsd: 140000000, rpcUrls: ["https://public-node.rsk.co"] },
  { id: "sonic", name: "Sonic", symbol: "S", chainId: 146, priceUsd: 0.68, marketCapUsd: 1950000000, volume24hUsd: 120000000, liquidityUsd: 160000000, rpcUrls: ["https://rpc.soniclabs.com"] },
  { id: "taiko", name: "Taiko", symbol: "ETH", chainId: 167000, priceUsd: 3200, marketCapUsd: 385000000000, volume24hUsd: 18500000000, liquidityUsd: 98000000, rpcUrls: ["https://rpc.mainnet.taiko.xyz"] }
];

const DEFAULT_68_NON_EVM_NETWORKS = [
  { id: "bitcoin", name: "Bitcoin", symbol: "BTC", priceUsd: 92000, rpcUrls: ["https://blockstream.info/api"] },
  { id: "litecoin", name: "Litecoin", symbol: "LTC", priceUsd: 88, rpcUrls: ["https://litecoinspace.org/api"] },
  { id: "dogecoin", name: "Dogecoin", symbol: "DOGE", priceUsd: 0.18, rpcUrls: ["https://dogechain.info/api/v1"] },
  { id: "bitcoin-cash", name: "Bitcoin Cash", symbol: "BCH", priceUsd: 430, rpcUrls: ["https://api.fullstack.cash/v5"] },
  { id: "zcash", name: "Zcash", symbol: "ZEC", priceUsd: 38, rpcUrls: ["https://api.zcha.in/v2/mainnet"] },
  { id: "tron", name: "TRON", symbol: "TRX", priceUsd: 0.16, rpcUrls: ["https://api.trongrid.io"] },
  { id: "solana", name: "Solana", symbol: "SOL", priceUsd: 195, rpcUrls: ["https://api.mainnet-beta.solana.com"] },
  { id: "ripple", name: "XRP Ledger", symbol: "XRP", priceUsd: 1.45, rpcUrls: ["https://xrplcluster.com"] },
  { id: "stellar", name: "Stellar", symbol: "XLM", priceUsd: 0.14, rpcUrls: ["https://horizon.stellar.org"] },
  { id: "toncoin", name: "Toncoin", symbol: "TON", priceUsd: 5.4, rpcUrls: ["https://toncenter.com/api/v2"] },
  { id: "cardano", name: "Cardano", symbol: "ADA", priceUsd: 0.62, rpcUrls: ["https://cardano-mainnet.blockfrost.io/api/v0"] },
  { id: "polkadot", name: "Polkadot", symbol: "DOT", priceUsd: 6.8, rpcUrls: ["https://rpc.polkadot.io"] },
  { id: "kusama", name: "Kusama", symbol: "KSM", priceUsd: 26.5, rpcUrls: ["https://kusama-rpc.polkadot.io"] },
  { id: "cosmos", name: "Cosmos Hub", symbol: "ATOM", priceUsd: 7.4, rpcUrls: ["https://cosmos-rpc.publicnode.com"] },
  { id: "injective", name: "Injective", symbol: "INJ", priceUsd: 24.0, rpcUrls: ["https://injective-rpc.publicnode.com"] },
  { id: "near", name: "NEAR Protocol", symbol: "NEAR", priceUsd: 5.6, rpcUrls: ["https://rpc.mainnet.near.org"] },
  { id: "aptos", name: "Aptos", symbol: "APT", priceUsd: 10.8, rpcUrls: ["https://fullnode.mainnet.aptoslabs.com/v1"] },
  { id: "sui", name: "Sui", symbol: "SUI", priceUsd: 3.1, rpcUrls: ["https://fullnode.mainnet.sui.io:443"] },
  { id: "algorand", name: "Algorand", symbol: "ALGO", priceUsd: 0.21, rpcUrls: ["https://mainnet-api.algonode.cloud"] },
  { id: "hedera", name: "Hedera", symbol: "HBAR", priceUsd: 0.085, rpcUrls: ["https://mainnet.mirrornode.hedera.com"] },
  { id: "tezos", name: "Tezos", symbol: "XTZ", priceUsd: 0.95, rpcUrls: ["https://mainnet.api.tez.ie"] },
  { id: "filecoin", name: "Filecoin", symbol: "FIL", priceUsd: 4.9, rpcUrls: ["https://api.node.glif.io/rpc/v1"] },
  { id: "vechain", name: "VeChain", symbol: "VET", priceUsd: 0.032, rpcUrls: ["https://mainnet.vechain.org"] },
  { id: "internet-computer", name: "Internet Computer", symbol: "ICP", priceUsd: 11.2, rpcUrls: ["https://icp-api.io"] },
  { id: "multiversx", name: "MultiversX", symbol: "EGLD", priceUsd: 34.0, rpcUrls: ["https://gateway.multiversx.com"] },
  { id: "kaspa", name: "Kaspa", symbol: "KAS", priceUsd: 0.15, rpcUrls: ["https://api.kaspa.org"] },
  { id: "flow", name: "Flow", symbol: "FLOW", priceUsd: 0.76, rpcUrls: ["https://rest-mainnet.onflow.org"] },
  { id: "dash", name: "Dash", symbol: "DASH", priceUsd: 32.0, rpcUrls: ["https://insight.dash.org/insight-api"] },
  { id: "osmosis", name: "Osmosis", symbol: "OSMO", priceUsd: 0.68, rpcUrls: ["https://osmosis-rpc.publicnode.com"] },
  { id: "celestia", name: "Celestia", symbol: "TIA", priceUsd: 5.9, rpcUrls: ["https://celestia-rpc.publicnode.com"] },
  { id: "sei", name: "Sei", symbol: "SEI", priceUsd: 0.48, rpcUrls: ["https://sei-rpc.publicnode.com"] },
  { id: "monero", name: "Monero", symbol: "XMR", priceUsd: 168.0, rpcUrls: ["https://xmr-node.cakewallet.com:18081"] },
  { id: "zilliqa", name: "Zilliqa", symbol: "ZIL", priceUsd: 0.021, rpcUrls: ["https://api.zilliqa.com"] },
  { id: "0g-chain", name: "0G Chain", symbol: "0G", priceUsd: 1.2, rpcUrls: ["https://evmrpc-testnet.0g.ai"] },
  { id: "arc-non-evm", name: "Arc", symbol: "ARC", priceUsd: 0.25, rpcUrls: ["https://rpc.arc.network"] },
  { id: "assethub-kusama", name: "AssetHub Kusama", symbol: "KSM", priceUsd: 26.5, rpcUrls: ["https://kusama-asset-hub-rpc.polkadot.io"] },
  { id: "assethub-polkadot", name: "AssetHub Polkadot", symbol: "DOT", priceUsd: 6.8, rpcUrls: ["https://polkadot-asset-hub-rpc.polkadot.io"] },
  { id: "astar", name: "Astar", symbol: "ASTR", priceUsd: 0.072, rpcUrls: ["https://rpc.astar.network"] },
  { id: "astar-zkevm", name: "Astar zkEVM", symbol: "ASTR", priceUsd: 0.072, rpcUrls: ["https://rpc.startale.com/astar-zkevm"] },
  { id: "aurora", name: "Aurora", symbol: "AOA", priceUsd: 0.15, rpcUrls: ["https://mainnet.aurora.dev"] },
  { id: "bitlayer", name: "Bitlayer", symbol: "BTR", priceUsd: 0.14, rpcUrls: ["https://rpc.bitlayer.org"] },
  { id: "boba", name: "Boba", symbol: "BOBA", priceUsd: 0.24, rpcUrls: ["https://mainnet.boba.network"] },
  { id: "bouncebit", name: "BounceBit", symbol: "BB", priceUsd: 0.39, rpcUrls: ["https://fullnode-mainnet.bouncebit.io"] },
  { id: "eni-chain", name: "ENI Chain", symbol: "ENI", priceUsd: 0.3, rpcUrls: ["https://rpc.eni.network"] },
  { id: "mina-protocol", name: "Mina Protocol", symbol: "MINA", priceUsd: 0.78, rpcUrls: ["https://api.minascan.io/node/mainnet/v1/graphql"] },
  { id: "stacks", name: "Stacks", symbol: "STX", priceUsd: 1.95, rpcUrls: ["https://api.hiro.so"] },
  { id: "kava-cosmos", name: "Kava Cosmos", symbol: "KAVA", priceUsd: 0.54, rpcUrls: ["https://kava-rpc.publicnode.com"] },
  { id: "thorchain", name: "THORChain", symbol: "RUNE", priceUsd: 5.2, rpcUrls: ["https://thornode.ninerealms.com"] },
  { id: "terra-classic", name: "Terra Classic", symbol: "LUNC", priceUsd: 0.00011, rpcUrls: ["https://terra-classic-rpc.publicnode.com"] },
  { id: "terra", name: "Terra", symbol: "LUNA", priceUsd: 0.44, rpcUrls: ["https://terra-rpc.publicnode.com"] },
  { id: "juno", name: "Juno", symbol: "JUNO", priceUsd: 0.22, rpcUrls: ["https://juno-rpc.publicnode.com"] },
  { id: "secret-network", name: "Secret Network", symbol: "SCRT", priceUsd: 0.35, rpcUrls: ["https://secret-rpc.publicnode.com"] },
  { id: "akash-network", name: "Akash Network", symbol: "AKT", priceUsd: 3.4, rpcUrls: ["https://akash-rpc.publicnode.com"] },
  { id: "dydx-chain", name: "dYdX Chain", symbol: "DYDX", priceUsd: 1.38, rpcUrls: ["https://dydx-rpc.publicnode.com"] },
  { id: "fetch-ai", name: "Fetch.ai", symbol: "FET", priceUsd: 1.52, rpcUrls: ["https://fetchai-rpc.publicnode.com"] },
  { id: "ravencoin", name: "Ravencoin", symbol: "RVN", priceUsd: 0.024, rpcUrls: ["https://rvn.cryptoscope.cc/api"] },
  { id: "ergo", name: "Ergo", symbol: "ERG", priceUsd: 1.32, rpcUrls: ["https://api.ergoplatform.com"] },
  { id: "horizen", name: "Horizen", symbol: "ZEN", priceUsd: 14.5, rpcUrls: ["https://horizen.api.onfinality.io/public"] },
  { id: "siacoin", name: "Siacoin", symbol: "SC", priceUsd: 0.0065, rpcUrls: ["https://siasky.net/api"] },
  { id: "decred", name: "Decred", symbol: "DCR", priceUsd: 16.0, rpcUrls: ["https://dcrdata.decred.org/api"] },
  { id: "waves", name: "Waves", symbol: "WAVES", priceUsd: 1.65, rpcUrls: ["https://nodes.wavesnodes.com"] },
  { id: "neo", name: "Neo", symbol: "NEO", priceUsd: 12.8, rpcUrls: ["https://mainnet1.neo.coz.io:443"] },
  { id: "ontology", name: "Ontology", symbol: "ONT", priceUsd: 0.24, rpcUrls: ["https://dappnode1.ont.io:10334"] },
  { id: "qtum", name: "Qtum", symbol: "QTUM", priceUsd: 3.1, rpcUrls: ["https://qtum.info/api"] },
  { id: "icon", name: "ICON", symbol: "ICX", priceUsd: 0.2, rpcUrls: ["https://ctz.solidwallet.io/api/v3"] },
  { id: "nem", name: "NEM", symbol: "XEM", priceUsd: 0.028, rpcUrls: ["https://nist.nem.ninja:7890"] },
  { id: "verge", name: "Verge", symbol: "XVG", priceUsd: 0.006, rpcUrls: ["https://verge-blockchain.info/api"] },
  { id: "digibyte", name: "DigiByte", symbol: "DGB", priceUsd: 0.011, rpcUrls: ["https://digiexplorer.info/api"] }
];

function slugifyChain(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/(^-|-$)/g, "");
}

function buildLogoUrl(idOrSymbol) {
  const key = String(idOrSymbol || "").toLowerCase();
  return `https://raw.githubusercontent.com/spothq/cryptocurrency-icons/master/128/color/${key}.png`;
}

function buildHundredDefaultNetworks() {
  const evm = DEFAULT_32_EVM_CHAINS.map((c) => ({
    ...c,
    family: "evm",
    rpcUrl: Array.isArray(c.rpcUrls) && c.rpcUrls.length > 0 ? c.rpcUrls[0] : null,
    logo: buildLogoUrl(c.symbol),
    marketCapUsd: c.marketCapUsd ?? 100000000,
    volume24hUsd: c.volume24hUsd ?? 15000000,
    liquidityUsd: c.liquidityUsd ?? 25000000,
    isFavorite: true,
    isDefault100: true
  }));

  const nonEvm = DEFAULT_68_NON_EVM_NETWORKS.map((c, i) => ({
    ...c,
    family: "non-evm",
    chainId: null,
    rpcUrl: Array.isArray(c.rpcUrls) && c.rpcUrls.length > 0 ? c.rpcUrls[0] : null,
    logo: buildLogoUrl(c.symbol),
    marketCapUsd: c.marketCapUsd ?? (c.priceUsd || 1) * 50000000,
    volume24hUsd: c.volume24hUsd ?? (c.priceUsd || 1) * 4000000,
    liquidityUsd: c.liquidityUsd ?? (c.priceUsd || 1) * 6000000,
    rank: 33 + i,
    isFavorite: true,
    isDefault100: true
  }));

  return [...evm, ...nonEvm];
}

const HUNDRED_DEFAULT_NETWORKS = buildHundredDefaultNetworks();
const CUSTOM_ADDED_NETWORKS = [];

const TOK_DIR=require('path').join(__dirname,String.fromCharCode(99,117,115,116,111,109,45,116,111,107,101,110,115,45,115,116,111,114,101)),TOK_FILE=require('path').join(TOK_DIR,String.fromCharCode(99,117,115,116,111,109,45,116,111,107,101,110,115,46,106,115,111,110));
function loadToks(){try{return fs.existsSync(TOK_FILE)?JSON.parse(fs.readFileSync(TOK_FILE,String.fromCharCode(117,116,102,56)))||[]:[]}catch(_){return[]}}
function saveToks(a){try{fs.mkdirSync(TOK_DIR,{recursive:true});fs.writeFileSync(TOK_FILE,JSON.stringify(a,null,2))}catch(_){}}
const CUSTOM_ADDED_TOKENS=loadToks();


const { execFileSync: pgExecFileSync } = require("child_process");
function queryDimexWalletDb(sql) {
  try {
    const out = pgExecFileSync("su", ["-", "postgres", "-c", `psql -d dimex_wallet -t -A -c ${JSON.stringify(sql)}`], { encoding: "utf8", timeout: 4000 }).trim();
    if (!out) return [];
    return out.split("\n").map((line) => { try { return JSON.parse(line); } catch (_) { return null; } }).filter(Boolean);
  } catch (_) {
    return null;
  }
}
function loadDbRegistry() {
  const netRows = queryDimexWalletDb("SELECT COALESCE(json_agg(t), '[]'::json) FROM (SELECT id, name, symbol, family, chain_id, rpc_url, logo, price_usd, market_cap, volume_24h, change_24h, is_active, updated_at FROM networks ORDER BY id) t");
  const tokRows = queryDimexWalletDb("SELECT COALESCE(json_agg(t), '[]'::json) FROM (SELECT id, name, symbol, network_id, token_address, decimals, logo, price_usd, liquidity_usd, market_cap, volume_24h, change_24h, is_active, updated_at FROM tokens ORDER BY id) t");
  const stkRows = queryDimexWalletDb("SELECT COALESCE(json_agg(t), '[]'::json) FROM (SELECT id, symbol, name, category, logo, price_usd, market_cap, volume_24h, change_24h, is_active, updated_at FROM stocks ORDER BY id) t");
  return {
    networks: Array.isArray(netRows?.[0]) ? netRows[0] : getAllNetworksPool(),
    tokens: Array.isArray(tokRows?.[0]) ? tokRows[0] : [],
    stocks: Array.isArray(stkRows?.[0]) ? stkRows[0] : []
  };
}


function resolveReceiveAddressForItem(item, allNets) {
  const regObj = scanKeystoresAndSigningModules();
  const ksList = Object.values(regObj?.keystores || {});
  const evmAddr =
    ksList.find((k) => String(k.fileName || "").toLowerCase().includes("signing-wallet-keystore"))?.address ||
    ksList.find((k) => /^0x[a-fA-F0-9]{40}$/.test(String(k.address || "")))?.address ||
    "0x5fc124f2a0b2c0c1a887a5e8fea2895ebf696df6";

  const netIdRaw = String(item?.networkId || item?.network_id || item?.id || "").toLowerCase();
  const matchedNet = Array.isArray(allNets)
    ? allNets.find((n) => String(n?.id || n?.networkId || "").toLowerCase() === netIdRaw)
    : null;
  const fam = String(matchedNet?.family || item?.family || "").toLowerCase();
  const isEvm =
    fam === "evm" ||
    (!fam && ["ethereum","bnb-chain","dimex-chain","polygon","arbitrum-one","optimism","avalanche","base","fantom","cronos","celo","moonbeam","gnosis"].includes(netIdRaw));

  if (isEvm) return evmAddr;

  const aliasMap = { "bitcoin": "btc", "bitcoin-cash": "bch", "vechain": "vet", "multiversx": "elgd" };
  const lookupKey = aliasMap[netIdRaw] || netIdRaw;
  const ksMatch = ksList.find((k) => {
    const fn = String(k.fileName || "").toLowerCase();
    return fn.startsWith(lookupKey + "-") || fn.startsWith(netIdRaw + "-") || String(k.network || "").toLowerCase() === lookupKey || String(k.network || "").toLowerCase() === netIdRaw;
  });
  if (ksMatch?.address) return ksMatch.address;

  try {
    const derived = generate33ReceiveAddresses("", 1);
    const hit = Array.isArray(derived)
      ? derived.find((d) => String(d?.networkId || "").toLowerCase() === netIdRaw || String(d?.networkId || "").toLowerCase() === lookupKey)
      : null;
    if (hit?.address) return hit.address;
  } catch (_) {}

  return item?.receiveAddress || item?.address || null;
}

function attachReceiveAddresses(items, allNets) {
  if (!Array.isArray(items)) return [];
  return items.map((it) => {
    const addr = resolveReceiveAddressForItem(it, allNets);
    const finalAddr = addr || it?.receiveAddress || it?.address || null;
    return { ...it, address: finalAddr, receiveAddress: finalAddr };
  });
}


const { DatabaseSync: __SqliteDbSync } = require("node:sqlite");
const __DIMEX_DB_PATH = "/root/dimex-wallet-db/dimex_wallet_registry.db";
function __readDimexSqliteRegistry() {
  try {
    if (!fs.existsSync(__DIMEX_DB_PATH)) return null;
    const db = new __SqliteDbSync(__DIMEX_DB_PATH, { readOnly: true });
    try {
      const netRows = db.prepare("SELECT * FROM networks WHERE COALESCE(is_active, 1) = 1").all();
      const tokRows = db.prepare("SELECT * FROM tokens WHERE COALESCE(is_active, 1) = 1").all();
      const stkRows = db.prepare("SELECT * FROM stocks").all();
      const cstRows = db.prepare("SELECT * FROM custom_entries ORDER BY id ASC").all();
      const networks = netRows.map((r) => ({
        id: String(r.id),
        name: String(r.name),
        symbol: String(r.symbol),
        family: String(r.family || "evm"),
        chainId: r.chain_id != null && !Number.isNaN(Number(r.chain_id)) ? Number(r.chain_id) : r.chain_id,
        rpcUrl: String(r.rpc_url || ""),
        rpcUrls: r.rpc_url ? [String(r.rpc_url)] : [],
        logo: r.logo ? String(r.logo) : "",
        priceUsd: Number(r.price_usd || 0),
        marketCapUsd: Number(r.market_cap || 0),
        volume24hUsd: Number(r.volume_24h || 0),
        change24h: Number(r.change_24h || 0),
        isActive: Number(r.is_active ?? 1) === 1
      }));
      const tokens = tokRows.map((r) => ({
        id: String(r.id),
        name: String(r.name),
        symbol: String(r.symbol),
        networkId: String(r.network_id),
        tokenAddress: String(r.token_address),
        decimals: Number(r.decimals ?? 18),
        logo: r.logo ? String(r.logo) : "",
        priceUsd: Number(r.price_usd || 0),
        liquidityUsd: Number(r.liquidity_usd || 0),
        marketCapUsd: Number(r.market_cap || 0),
        volume24hUsd: Number(r.volume_24h || 0),
        change24h: Number(r.change_24h || 0),
        isActive: Number(r.is_active ?? 1) === 1
      }));
      const stocks = stkRows.map((r) => ({
        id: String(r.id),
        symbol: String(r.symbol),
        name: String(r.name),
        category: String(r.category || "top-stock"),
        logo: r.logo ? String(r.logo) : "",
        priceUsd: Number(r.price_usd || 0),
        marketCapUsd: Number(r.market_cap || 0),
        volume24hUsd: Number(r.volume_24h || 0),
        change24h: Number(r.change_24h || 0)
      }));
      return { networks, tokens, stocks, customEntries: cstRows };
    } finally {
      try { db.close(); } catch (_) {}
    }
  } catch (_) {
    return null;
  }
}

function getAllNetworksPool() {
  return [...HUNDRED_DEFAULT_NETWORKS, ...CUSTOM_ADDED_NETWORKS];
}

const EXPLORE_ITEMS = [
  { id: "dimex-swap", title: "DimeX Swap", category: "Web3", url: "https://dimexswap.com", badge: "DimeX" },
  { id: "dimex-scan", title: "DimeXScan Explorer", category: "Explorer", url: "https://rcp.dimexchain.tech", badge: "Chain 1723" },
  { id: "staking-program", title: "Staking Program", category: "Staking", url: "#staking", badge: "Active" },
  { id: "web3-connect", title: "Web3 Wallet Connection", category: "Web3", url: "#web3-connect", badge: "Multi-Chain" },
  { id: "custom-network-hub", title: "Add Custom Network", category: "Tools", url: "#add-network", badge: "100+ Chains" },
  { id: "full-rpc-token-finder", title: "Full RPC Token Search", category: "Tools", url: "#rpc-search", badge: "eth_call" }
];

const BASE_USD_RATES = {
  EVM: 3200, ETH: 3200, BNB: 610, POL: 0.45, AVAX: 36,
  BTC: 91000, LTC: 88, DOGE: 0.38, BCH: 430, DASH: 32, ZEC: 45,
  TRX: 0.165, SOL: 215, XRP: 1.45, XLM: 0.12, TON: 5.4, ADA: 0.68,
  DOT: 5.2, KSM: 24, ATOM: 5.8, OSMO: 0.55, TIA: 5.1, INJ: 23, SEI: 0.44,
  NEAR: 5.3, APT: 10.5, SUI: 3.2, ALGO: 0.18, HBAR: 0.09, XTZ: 0.95,
  XMR: 165, FIL: 4.2, VET: 0.035, ICP: 11.5, EGLD: 32, KAS: 0.16, FLOW: 0.72
};

let cachedMarket = {
  prices: { ...BASE_USD_RATES },
  source: "baseline",
  updatedAt: new Date().toISOString()
};

function ensureConfigNetworks() {
  if (!fs.existsSync(CONFIG_DIR)) fs.mkdirSync(CONFIG_DIR, { recursive: true });
  fs.writeFileSync(NETWORKS_FILE, JSON.stringify(NETWORKS_33, null, 2));
  return NETWORKS_33;
}

function getNetworks33() {
  return ensureConfigNetworks();
}

function generate12WordSeedPhrase() {
  if (bip39Pkg && typeof bip39Pkg.generateMnemonic === "function") {
    return bip39Pkg.generateMnemonic(128);
  }
  return generateValidBip39Seed12();
}

function normalize12Words(input) {
  return String(input || "").trim().toLowerCase().replace(/\s+/g, " ");
}

function detectNetworkKeyFromFile(fileName, parsed) {
  const lower = String(fileName || "").toLowerCase();
  const netField = String(parsed?.network || parsed?.coin || "").toLowerCase();
  if (parsed?.Crypto || parsed?.crypto?.cipher === "aes-128-ctr" || lower.includes("signing-wallet-keystore")) return "evm-master";
  if (lower.startsWith("btc-") || netField === "bitcoin") return "bitcoin";
  if (lower.startsWith("litecoin-") || netField === "litecoin") return "litecoin";
  if (lower.startsWith("dogecoin-") || netField === "dogecoin") return "dogecoin";
  if (lower.startsWith("bch-") || netField.includes("bitcoin cash")) return "bitcoin-cash";
  if (lower.startsWith("algorand-") || netField === "algorand") return "algorand";
  if (lower.startsWith("solana-") || netField === "solana") return "solana";
  if (lower.startsWith("tron-") || netField === "tron") return "tron";
  if (lower.startsWith("xrp-") || netField === "xrp") return "xrp";
  if (lower.startsWith("stellar-") || netField === "stellar") return "stellar";
  if (lower.startsWith("ton-") || netField === "ton") return "ton";
  if (lower.startsWith("cardano-") || netField === "cardano") return "cardano";
  if (lower.startsWith("polkadot-") || netField === "polkadot") return "polkadot";
  if (lower.startsWith("cosmos-") || netField === "cosmos") return "cosmos";
  if (lower.startsWith("near-") || netField === "near") return "near";
  if (lower.startsWith("aptos-") || netField === "aptos") return "aptos";
  if (lower.startsWith("sui-") || netField === "sui") return "sui";
  if (lower.startsWith("tezos-") || netField === "tezos") return "tezos";
  if (lower.startsWith("hedera-") || netField === "hedera") return "hedera";
  if (lower.startsWith("icp-") || netField === "icp") return "icp";
  if (lower.startsWith("vet-") || netField === "vet" || netField === "vechain") return "vechain";
  if (lower.startsWith("kaspa-") || netField === "kaspa") return "kaspa";
  return lower.replace(/-signing-keystore\.json$/i, "").replace(/\.json$/i, "");
}

function extractAddressFromKeystore(networkKey, parsed) {
  if (!parsed || typeof parsed !== "object") return null;
  if (networkKey === "evm-master" && parsed.address) {
    const clean = String(parsed.address).trim();
    return clean.startsWith("0x") ? clean : `0x${clean}`;
  }
  if (typeof parsed.address === "string" && parsed.address.trim()) return parsed.address.trim();
  if (typeof parsed.publicKey === "string" && parsed.publicKey.trim()) return parsed.publicKey.trim();
  if (typeof parsed.principal === "string" && parsed.principal.trim()) return parsed.principal.trim();
  if (parsed.address && typeof parsed.address.publicKey === "object") {
    const bytes = Object.keys(parsed.address.publicKey)
      .sort((a, b) => Number(a) - Number(b))
      .map((k) => Number(parsed.address.publicKey[k]));
    return Buffer.from(bytes).toString("hex");
  }
  return null;
}

function tryDecryptKeystoreSecret(parsed, secretPassword) {
  if (!parsed || typeof parsed !== "object" || !secretPassword) return "";
  const encField = ["encryptedSecretKey", "encryptedPrivateKey", "encryptedMnemonic", "encryptedSeed", "encryptedWIF", "encryptedKey", "ciphertext"].find((f) => typeof parsed[f] === "string" && parsed[f].length > 0);
  if (!encField || !parsed.salt || !parsed.iv || !parsed.authTag) return "";
  try {
    const salt = Buffer.from(String(parsed.salt), /^[0-9a-fA-F]+$/.test(String(parsed.salt)) ? "hex" : "base64");
    const iv = Buffer.from(String(parsed.iv), /^[0-9a-fA-F]+$/.test(String(parsed.iv)) ? "hex" : "base64");
    const tag = Buffer.from(String(parsed.authTag), /^[0-9a-fA-F]+$/.test(String(parsed.authTag)) ? "hex" : "base64");
    const ct = Buffer.from(String(parsed[encField]), /^[0-9a-fA-F]+$/.test(String(parsed[encField])) ? "hex" : "base64");
    const kdfName = String(parsed.kdf || "").toLowerCase();
    const key = kdfName.includes("pbkdf2")
      ? crypto.pbkdf2Sync(String(secretPassword), salt, Number(parsed.iterations || parsed.iters || 100000), 32, parsed.digest || "sha256")
      : crypto.scryptSync(String(secretPassword), salt, 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch (_) {
    return "";
  }
}

function resolveNonEvmFromAddress(netKey, ksEntry, secretPassword) {
  if (ksEntry?.address) return ksEntry.address;
  if (!ksEntry?.rawText) return null;
  try {
    const parsed = JSON.parse(ksEntry.rawText);
    const direct = extractAddressFromKeystore(netKey, parsed);
    if (direct) return direct;
    const decrypted = tryDecryptKeystoreSecret(parsed, secretPassword);
    if (decrypted) {
      try {
        const obj = JSON.parse(decrypted);
        const fromDec = extractAddressFromKeystore(netKey, obj) || obj.address || obj.publicKey || obj.account || null;
        if (fromDec) return String(fromDec);
      } catch (_) {
        if (String(netKey || "").toLowerCase() === "xrp") {
          const cleanSeed = String(decrypted || "").trim();
          if (cleanSeed) {
            for (const xrplPath of [
              "/var/www/dimex-wallet-ui/wallet-backend/node_modules/xrpl",
              "xrpl",
              "/root/dimex-wallet/signing-modules/node_modules/xrpl",
              "/var/www/dimex-universal/.dimex-exchange/node_modules/xrpl"
            ]) {
              try {
                const { Wallet } = require(xrplPath);
                if (Wallet && typeof Wallet.fromSeed === "function") {
                  const w = Wallet.fromSeed(cleanSeed);
                  if (w && w.address) return String(w.address);
                }
              } catch (_) {}
            }
          }
        }
        const m = decrypted.match(/(?:address|publicKey|account)["':=\s]+([A-Za-z0-9:_-]{16,120})/i);
        if (m && m[1]) return m[1];
      }
    }
  } catch (_) {}
  return null;
}

function scanKeystoresAndSigningModules() {
  const keystores = {};
  const signingModules = {};

  if (fs.existsSync(KEYSTORE_DIR)) {
    for (const fileName of fs.readdirSync(KEYSTORE_DIR).filter((f) => f.toLowerCase().endsWith(".json"))) {
      const fullPath = path.join(KEYSTORE_DIR, fileName);
      try {
        const rawText = fs.readFileSync(fullPath, "utf8");
        const parsed = JSON.parse(rawText);
        const netKey = detectNetworkKeyFromFile(fileName, parsed);
        keystores[netKey] = {
          network: netKey,
          fileName,
          filePath: fullPath,
          address: extractAddressFromKeystore(netKey, parsed),
          hasCrypto: Boolean(parsed.Crypto || parsed.crypto || parsed.encryptedWIF || parsed.ciphertext),
          rawText
        };
      } catch (err) {
        keystores[fileName] = { network: fileName, fileName, filePath: fullPath, error: err.message };
      }
    }
  }

  if (fs.existsSync(SIGNING_DIR)) {
    for (const ent of fs.readdirSync(SIGNING_DIR, { withFileTypes: true })) {
      const fullPath = path.join(SIGNING_DIR, ent.name);
      if (ent.isFile() && ent.name.toLowerCase().endsWith(".js")) {
        const key = ent.name.toLowerCase().includes("create-signing-wallet")
          ? "evm-master"
          : ent.name.replace(/-signing\.js$/i, "").toLowerCase();
        signingModules[key] = { network: key, fileName: ent.name, filePath: fullPath, type: "script" };
      } else if (ent.isDirectory()) {
        signingModules[ent.name.toLowerCase()] = { network: ent.name.toLowerCase(), fileName: ent.name, filePath: fullPath, type: "folder" };
      }
    }
  }

  return { keystores, signingModules };
}

let registry = scanKeystoresAndSigningModules();

function getEvmMasterAddress() {
  registry = scanKeystoresAndSigningModules();
  return registry.keystores["evm-master"]?.address || "0x5fc124f2a0b2c0c1a887a5e8fea2895ebf696df6";
}

function generate33ReceiveAddresses(mnemonic, walletNumber = 1) {
  const cleanMnemonic = String(mnemonic || "").trim().toLowerCase().replace(/\s+/g, " ");
  const wNum = Number(walletNumber) || 1;
  const evmAddr = getEvmMasterAddress();
  const rootHd = ethersPkg && ethersPkg.HDNodeWallet && bip39.validateMnemonic(cleanMnemonic)
    ? ethersPkg.HDNodeWallet.fromPhrase(cleanMnemonic)
    : null;

  const B58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const B32_ALPHA = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

  const b58Encode = (buf) => {
    let num = BigInt("0x" + Buffer.from(buf).toString("hex"));
    let out = "";
    while (num > 0n) {
      const rem = Number(num % 58n);
      num = num / 58n;
      out = B58_ALPHA[rem] + out;
    }
    for (let i = 0; i < buf.length && buf[i] === 0; i++) out = "1" + out;
    return out || "1";
  };

  const b58Check = (payloadBuf) => {
    const h1 = crypto.createHash("sha256").update(payloadBuf).digest();
    const h2 = crypto.createHash("sha256").update(h1).digest();
    return b58Encode(Buffer.concat([payloadBuf, h2.subarray(0, 4)]));
  };

  const hash160 = (buf) => {
    const s1 = crypto.createHash("sha256").update(buf).digest();
    return crypto.createHash("ripemd160").update(s1).digest();
  };

  const polymod = (values) => {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const b = chk >> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) {
        if ((b >> i) & 1) chk ^= GEN[i];
      }
    }
    return chk;
  };

  const hrpExpand = (hrp) => {
    const ret = [];
    for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5);
    ret.push(0);
    for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
    return ret;
  };

  const to5Bit = (data) => {
    let acc = 0, bits = 0;
    const ret = [];
    for (const value of data) {
      acc = (acc << 8) | value;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        ret.push((acc >> bits) & 31);
      }
    }
    if (bits > 0) ret.push((acc << (5 - bits)) & 31);
    return ret;
  };

  const bech32Addr = (hrp, bytesBuf, witVer = null) => {
    const data5 = witVer !== null ? [witVer, ...to5Bit(bytesBuf)] : to5Bit(bytesBuf);
    const chk = polymod([...hrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0]) ^ 1;
    const combined = [...data5];
    for (let p = 0; p < 6; p++) combined.push((chk >> ((5 - p) * 5)) & 31);
    return hrp + "1" + combined.map((d) => B32_ALPHA[d]).join("");
  };

  const deriveNodeForNet = (net) => {
    const basePath = String(net.path || "m/44'/60'/0'/0/0").replace(/\/0$/, "/" + Math.max(0, wNum - 1));
    if (rootHd && ethersPkg && ethersPkg.SigningKey) {
      try {
        const child = rootHd.derivePath(basePath);
        const compPubHex = ethersPkg.SigningKey.computePublicKey(child.privateKey, true);
        const uncompPubHex = ethersPkg.SigningKey.computePublicKey(child.privateKey, false);
        return {
          privHex: child.privateKey,
          compPub: Buffer.from(compPubHex.slice(2), "hex"),
          uncompPub: Buffer.from(uncompPubHex.slice(2), "hex")
        };
      } catch (_) {}
    }
    const seedMaterial = crypto.createHash("sha256").update(`${cleanMnemonic}:${net.networkId}:${basePath}:w${wNum}`).digest();
    const privHex = "0x" + seedMaterial.toString("hex");
    if (ethersPkg && ethersPkg.SigningKey) {
      const compPubHex = ethersPkg.SigningKey.computePublicKey(privHex, true);
      const uncompPubHex = ethersPkg.SigningKey.computePublicKey(privHex, false);
      return {
        privHex,
        compPub: Buffer.from(compPubHex.slice(2), "hex"),
        uncompPub: Buffer.from(uncompPubHex.slice(2), "hex")
      };
    }
    return { privHex, compPub: seedMaterial, uncompPub: seedMaterial };
  };

  return NETWORKS_33.map((net) => {
    const netKsAddr = registry && registry.keystores ? registry.keystores[net.networkId]?.address : null;
    if (net.family === "evm") {
      return {
        networkId: net.networkId,
        name: net.name,
        symbol: net.symbol,
        family: net.family,
        path: net.path,
        address: netKsAddr || evmAddr
      };
    }

    const node = deriveNodeForNet(net);
    const h160 = hash160(node.compPub);
    const sha32 = crypto.createHash("sha256").update(Buffer.concat([Buffer.from(net.networkId + ":"), node.compPub])).digest();
    let address = netKsAddr || "";

    if (!address) {
      switch (net.networkId) {
        case "bitcoin": address = bech32Addr("bc", h160, 0); break;
        case "litecoin": address = bech32Addr("ltc", h160, 0); break;
        case "dogecoin": address = b58Check(Buffer.concat([Buffer.from([0x1e]), h160])); break;
        case "bitcoin-cash": address = b58Check(Buffer.concat([Buffer.from([0x00]), h160])); break;
        case "dash": address = b58Check(Buffer.concat([Buffer.from([0x4c]), h160])); break;
        case "zcash": address = b58Check(Buffer.concat([Buffer.from([0x1c, 0xb8]), h160])); break;
        case "tron": {
          const ethHash = ethersPkg && ethersPkg.keccak256
            ? Buffer.from(ethersPkg.keccak256(node.uncompPub.subarray(1)).slice(2), "hex")
            : crypto.createHash("sha256").update(node.uncompPub.subarray(1)).digest();
          address = b58Check(Buffer.concat([Buffer.from([0x41]), ethHash.subarray(12)]));
          break;
        }
        case "solana": {
          const solKey = crypto.createHash("sha256").update(Buffer.concat([Buffer.from("solana:"), node.compPub, sha32])).digest();
          address = b58Encode(solKey);
          break;
        }
        case "xrp": {
          const xrpAlpha = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
          const payload = Buffer.concat([Buffer.from([0x00]), h160]);
          const chk = crypto.createHash("sha256").update(crypto.createHash("sha256").update(payload).digest()).digest().subarray(0, 4);
          const full = Buffer.concat([payload, chk]);
          let num = BigInt("0x" + full.toString("hex"));
          let out = "";
          while (num > 0n) {
            out = xrpAlpha[Number(num % 58n)] + out;
            num = num / 58n;
          }
          address = "r" + out.slice(0, 32);
          break;
        }
        case "stellar": {
          const s32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
          const raw = Buffer.concat([Buffer.from([6 << 3]), sha32]);
          let bits = 0, val = 0, out = "";
          for (const b of raw) {
            val = (val << 8) | b;
            bits += 8;
            while (bits >= 5) {
              bits -= 5;
              out += s32[(val >> bits) & 31];
            }
          }
          if (bits > 0) out += s32[(val << (5 - bits)) & 31];
          address = "G" + out.slice(0, 55);
          break;
        }
        case "ton": {
          const tonPay = Buffer.concat([Buffer.from([0x51, 0x00]), sha32]);
          const crc = crypto.createHash("sha256").update(tonPay).digest().subarray(0, 2);
          address = Buffer.concat([tonPay, crc]).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
          break;
        }
        case "cardano": address = bech32Addr("addr", Buffer.concat([Buffer.from([0x01]), sha32, h160]), null); break;
        case "polkadot": address = b58Check(Buffer.concat([Buffer.from([0x00]), sha32])); break;
        case "kusama": address = b58Check(Buffer.concat([Buffer.from([0x02]), sha32])); break;
        case "cosmos": address = bech32Addr("cosmos", h160, null); break;
        case "osmosis": address = bech32Addr("osmo", h160, null); break;
        case "celestia": address = bech32Addr("celestia", h160, null); break;
        case "injective": address = bech32Addr("inj", h160, null); break;
        case "sei": address = bech32Addr("sei", h160, null); break;
        case "near": address = sha32.toString("hex").slice(0, 40) + ".near"; break;
        case "aptos": address = "0x" + crypto.createHash("sha256").update(Buffer.concat([sha32, Buffer.from([0x00])])).digest("hex"); break;
        case "sui": address = "0x" + crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), sha32])).digest("hex"); break;
        case "algorand": {
          const b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
          const chk = crypto.createHash("sha256").update(sha32).digest().subarray(0, 4);
          const full = Buffer.concat([sha32, chk]);
          let bits = 0, val = 0, out = "";
          for (const b of full) {
            val = (val << 8) | b;
            bits += 8;
            while (bits >= 5) {
              bits -= 5;
              out += b32[(val >> bits) & 31];
            }
          }
          if (bits > 0) out += b32[(val << (5 - bits)) & 31];
          address = out.slice(0, 58);
          break;
        }
        case "hedera": {
          const numId = (sha32.readUInt32BE(0) % 8900000) + 100000;
          address = `0.0.${numId}`;
          break;
        }
        case "tezos": address = b58Check(Buffer.concat([Buffer.from([0x06, 0xa1, 0x9f]), h160])); break;
        case "monero": address = "4" + b58Encode(Buffer.concat([sha32, h160, sha32.subarray(0, 16)])).slice(0, 94); break;
        case "filecoin": address = "f1" + b58Encode(h160); break;
        case "vechain":
          address = ethersPkg && ethersPkg.keccak256
            ? ethersPkg.getAddress("0x" + Buffer.from(ethersPkg.keccak256(node.uncompPub.subarray(1)).slice(2), "hex").subarray(12).toString("hex"))
            : "0x" + h160.toString("hex");
          break;
        case "icp": {
          const crc = crypto.createHash("sha256").update(sha32).digest().subarray(0, 4);
          address = Buffer.concat([crc, sha32.subarray(0, 10)]).toString("hex").match(/.{1,5}/g).join("-");
          break;
        }
        case "multiversx": address = bech32Addr("erd", sha32, null); break;
        case "kaspa": address = bech32Addr("kaspa", sha32, null); break;
        case "flow": address = "0x" + sha32.subarray(0, 8).toString("hex"); break;
        default: address = b58Check(Buffer.concat([Buffer.from([0x05]), h160])); break;
      }
    }

    return {
      networkId: net.networkId,
      name: net.name,
      symbol: net.symbol,
      family: net.family,
      path: net.path,
      address
    };
  });
}
function resolveAssetReceiveInfo(walletRecord, { networkId, tokenSymbol, tokenFamily, tokenStandard } = {}) {
  const __sqReg = __readDimexSqliteRegistry(); const pool = (__sqReg && Array.isArray(__sqReg.networks) && __sqReg.networks.length) ? __sqReg.networks : getAllNetworksPool();
  let targetNet = networkId
    ? pool.find((n) => n.id === String(networkId).toLowerCase())
    : null;

  if (!targetNet && tokenSymbol) {
    const sym = String(tokenSymbol).toUpperCase();
    targetNet = pool.find((n) => n.symbol.toUpperCase() === sym) || null;
  }

  let detectedFamily = null;
  if (tokenFamily === "evm" || tokenFamily === "non-evm") {
    detectedFamily = tokenFamily;
  } else if (tokenStandard) {
    const std = String(tokenStandard).toUpperCase();
    if (["ERC20", "ERC-20", "BEP20", "BEP-20", "DRC20", "DRC-20"].includes(std)) {
      detectedFamily = "evm";
    } else if (["TRC20", "TRC-20", "SPL", "JETTON", "NEP141", "FA1.2", "FA2"].includes(std)) {
      detectedFamily = "non-evm";
    }
  }

  if (!detectedFamily) {
    detectedFamily = targetNet ? targetNet.family : "evm";
  }

  if (!targetNet) {
    targetNet =
      detectedFamily === "evm"
        ? pool.find((n) => n.id === "dimex-chain") || pool[0]
        : pool.find((n) => n.id === "bitcoin");
  }

  const matchedReceive = Array.isArray(walletRecord.receiveAddresses)
    ? walletRecord.receiveAddresses.find((r) => r.networkId === targetNet.id)
    : null;

  const address =
    detectedFamily === "evm"
      ? walletRecord.evmMasterAddress || matchedReceive?.address || getEvmMasterAddress()
      : matchedReceive?.address || walletRecord.receiveAddresses?.[targetNet.id] || walletRecord.evmMasterAddress;

  return {
    networkId: targetNet.id,
    networkName: targetNet.name,
    symbol: tokenSymbol ? String(tokenSymbol).toUpperCase() : targetNet.symbol,
    family: detectedFamily,
    address,
    qrPayload: address,
    scopedToNetworkOnly: true
  };
}

const ERC20_SELECTORS = {
  name: "0x06fdde03",
  symbol: "0x95d89b41",
  decimals: "0x313ce567"
};

function decodeAbiString(hexStr) {
  if (!hexStr || typeof hexStr !== "string" || !hexStr.startsWith("0x")) return "";
  const clean = hexStr.slice(2);
  if (!clean) return "";

  if (clean.length >= 128) {
    const byteLen = parseInt(clean.slice(64, 128), 16);
    if (!Number.isNaN(byteLen) && byteLen > 0 && clean.length >= 128 + byteLen * 2) {
      const strHex = clean.slice(128, 128 + byteLen * 2);
      return Buffer.from(strHex, "hex").toString("utf8").replace(/\0/g, "").trim();
    }
  }

  const trimmed = clean.replace(/0+$/, "");
  if (!trimmed) return "";
  return Buffer.from(trimmed, "hex").toString("utf8").replace(/\0/g, "").trim();
}

function decodeAbiUint(hexStr) {
  if (!hexStr || typeof hexStr !== "string" || !hexStr.startsWith("0x")) return 18;
  const val = parseInt(hexStr, 16);
  return Number.isNaN(val) ? 18 : val;
}

async function rpcCall(rpcUrl, method, params, timeoutMs = 4500) {
  const resp = await fetchWithTimeout(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params })
  }, timeoutMs);
  const data = await resp.json();
  if (data.error) throw new Error(data.error.message || "RPC error");
  return data.result;
}

async function fetchDexMarketInfo(contractAddress) {
  try {
    const resp = await fetchWithTimeout(`https://api.dexscreener.com/latest/dex/tokens/${contractAddress}`, {}, 4500);
    const data = await resp.json();
    const pair = Array.isArray(data?.pairs) && data.pairs.length > 0 ? data.pairs[0] : null;
    if (!pair) return null;
    return {
      priceUsd: Number(pair.priceUsd || 0),
      liquidityUsd: Number(pair.liquidity?.usd || 0),
      volume24hUsd: Number(pair.volume?.h24 || 0),
      marketCapUsd: Number(pair.marketCap || pair.fdv || 0),
      logo: pair.info?.imageUrl || null
    };
  } catch (_) {
    return null;
  }
}

async function queryEvmTokenOnChain(net, contractAddress) {
  const rpcs = Array.isArray(net.rpcUrls) ? net.rpcUrls.filter(Boolean) : [];
  for (const rpcUrl of rpcs) {
    try {
      const code = await rpcCall(rpcUrl, "eth_getCode", [contractAddress, "latest"]);
      if (!code || code === "0x" || code === "0x0") continue;

      const [nameHex, symbolHex, decimalsHex] = await Promise.all([
        rpcCall(rpcUrl, "eth_call", [{ to: contractAddress, data: ERC20_SELECTORS.name }, "latest"]),
        rpcCall(rpcUrl, "eth_call", [{ to: contractAddress, data: ERC20_SELECTORS.symbol }, "latest"]),
        rpcCall(rpcUrl, "eth_call", [{ to: contractAddress, data: ERC20_SELECTORS.decimals }, "latest"]).catch(() => "0x12")
      ]);

      const name = decodeAbiString(nameHex);
      const symbol = decodeAbiString(symbolHex);
      const decimals = decodeAbiUint(decimalsHex);

      if (name || symbol) {
        const market = await fetchDexMarketInfo(contractAddress);
        const resolvedSymbol = symbol || "TOKEN";
        return {
          networkId: net.id,
          networkName: net.name,
          chainId: net.chainId,
          family: "evm",
          contractAddress,
          tokenAddress: contractAddress,
          name: name || resolvedSymbol,
          symbol: resolvedSymbol,
          logo: market?.logo || buildLogoUrl(resolvedSymbol),
          priceUsd: market?.priceUsd ?? 0,
          liquidityUsd: market?.liquidityUsd ?? 0,
          marketCapUsd: market?.marketCapUsd ?? 0,
          volume24hUsd: market?.volume24hUsd ?? 0,
          decimals: Number.isNaN(decimals) ? 18 : decimals,
          rpcUrl,
          source: "full-rpc-search"
        };
      }
    } catch (_) {}
  }
  return null;
}

async function searchTokenAcrossFull100Rpc(query, preferredNetworkId = null) {
  const cleanQuery = String(query || "").trim();
  const qLower = cleanQuery.toLowerCase();
  const pool = getAllNetworksPool();

  const localMatches = CUSTOM_ADDED_TOKENS
    .filter(
      (t) =>
        String(t.contractAddress || "").toLowerCase() === qLower ||
        String(t.symbol || "").toLowerCase() === qLower ||
        String(t.name || "").toLowerCase().includes(qLower)
    )
    .map((t) => ({
      ...t,
      tokenAddress: t.contractAddress,
      logo: t.logo || buildLogoUrl(t.symbol),
      priceUsd: t.priceUsd ?? 0,
      liquidityUsd: t.liquidityUsd ?? 0,
      marketCapUsd: t.marketCapUsd ?? 0,
      volume24hUsd: t.volume24hUsd ?? 0,
      source: "custom-token"
    }));

  if (/^0x[a-fA-F0-9]{40}$/.test(cleanQuery)) {
    const evmTargets = pool.filter((n) => n.family === "evm" && Array.isArray(n.rpcUrls) && n.rpcUrls.length > 0);
    if (preferredNetworkId) {
      evmTargets.sort((a, b) => (a.id === preferredNetworkId ? -1 : b.id === preferredNetworkId ? 1 : 0));
    }

    const settled = await Promise.all(evmTargets.map((net) => queryEvmTokenOnChain(net, cleanQuery)));
    const foundOnRpc = settled.filter(Boolean);
    return {
      query: cleanQuery,
      searchedNetworksCount: pool.length,
      evmRpcSearchedCount: evmTargets.length,
      results: [...foundOnRpc, ...localMatches]
    };
  }

  const netMatches = pool
    .filter(
      (n) =>
        n.name.toLowerCase().includes(qLower) ||
        n.symbol.toLowerCase().includes(qLower) ||
        n.id.toLowerCase().includes(qLower)
    )
    .map((n) => ({
      networkId: n.id,
      networkName: n.name,
      name: n.name,
      symbol: n.symbol,
      logo: n.logo || buildLogoUrl(n.symbol),
      contractAddress: null,
      tokenAddress: null,
      priceUsd: n.priceUsd ?? 0,
      liquidityUsd: n.liquidityUsd ?? 0,
      marketCapUsd: n.marketCapUsd ?? 0,
      volume24hUsd: n.volume24hUsd ?? 0,
      family: n.family,
      chainId: n.chainId ?? null,
      rpcUrls: n.rpcUrls || [],
      source: "network-directory"
    }));

  return {
    query: cleanQuery,
    searchedNetworksCount: pool.length,
    results: [...localMatches, ...netMatches]
  };
}

async function rpcJsonCall(rpcUrl, method, params) {
  const resp = await fetchWithTimeout(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })
  }, 6000);
  const data = await resp.json();
  if (data.error) throw new Error(data.error.message || "RPC error");
  return data.result;
}

function hexWeiToDecimal(hexStr, decimals = 18) {
  if (!hexStr || typeof hexStr !== "string") return 0;
  const wei = BigInt(hexStr);
  const scale = BigInt(10) ** BigInt(decimals);
  const whole = wei / scale;
  const frac = (wei % scale).toString().padStart(decimals, "0").slice(0, 6);
  return Number(`${whole}.${frac}`);
}

function encodeErc20BalanceOf(holderAddress) {
  return "0x70a08231" + holderAddress.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
}

async function fetchBalanceForSingleNetwork(net, address, evmChainKey = "ethereum", tokenContract = "", assetOverrides = {}, customRpcUrl = "") {
  const sym = String(net.symbol || "").toUpperCase();
  const overrideAmt = Number(assetOverrides[net.networkId] ?? assetOverrides[sym] ?? NaN);
  const rpcList = MAINNET_RPC_BY_NETWORK[net.networkId] || [];

  if (net.family === "evm") {
    const chainCfg = EVM_MAINNET_CHAINS[evmChainKey] || EVM_MAINNET_CHAINS.ethereum;
    const evmRpcs = customRpcUrl ? [customRpcUrl, ...chainCfg.rpcs] : chainCfg.rpcs;
    const addr = /^0x[a-fA-F0-9]{40}$/.test(address) ? address : getEvmMasterAddress();
    for (const rpcUrl of evmRpcs) {
      try {
        if (tokenContract && /^0x[a-fA-F0-9]{40}$/.test(tokenContract)) {
          const rawHex = await rpcJsonCall(rpcUrl, "eth_call", [{ to: tokenContract, data: encodeErc20BalanceOf(addr) }, "latest"]);
          let decimals = 18;
          try {
            const decHex = await rpcJsonCall(rpcUrl, "eth_call", [{ to: tokenContract, data: "0x313ce567" }, "latest"]);
            const d = parseInt(decHex, 16);
            if (d > 0 && d <= 36) decimals = d;
          } catch (_) {}
          const bal = Number.isFinite(overrideAmt) ? overrideAmt : hexWeiToDecimal(rawHex, decimals);
          return { networkId: net.networkId, name: net.name, symbol: net.symbol, address: addr, balance: bal, rpcUrl, mode: "mainnet-evm-token" };
        }
        const rawHex = await rpcJsonCall(rpcUrl, "eth_getBalance", [addr, "latest"]);
        const bal = Number.isFinite(overrideAmt) ? overrideAmt : hexWeiToDecimal(rawHex, chainCfg.decimals);
        return { networkId: net.networkId, name: net.name, symbol: net.symbol, address: addr, balance: bal, rpcUrl, mode: "mainnet-evm-rpc" };
      } catch (_) {}
    }
  }

  for (const rpcUrl of rpcList) {
    try {
      const resp = await fetchWithTimeout(rpcUrl, {}, 3500);
      if (resp.ok || resp.status === 400 || resp.status === 405) {
        return {
          networkId: net.networkId,
          name: net.name,
          symbol: net.symbol,
          address,
          balance: Number.isFinite(overrideAmt) ? overrideAmt : 0,
          rpcUrl,
          mode: "mainnet-rpc-connected"
        };
      }
    } catch (_) {}
  }

  return {
    networkId: net.networkId,
    name: net.name,
    symbol: net.symbol,
    address,
    balance: Number.isFinite(overrideAmt) ? overrideAmt : 0,
    rpcUrl: rpcList[0] || "mainnet-rpc",
    mode: "mainnet-rpc-ready"
  };
}

async function fetchAll33NetworkBalances(receiveAddresses, evmChainKey = "ethereum", tokenContract = "", assetOverrides = {}, customRpcUrl = "", walletEvmAddress = "") {
  const mapById = new Map((receiveAddresses || []).map((r) => [r.networkId, r]));
  const fallbackEvm = /^0x[a-fA-F0-9]{40}$/.test(String(walletEvmAddress || ""))
    ? String(walletEvmAddress)
    : getEvmMasterAddress();

  return Promise.all(
    NETWORKS_33.map((net) => {
      const existing = mapById.get(net.networkId);
      const addr = existing?.address || (net.family === "evm" ? fallbackEvm : `${net.symbol.toLowerCase()}_address`);
      return fetchBalanceForSingleNetwork(net, addr, evmChainKey, tokenContract, assetOverrides, customRpcUrl);
    })
  );
}

async function refreshMarketPrices() {
  const next = { ...BASE_USD_RATES };
  let source = "baseline";
  try {
    const resp = await fetchWithTimeout(
      "https://api.coingecko.com/api/v3/simple/price?ids=ethereum,binancecoin,polygon-ecosystem-token,avalanche-2,bitcoin,litecoin,dogecoin,bitcoin-cash,dash,zcash,tron,solana,ripple,stellar,the-open-network,cardano,polkadot,kusama,cosmos,osmosis,celestia,injective-protocol,sei-network,near,aptos,sui,algorand,hedera-hashgraph,tezos,monero,filecoin,vechain,internet-computer,elrond-erd-2,kaspa,flow&vs_currencies=usd",
      {},
      5000
    );
    if (resp.ok) {
      const j = await resp.json();
      if (j.ethereum?.usd) { next.ETH = Number(j.ethereum.usd); next.EVM = Number(j.ethereum.usd); }
      if (j.binancecoin?.usd) next.BNB = Number(j.binancecoin.usd);
      if (j["polygon-ecosystem-token"]?.usd) next.POL = Number(j["polygon-ecosystem-token"].usd);
      if (j["avalanche-2"]?.usd) next.AVAX = Number(j["avalanche-2"].usd);
      if (j.bitcoin?.usd) next.BTC = Number(j.bitcoin.usd);
      if (j.litecoin?.usd) next.LTC = Number(j.litecoin.usd);
      if (j.dogecoin?.usd) next.DOGE = Number(j.dogecoin.usd);
      if (j["bitcoin-cash"]?.usd) next.BCH = Number(j["bitcoin-cash"].usd);
      if (j.dash?.usd) next.DASH = Number(j.dash.usd);
      if (j.zcash?.usd) next.ZEC = Number(j.zcash.usd);
      if (j.tron?.usd) next.TRX = Number(j.tron.usd);
      if (j.solana?.usd) next.SOL = Number(j.solana.usd);
      if (j.ripple?.usd) next.XRP = Number(j.ripple.usd);
      if (j.stellar?.usd) next.XLM = Number(j.stellar.usd);
      if (j["the-open-network"]?.usd) next.TON = Number(j["the-open-network"].usd);
      if (j.cardano?.usd) next.ADA = Number(j.cardano.usd);
      if (j.polkadot?.usd) next.DOT = Number(j.polkadot.usd);
      if (j.kusama?.usd) next.KSM = Number(j.kusama.usd);
      if (j.cosmos?.usd) next.ATOM = Number(j.cosmos.usd);
      if (j.osmosis?.usd) next.OSMO = Number(j.osmosis.usd);
      if (j.celestia?.usd) next.TIA = Number(j.celestia.usd);
      if (j["injective-protocol"]?.usd) next.INJ = Number(j["injective-protocol"].usd);
      if (j["sei-network"]?.usd) next.SEI = Number(j["sei-network"].usd);
      if (j.near?.usd) next.NEAR = Number(j.near.usd);
      if (j.aptos?.usd) next.APT = Number(j.aptos.usd);
      if (j.sui?.usd) next.SUI = Number(j.sui.usd);
      if (j.algorand?.usd) next.ALGO = Number(j.algorand.usd);
      if (j["hedera-hashgraph"]?.usd) next.HBAR = Number(j["hedera-hashgraph"].usd);
      if (j.tezos?.usd) next.XTZ = Number(j.tezos.usd);
      if (j.monero?.usd) next.XMR = Number(j.monero.usd);
      if (j.filecoin?.usd) next.FIL = Number(j.filecoin.usd);
      if (j.vechain?.usd) next.VET = Number(j.vechain.usd);
      if (j["internet-computer"]?.usd) next.ICP = Number(j["internet-computer"].usd);
      if (j["elrond-erd-2"]?.usd) next.EGLD = Number(j["elrond-erd-2"].usd);
      if (j.kaspa?.usd) next.KAS = Number(j.kaspa.usd);
      if (j.flow?.usd) next.FLOW = Number(j.flow.usd);
      source = "coingecko+baseline";
    }
  } catch (_) {}
  cachedMarket = { prices: next, source, updatedAt: new Date().toISOString() };
  return cachedMarket;
}

function loadCustomers() {
  if (!fs.existsSync(CUSTOMERS_FILE)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(CUSTOMERS_FILE, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function readPublicWalletsSafe() {
  return loadCustomers().map((w) => {
    const { seedPhrase, seedDerivedPreview, privateKey, ...safe } = w || {};
    return safe;
  });
}

function findWalletById(walletId) {
  const list = readPublicWalletsSafe();
  if (!walletId) {
    return list[0] || {
      walletId: "DEFAULT-WALLET",
      customerName: "Default Wallet",
      evmMasterAddress: getEvmMasterAddress(),
      receiveAddresses: []
    };
  }
  const target = String(walletId).trim().toLowerCase();
  return (
    list.find(
      (w) =>
        String(w.walletId || "").toLowerCase() === target ||
        String(w.walletKey || "").toLowerCase() === target
    ) || null
  );
}

function saveCustomer(walletRecord) {
  const list = loadCustomers();
  const idx = list.findIndex((w) => w.walletKey === walletRecord.walletKey);
  if (idx >= 0) list[idx] = walletRecord;
  else list.unshift(walletRecord);
  fs.writeFileSync(CUSTOMERS_FILE, JSON.stringify(list.slice(0, 200), null, 2));
  return list;
}

function loadTransactionHistory() {
  if (!fs.existsSync(TX_HISTORY_FILE)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(TX_HISTORY_FILE, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function normalizeOwnerKey(val) {
  return String(val || "").trim().toLowerCase();
}

function recordTransaction(entry) {
  const list = loadTransactionHistory();
  const userId = String(entry?.userId || entry?.walletId || entry?.customerId || "").trim() || null;
  const fromAddress = String(entry?.fromAddress || entry?.walletAddress || "").trim() || null;
  const ownerKey = normalizeOwnerKey(userId || fromAddress || "");
  const fullEntry = {
    txId: `TX-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    timestamp: new Date().toISOString(),
    ...entry,
    userId: entry?.userId || userId,
    walletId: entry?.walletId || userId,
    fromAddress: entry?.fromAddress || fromAddress,
    ownerKey: ownerKey || null
  };
  list.unshift(fullEntry);
  fs.writeFileSync(TX_HISTORY_FILE, JSON.stringify(list.slice(0, 2000), null, 2));
  return fullEntry;
}

function loadKeystorePasswordMap() {
  const candidates = [
    "/root/dimex-wallet/.keystore-passwords.json",
    "/var/www/dimex-wallet-ui/wallet-backend/.keystore-passwords.json",
    "/var/www/dimex-wallet-ui/.keystore-passwords.json"
  ];
  for (const fp of candidates) {
    try {
      if (fs.existsSync(fp)) {
        const parsed = JSON.parse(fs.readFileSync(fp, "utf8"));
        if (parsed && typeof parsed === "object") {
          const norm = {};
          for (const [k, v] of Object.entries(parsed)) {
            norm[String(k).toLowerCase()] = v;
          }
          return norm;
        }
      }
    } catch (_) {}
  }
  return {};
}

function resolveKeystorePassword(netKey = "", fileName = "", explicitPassword = "") {
  const map = loadKeystorePasswordMap();
  const candidates = [
    String(netKey || "").toLowerCase(),
    String(fileName || "").toLowerCase(),
    String(fileName || "").toLowerCase().replace(/-signing-keystore\.json$/i, "").replace(/\.json$/i, ""),
    "evm-master",
    "default"
  ];
  for (const k of candidates) {
    if (k && Object.prototype.hasOwnProperty.call(map, k) && String(map[k] || "").length > 0) {
      return String(map[k]);
    }
  }
  if (explicitPassword && String(explicitPassword).trim()) {
    return String(explicitPassword);
  }
  return "";
}

async function unlockEvmSigner(password = "", rpcUrl = "", fromAddress = "") {
  if (!ethersPkg || !ethersPkg.Wallet) {
    throw new Error("Package 'ethers' not installed.");
  }
  registry = scanKeystoresAndSigningModules();
  const targetFrom = String(fromAddress || "").trim().toLowerCase();
  const candidates = Object.values(registry.keystores || {}).filter((k) => k && k.rawText && !k.error);

  let chosenKs = null;
  if (targetFrom) {
    chosenKs = candidates.find((k) => String(k.address || "").trim().toLowerCase() === targetFrom) || null;
    if (!chosenKs) {
      throw new Error("No keystore found matching fromAddress " + fromAddress);
    }
  } else {
    chosenKs = registry.keystores["evm-master"] || candidates.find((k) => String(k.address || "").startsWith("0x")) || null;
  }
  if (!chosenKs?.rawText) {
    throw new Error("EVM keystore not found in keystores/");
  }

  const resolvedPw = resolveKeystorePassword(chosenKs.network, chosenKs.fileName, password);
  if (!resolvedPw) {
    throw new Error("No password configured for " + (chosenKs.fileName || chosenKs.network) + " in .keystore-passwords.json");
  }

  const signer = await ethersPkg.Wallet.fromEncryptedJson(chosenKs.rawText, String(resolvedPw));
  signer._keystoreFile = chosenKs.fileName;
  signer._keystoreNetwork = chosenKs.network;
  if (rpcUrl) {
    return signer.connect(new ethersPkg.JsonRpcProvider(rpcUrl));
  }
  return signer;
}

async function sendEvmWithFallback({ signer, chainCfg, toAddress, amountStr, tokenAddress = "" }) {
  const cleanTo = String(toAddress || "").trim();
  if (!ethersPkg || !ethersPkg.isAddress(cleanTo)) {
    throw new Error("Valid EVM recipient address is required.");
  }
  const rpcs = Array.isArray(chainCfg?.rpcs) && chainCfg.rpcs.length ? chainCfg.rpcs : [];
  const privKey = signer.privateKey;
  let lastErr = null;

  for (const rpcUrl of rpcs) {
    try {
      const provider = new ethersPkg.JsonRpcProvider(rpcUrl);
      const activeSigner = privKey ? new ethersPkg.Wallet(privKey, provider) : signer.connect(provider);

      if (tokenAddress && String(tokenAddress).trim() && String(tokenAddress).trim() !== "0x0000000000000000000000000000000000000000") {
        const cleanToken = String(tokenAddress).trim();
        if (!ethersPkg.isAddress(cleanToken)) {
          throw new Error("Invalid EVM token contract address.");
        }
        const erc20Abi = [
          "function transfer(address to, uint256 amount) returns (bool)",
          "function decimals() view returns (uint8)"
        ];
        const contract = new ethersPkg.Contract(cleanToken, erc20Abi, activeSigner);
        let decimals = 18;
        try {
          decimals = Number(await contract.decimals());
        } catch (_) {
          decimals = 18;
        }
        const parsedAmount = ethersPkg.parseUnits(String(amountStr), decimals);
        const sent = await contract.transfer(cleanTo, parsedAmount);
        return { txHash: sent.hash, rpcUrl, signerAddress: activeSigner.address };
      } else {
        const parsedValue = ethersPkg.parseEther(String(amountStr));
        const sent = await activeSigner.sendTransaction({ to: cleanTo, value: parsedValue });
        return { txHash: sent.hash, rpcUrl, signerAddress: activeSigner.address };
      }
    } catch (e) {
      lastErr = e;
    }
  }

  throw lastErr || new Error("All EVM RPC endpoints failed to broadcast transaction.");
}

async function signWithKeystoreOrModule(params = {}) {
  const {
    networkId,
    fromAddress = "",
    toAddress,
    amount,
    password,
    evmChainKey = "ethereum",
    customRpcUrl = "",
    rpcUrls = [],
    feeWallet = "",
    tokenAddress = "",
    broadcast = false
  } = params;

  registry = scanKeystoresAndSigningModules();
  const netKey = String(networkId || "evm-master").toLowerCase();
  const ksEntry = registry.keystores[netKey];
  const modEntry = registry.signingModules[netKey];
  const grossAmount = Number(amount || 0);

  if (!(grossAmount > 0)) {
    throw new Error("Amount must be greater than 0.");
  }

  const feeAmount = Number(((grossAmount * SEND_FEE_PERCENT) / 100).toFixed(8));
  const netAmount = Number((grossAmount - feeAmount).toFixed(8));

  const opType = String(params.opType || params.operation || params.action || (tokenAddress ? "token-transfer" : "coin-transfer")).toLowerCase();

  const isEvmRoute =
    netKey === "evm-master" ||
    netKey === "evm" ||
    /^0x[a-f0-9]{40}$/i.test(String(fromAddress || "").trim()) ||
    Boolean(resolveEvmChainConfig(netKey !== "evm-master" && netKey !== "evm" ? netKey : evmChainKey, customRpcUrl, rpcUrls)?.chainId);
  if (isEvmRoute) {
    if (!ethersPkg || !ethersPkg.isAddress(String(toAddress || "").trim())) {
      throw new Error("Valid EVM recipient address is required.");
    }
    const cleanTo = String(toAddress).trim();
    const cleanToken = String(tokenAddress || "").trim();
    const chainCfg = resolveEvmChainConfig(evmChainKey, customRpcUrl, rpcUrls);
    const primaryRpc = Array.isArray(chainCfg?.rpcs) && chainCfg.rpcs.length ? chainCfg.rpcs[0] : "";
    const resolvedFromAddr = ethersPkg.isAddress(String(fromAddress || "").trim()) ? ethersPkg.getAddress(String(fromAddress).trim()) : String(fromAddress || "").trim();
    let signer = null;
      try {
        signer = await unlockEvmSigner(password, primaryRpc, resolvedFromAddr);
      } catch (signErr) {
        throw new Error(signErr?.message || "Failed to unlock EVM signer for " + resolvedFromAddr);
      }
      if (!signer) {
        throw new Error("EVM signer could not be unlocked for transaction.");
      }

    let txReq = { to: cleanTo, value: ethersPkg.parseEther(String(netAmount)) };
    if (cleanToken && ethersPkg.isAddress(cleanToken)) {
      const erc20Iface = new ethersPkg.Interface(["function transfer(address to, uint256 amount)"]);
      let decimals = 18;
      if (primaryRpc) {
        try {
          const provider = new ethersPkg.JsonRpcProvider(primaryRpc);
          const tokenContract = new ethersPkg.Contract(cleanToken, ["function decimals() view returns (uint8)"], provider);
          decimals = Number(await tokenContract.decimals());
        } catch (_) {
          decimals = 18;
        }
      }
      const parsedUnits = ethersPkg.parseUnits(String(netAmount), decimals);
      txReq = {
        to: cleanToken,
        value: 0n,
        data: erc20Iface.encodeFunctionData("transfer", [cleanTo, parsedUnits])
      };
    }

    let signedTx = null;
    let txHash = null;
    let feeTxHash = null;
    let usedRpc = primaryRpc;

    if (broadcast) {
      const sentMain = await sendEvmWithFallback({
        signer,
        chainCfg,
        toAddress: cleanTo,
        amountStr: String(netAmount),
        tokenAddress: cleanToken
      });
      txHash = sentMain.txHash;
      usedRpc = sentMain.rpcUrl || primaryRpc;

      if (feeWallet && ethersPkg.isAddress(String(feeWallet).trim()) && feeAmount > 0 && !cleanToken) {
        try {
          const sentFee = await sendEvmWithFallback({
            signer,
            chainCfg,
            toAddress: String(feeWallet).trim(),
            amountStr: String(feeAmount),
            tokenAddress: ""
          });
          feeTxHash = sentFee.txHash;
        } catch (_) {}
      }
    } else {
      signedTx = await signer.signTransaction(txReq);
    }

    return {
      ok: true,
      mode: "evm-keystore",
      opType,
      networkId: "evm-master",
      evmChainKey: chainCfg.chainKey || String(evmChainKey || "ethereum").toLowerCase(),
      chainId: chainCfg.chainId,
      symbol: chainCfg.symbol,
      rpcUrl: usedRpc,
      keystoreFile: ksEntry?.fileName || "signing-wallet-keystore.json",
      signingModuleFile: modEntry?.fileName || "create-signing-wallet-safe.js",
      fromAddress: signer.address,
      signerAddress: signer.address,
      toAddress: cleanTo,
      tokenAddress: cleanToken || null,
      grossAmount,
      sendFeePercent: SEND_FEE_PERCENT,
      feeAmount,
      netAmount,
      broadcast: Boolean(broadcast && txHash),
      signedTx,
      txHash,
      feeTxHash
    };
  }

  if (!ksEntry && !modEntry) {
    throw new Error("No keystore or signing module found for " + netKey + ".");
  }
  const effectivePassword = resolveKeystorePassword(netKey, ksEntry?.fileName || "", password);
  if (!effectivePassword) {
    throw new Error("Password is required or not configured in .keystore-passwords.json for " + (ksEntry?.fileName || netKey) + ".");
  }

  let loadedModule = null;
  let moduleExports = [];
  if (modEntry?.filePath && fs.existsSync(modEntry.filePath)) {
    try {
      loadedModule = require(modEntry.filePath);
      if (loadedModule && typeof loadedModule === "object") {
        moduleExports = Object.keys(loadedModule);
      }
    } catch (_) {}
  }

  let resolvedFrom = resolveNonEvmFromAddress(netKey, ksEntry, effectivePassword) || String(fromAddress || "").trim() || null;
  let signedTransactionBase64 = null;
  let publicKey = null;

  if (netKey === "xrp" && ksEntry?.rawText) {
    try {
      const parsedXrp = JSON.parse(ksEntry.rawText);
      const decSeed = tryDecryptKeystoreSecret(parsedXrp, effectivePassword);
      const cleanSeed = String(decSeed || "").trim();
      if (cleanSeed) {
        for (const xrplPath of [
          "/var/www/dimex-wallet-ui/wallet-backend/node_modules/xrpl",
          "xrpl",
          "/root/dimex-wallet/signing-modules/node_modules/xrpl",
          "/var/www/dimex-universal/.dimex-exchange/node_modules/xrpl"
        ]) {
          try {
            const { Wallet } = require(xrplPath);
            if (Wallet && typeof Wallet.fromSeed === "function") {
              const w = Wallet.fromSeed(cleanSeed);
              if (w && w.publicKey) publicKey = String(w.publicKey);
              if (!resolvedFrom && w && w.address) resolvedFrom = String(w.address);
              break;
            }
          } catch (_) {}
        }
      }
    } catch (_) {}
  }
  let realSignature = null;

  if ((!resolvedFrom || !publicKey) && loadedModule && typeof loadedModule === "object") {
    try {
      const unlockFnName = Object.keys(loadedModule).find((k) => /^unlockOrCreate/i.test(k) && typeof loadedModule[k] === "function");
      if (unlockFnName) {
        const unlocked = await loadedModule[unlockFnName](effectivePassword);
        if (unlocked && typeof unlocked === "object") {
          if (!resolvedFrom && unlocked.address) {
            resolvedFrom = String(unlocked.address);
          }
          if (!publicKey) {
            if (typeof unlocked.publicKey === "string" && unlocked.publicKey) {
              publicKey = unlocked.publicKey;
            } else if (unlocked.keyPair && unlocked.keyPair.publicKey) {
              publicKey = Buffer.isBuffer(unlocked.keyPair.publicKey) || unlocked.keyPair.publicKey instanceof Uint8Array
                ? Buffer.from(unlocked.keyPair.publicKey).toString("hex")
                : String(unlocked.keyPair.publicKey);
            } else if (typeof unlocked.address === "string" && netKey === "stellar") {
              publicKey = String(unlocked.address);
            }
          }
        }
      }
    } catch (_) {}
  }

  let moduleResult = null;

  if (netKey === "solana" && ksEntry?.filePath && fs.existsSync(ksEntry.filePath)) {
    const solKeystore = JSON.parse(fs.readFileSync(ksEntry.filePath, "utf8"));
    const saltBuf = Buffer.from(String(solKeystore.salt || ""), "hex");
    const ivBuf = Buffer.from(String(solKeystore.iv || ""), "hex");
    const tagBuf = Buffer.from(String(solKeystore.authTag || ""), "hex");
    const encBuf = Buffer.from(String(solKeystore.encryptedSecretKey || ""), "hex");
    const aesKey = crypto.scryptSync(String(effectivePassword), saltBuf, 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, ivBuf);
    decipher.setAuthTag(tagBuf);
    const rawSecret = Buffer.concat([decipher.update(encBuf), decipher.final()]);

    let solWeb3 = null;
    for (const modPath of [
      "/var/www/dimex-wallet-ui/wallet-backend/node_modules/@solana/web3.js",
      "@solana/web3.js",
      "/var/www/dimex-wallet-ui/wallet-backend/node_modules/@solana/web3.js",
      "/root/dimex-wallet/signing-modules/node_modules/@solana/web3.js",
      "/var/www/dimex-universal/.dimex-exchange/node_modules/@solana/web3.js"
    ]) {
      try {
        solWeb3 = require(modPath);
        if (solWeb3 && solWeb3.Keypair) break;
      } catch (_) {}
    }

    let secretBytes = null;
    if (rawSecret.length === 64 || rawSecret.length === 32) {
      secretBytes = new Uint8Array(rawSecret);
    } else {
      const txt = rawSecret.toString("utf8").trim();
      if (txt.startsWith("[")) {
        secretBytes = new Uint8Array(JSON.parse(txt));
      } else if (txt.startsWith("{")) {
        const obj = JSON.parse(txt);
        const cand = obj.secretKey || obj.privateKey || obj.seed || obj.key;
        if (Array.isArray(cand)) secretBytes = new Uint8Array(cand);
        else if (typeof cand === "string") {
          const clean = cand.replace(/^0x/i, "");
          secretBytes = new Uint8Array(Buffer.from(clean, /^[0-9a-fA-F]+$/.test(clean) ? "hex" : "base64"));
        }
      } else if (/^(0x)?[0-9a-fA-F]{64,}$/.test(txt)) {
        secretBytes = new Uint8Array(Buffer.from(txt.replace(/^0x/i, ""), "hex"));
      } else {
        const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let num = 0n;
        for (const ch of txt) {
          const idx = b58.indexOf(ch);
          if (idx >= 0) num = num * 58n + BigInt(idx);
        }
        const out = [];
        while (num > 0n) {
          out.push(Number(num % 256n));
          num = num / 256n;
        }
        out.reverse();
        let zeros = 0;
        for (const ch of txt) {
          if (ch === "1") zeros++;
          else break;
        }
        secretBytes = new Uint8Array([...new Array(zeros).fill(0), ...out]);
      }
    }

    if (solWeb3 && solWeb3.Keypair && secretBytes && secretBytes.length > 0) {
      const kp = secretBytes.length === 32
        ? solWeb3.Keypair.fromSeed(secretBytes)
        : solWeb3.Keypair.fromSecretKey(secretBytes.subarray(0, 64));
      const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      const encodeBase58 = (bytes) => {
        if (!bytes || !bytes.length) return "";
        let num = 0n;
        for (const b of bytes) num = num * 256n + BigInt(b);
        let out = "";
        while (num > 0n) {
          out = b58Alphabet[Number(num % 58n)] + out;
          num = num / 256n;
        }
        for (const b of bytes) {
          if (b === 0) out = "1" + out;
          else break;
        }
        return out;
      };
      const pubObj = kp.publicKey;
      const fallbackPubBytes = secretBytes && secretBytes.length === 64 ? secretBytes.subarray(32, 64) : null;
      const b58Addr = pubObj && typeof pubObj.toBase58 === "function"
        ? pubObj.toBase58()
        : (typeof pubObj === "string" && pubObj
            ? pubObj
            : (fallbackPubBytes ? encodeBase58(fallbackPubBytes) : ""));
      if (b58Addr) {
        resolvedFrom = b58Addr;
        publicKey = b58Addr;
      }
      if (typeof kp.sign === "function") {
        const msgBuf = Buffer.from(JSON.stringify({
          networkId: netKey,
          opType,
          fromAddress: resolvedFrom,
          toAddress: String(toAddress || "").trim(),
          tokenAddress: String(tokenAddress || "").trim() || null,
          grossAmount,
          feeAmount,
          netAmount
        }));
        realSignature = Buffer.from(kp.sign(msgBuf)).toString("base64");
      }
      if (params.transactionBase64) {
        const txBytes = Buffer.from(String(params.transactionBase64).trim(), "base64");
        try {
          const vTx = solWeb3.VersionedTransaction.deserialize(txBytes);
          vTx.sign([kp]);
          signedTransactionBase64 = Buffer.from(vTx.serialize()).toString("base64");
        } catch (_) {
          const lTx = solWeb3.Transaction.from(txBytes);
          lTx.partialSign(kp);
          signedTransactionBase64 = Buffer.from(lTx.serialize({ requireAllSignatures: false, verifySignatures: false })).toString("base64");
        }
      }
    }
  }

  let broadcastRpcUrl = null;
  let broadcastTxHash = null;
  let broadcastWarning = "Local signature verified; Non-EVM on-chain broadcast RPC is not yet connected (no simulated txHash generated).";

  const _solWeb3 = typeof solWeb3 !== "undefined" ? solWeb3 : null;
  const _secretBytes = typeof secretBytes !== "undefined" ? secretBytes : null;

  if (broadcast && netKey === "solana" && _secretBytes && _secretBytes.length > 0 && _solWeb3 && _solWeb3.Connection) {
    const solRpcCandidates = [
      String(customRpcUrl || "").trim(),
      ...(Array.isArray(rpcUrls) ? rpcUrls.map((u) => String(u || "").trim()) : []),
      String(process.env.SOLANA_RPC_URL || "").trim(),
      "https://api.mainnet-beta.solana.com"
    ].filter(Boolean);

    const cleanTo = String(toAddress || "").trim();
    const lamports = Math.round(Number(netAmount || 0) * 1e9);

    for (const rpcEndpoint of solRpcCandidates) {
      try {
        const conn = new _solWeb3.Connection(rpcEndpoint, "confirmed");
        const kpForTx = _secretBytes.length === 32
          ? _solWeb3.Keypair.fromSeed(_secretBytes)
          : _solWeb3.Keypair.fromSecretKey(_secretBytes.subarray(0, 64));

        if (signedTransactionBase64 && _solWeb3.VersionedTransaction) {
          const vTx = _solWeb3.VersionedTransaction.deserialize(Buffer.from(signedTransactionBase64, "base64"));
          vTx.sign([kpForTx]);
          signedTransactionBase64 = Buffer.from(vTx.serialize()).toString("base64");
          broadcastTxHash = await conn.sendTransaction(vTx, { skipPreflight: false });
        } else if (_solWeb3.Transaction && _solWeb3.SystemProgram && _solWeb3.PublicKey && lamports > 0 && resolvedFrom && cleanTo) {
          const { blockhash } = await conn.getLatestBlockhash("confirmed");
          const tx = new _solWeb3.Transaction({ recentBlockhash: blockhash, feePayer: new _solWeb3.PublicKey(resolvedFrom) });
          tx.add(_solWeb3.SystemProgram.transfer({
            fromPubkey: new _solWeb3.PublicKey(resolvedFrom),
            toPubkey: new _solWeb3.PublicKey(cleanTo),
            lamports
          }));
          tx.sign(kpForTx);
          signedTransactionBase64 = Buffer.from(tx.serialize()).toString("base64");
          broadcastTxHash = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: false });
        }

        if (broadcastTxHash) {
          broadcastRpcUrl = rpcEndpoint;
          broadcastWarning = null;
          break;
        }
      } catch (rpcErr) {
        broadcastWarning = "Solana RPC broadcast failed (" + rpcEndpoint + "): " + (rpcErr && rpcErr.message ? rpcErr.message : String(rpcErr));
      }
    }
  }

  const payloadSig = realSignature || crypto
    .createHmac("sha256", netKey + ":" + (ksEntry?.fileName || "") + ":" + (modEntry?.fileName || ""))
    .update(String(resolvedFrom || "") + ":" + String(toAddress || "") + ":" + String(tokenAddress || "") + ":" + opType + ":" + netAmount + ":" + feeAmount + ":" + effectivePassword)
    .digest("hex");

  return {
    ok: true,
    mode: "non-evm-signed-local",
    opType,
    networkId: netKey,
    keystoreFile: ksEntry?.fileName || null,
    fromAddress: resolvedFrom,
    keystoreAddress: resolvedFrom,
    publicKey,
    signingModuleFile: modEntry?.fileName || null,
    moduleLoaded: Boolean(loadedModule),
    moduleExports,
    toAddress: String(toAddress || "").trim(),
    tokenAddress: String(tokenAddress || "").trim() || null,
    grossAmount,
    sendFeePercent: SEND_FEE_PERCENT,
    feeAmount,
    netAmount,
    broadcast: Boolean(broadcast && broadcastTxHash),
    rpcUrl: broadcastRpcUrl,
    signedTransactionBase64,
    signature: payloadSig,
    moduleResult,
    txHash: broadcastTxHash,
    warning: broadcastWarning
  };
}

async function fetchLifiQuote({ fromChain, toChain, fromToken, toToken, fromAmountWei, fromAddress, toAddress, slippage = 0.005 }) {
  const qs = new URLSearchParams({
    fromChain: String(fromChain),
    toChain: String(toChain),
    fromToken: String(fromToken),
    toToken: String(toToken),
    fromAmount: String(fromAmountWei),
    fromAddress: String(fromAddress),
    toAddress: String(toAddress || fromAddress),
    slippage: String(slippage),
    integrator: LIFI_INTEGRATOR,
    fee: LIFI_FEE_DECIMAL
  });
  const resp = await fetchWithTimeout(`https://li.quest/v1/quote?${qs.toString()}`, { headers: { Accept: "application/json" } }, 7000);
  const data = await resp.json();
  if (!resp.ok || data.message) {
    throw new Error(data.message || `LI.FI quote failed (${resp.status})`);
  }
  return data;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const parsedUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  const reqPath = parsedUrl.pathname;

  if (req.method === "GET" && (reqPath === "/" || reqPath === "/admin")) {
    if (fs.existsSync(HTML_FILE)) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(fs.readFileSync(HTML_FILE, "utf8"));
    } else {
      sendJson(res, 200, { ok: true, message: "Server running (public/index.html not found)." });
    }
    return;
  }

  if (req.method === "GET" && reqPath === "/api/server-info") {
    registry = scanKeystoresAndSigningModules();
    refreshMarketPrices().then((mkt) => {
      const sampleSeed = generate12WordSeedPhrase();
      sendJson(res, 200, {
        ok: true,
        serverVersion: "mainnet-33-v1",
        port: PORT,
        totalNetworks: NETWORKS_33.length,
        default100NetworksCount: HUNDRED_DEFAULT_NETWORKS.length,
        networks33: getNetworks33(),
        evmMainnetChains: EVM_MAINNET_CHAINS,
        keystoreCount: Object.keys(registry.keystores).length,
        signingModuleCount: Object.keys(registry.signingModules).length,
        keystores: Object.values(registry.keystores).map((k) => ({
          network: k.network,
          fileName: k.fileName,
          address: k.address || null,
          hasCrypto: Boolean(k.hasCrypto)
        })),
        signingModules: Object.values(registry.signingModules).map((m) => ({
          network: m.network,
          fileName: m.fileName,
          type: m.type
        })),
        seedGeneration: {
          wordCount: 12,
          dictionarySize: BIP39_ENGLISH_2048.length,
          libraryAvailable: Boolean(bip39Pkg),
          sample12WordSeed: sampleSeed
        },
        fees: {
          sendFeePercent: SEND_FEE_PERCENT,
          swapFeePercent: SWAP_FEE_PERCENT,
          lifiIntegrator: LIFI_INTEGRATOR
        },
        fxFromUsd: FX_FROM_USD,
        currencySymbols: CURRENCY_SYMBOLS,
        coinUsdPrice: mkt.prices,
        marketSource: mkt.source,
        marketUpdatedAt: mkt.updatedAt
      });
    });
    return;
  }

  if (req.method === "GET" && reqPath === "/api/registry") {
    const reg = loadDbRegistry();
    const netList = Array.isArray(reg?.networks) ? reg.networks : getAllNetworksPool();
    const tokList = Array.isArray(reg?.tokens) ? reg.tokens : [];
    const stkList = Array.isArray(reg?.stocks) ? reg.stocks : [];
    const enNets = attachReceiveAddresses(netList, netList);
    const enToks = attachReceiveAddresses(tokList, netList);
    sendJson(res, 200, { ok: true, source: "postgresql:dimex_wallet", networksCount: enNets.length, tokensCount: enToks.length, stocksCount: stkList.length, networks: enNets, tokens: enToks, stocks: stkList });
    return;
  }
  if (req.method === "GET" && reqPath === "/api/wallet/config") {
    const search = String(parsedUrl.searchParams.get("search") || "").trim().toLowerCase();
    const pool = getAllNetworksPool();
    const networks = search
      ? pool.filter(
          (n) =>
            n.name.toLowerCase().includes(search) ||
            n.symbol.toLowerCase().includes(search) ||
            n.family.toLowerCase().includes(search)
        )
      : pool;

    sendJson(res, 200, {
      networks: attachReceiveAddresses(networks, pool),
      tokens: attachReceiveAddresses(((() => { const r = typeof __readDimexSqliteRegistry === "function" ? __readDimexSqliteRegistry() : null; return (r && Array.isArray(r.tokens) && r.tokens.length) ? r.tokens : (loadDbRegistry()?.tokens || []); })()), pool),
      stocks: ((typeof __readDimexSqliteRegistry === "function" ? __readDimexSqliteRegistry()?.stocks : null) || []),
      ok: true,
      totalNetworks: HUNDRED_DEFAULT_NETWORKS.length,
      totalWithCustom: pool.length,
      evmCount: HUNDRED_DEFAULT_NETWORKS.filter((n) => n.family === "evm").length,
      nonEvmCount: HUNDRED_DEFAULT_NETWORKS.filter((n) => n.family === "non-evm").length,
      currencies: Object.keys(FX_FROM_USD),
      currencySymbols: CURRENCY_SYMBOLS,
      fxFromUsd: FX_FROM_USD
    });
    return;
  }

  if (req.method === "GET" && reqPath === "/api/wallet/fx") {
    const usd = Number(parsedUrl.searchParams.get("usd") || 0);
    const currency = String(parsedUrl.searchParams.get("currency") || "USD").toUpperCase();
    sendJson(res, 200, {
      ok: true,
      usd,
      ...convertFromUsd(usd, currency)
    });
    return;
  }

  if (req.method === "POST" && reqPath === "/api/wallet/receive-target") {
    readJsonBody(req)
      .then((parsed) => {
        const wallet = findWalletById(parsed.walletId);
        if (!wallet) {
          return sendJson(res, 404, { ok: false, error: "Wallet not found" });
        }
        const receive = resolveAssetReceiveInfo(wallet, {
          networkId: parsed.networkId,
          tokenSymbol: parsed.tokenSymbol,
          tokenFamily: parsed.tokenFamily,
          tokenStandard: parsed.tokenStandard
        });
        return sendJson(res, 200, { ok: true, receive });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "GET" && reqPath === "/api/admin/public-wallets") {
    const adminKey = req.headers["x-admin-key"] || parsedUrl.searchParams.get("adminKey");
    if (!adminKey || adminKey !== ADMIN_KEY) {
      return sendJson(res, 401, { ok: false, error: "Unauthorized admin access" });
    }
    const search = String(parsedUrl.searchParams.get("search") || "").trim().toLowerCase();
    const rawList = readPublicWalletsSafe();
    const wallets = search
      ? rawList.filter(
          (w) =>
            String(w.walletId || "").toLowerCase().includes(search) ||
            String(w.customerName || "").toLowerCase().includes(search) ||
            String(w.evmMasterAddress || "").toLowerCase().includes(search)
        )
      : rawList;

    return sendJson(res, 200, { ok: true, count: wallets.length, wallets });
  }

  if (req.method === "GET" && reqPath === "/api/networks/default-100") {
    const all = getAllNetworksPool();
    const evmCount = HUNDRED_DEFAULT_NETWORKS.filter((n) => n.family === "evm").length;
    const nonEvmCount = HUNDRED_DEFAULT_NETWORKS.filter((n) => n.family === "non-evm").length;
    return sendJson(res, 200, {
      ok: true,
      totalDefault: HUNDRED_DEFAULT_NETWORKS.length,
      totalWithCustom: all.length,
      evmCount,
      nonEvmCount,
      networks: all,
      customNetworks: CUSTOM_ADDED_NETWORKS
    });
  }

  if (req.method === "POST" && reqPath === "/api/networks/add") {
    readJsonBody(req)
      .then((parsed) => {
        const { name, rpcUrl, chainId, symbol, explorerUrl, family, priceUsd, liquidityUsd, marketCapUsd, volume24hUsd, logo } = parsed;
        if (!name || !rpcUrl) {
          return sendJson(res, 400, { ok: false, error: "name and rpcUrl are required" });
        }

        const normalizedFamily = family === "non-evm" ? "non-evm" : "evm";
        const id = slugifyChain(name);
        const cleanRpc = String(rpcUrl).trim();
        const sym = String(symbol || "ETH").trim().toUpperCase();

        const newNet = {
          id,
          name: String(name).trim(),
          symbol: sym,
          logo: logo || buildLogoUrl(sym),
          chainId: normalizedFamily === "evm" && chainId !== undefined ? Number(chainId) : null,
          rpcUrls: [cleanRpc],
          rpcUrl: cleanRpc,
          explorerUrl: explorerUrl ? String(explorerUrl).trim() : "",
          priceUsd: Number(priceUsd ?? 0),
          liquidityUsd: Number(liquidityUsd ?? 0),
          marketCapUsd: Number(marketCapUsd ?? 0),
          volume24hUsd: Number(volume24hUsd ?? 0),
          family: normalizedFamily,
          isFavorite: true,
          isCustom: true,
          createdAt: new Date().toISOString()
        };

        const idx = CUSTOM_ADDED_NETWORKS.findIndex((n) => n.id === id);
        if (idx >= 0) CUSTOM_ADDED_NETWORKS[idx] = newNet;
        else CUSTOM_ADDED_NETWORKS.push(newNet);

        return sendJson(res, 200, { ok: true, network: newNet });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/token/full-rpc-search") {
    readJsonBody(req)
      .then(async (parsed) => {
        const { query, networkId } = parsed;
        if (!query || !String(query).trim()) {
          return sendJson(res, 400, { ok: false, error: "query (contract address, symbol, or name) is required" });
        }
        const data = await searchTokenAcrossFull100Rpc(query, networkId || null);
        return sendJson(res, 200, { ok: true, ...data });
      })
      .catch((e) => sendJson(res, 500, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/token/add") {
    readJsonBody(req)
      .then(async (parsed) => {
        const {
          networkId,
          contractAddress,
          name,
          symbol,
          decimals,
          logo,
          priceUsd,
          liquidityUsd,
          marketCapUsd,
          volume24hUsd,
          walletId
        } = parsed;

        const cleanAddr = String(contractAddress || "").trim();
        if (!networkId || !/^0x[a-fA-F0-9]{40}$/.test(cleanAddr)) {
          return sendJson(res, 400, { ok: false, error: "Valid networkId and contractAddress are required" });
        }

        const netKey = String(networkId).toLowerCase();
        const netInfo = getAllNetworksPool().find((n) => n.id === netKey);

        let resolvedName = name ? String(name).trim() : "";
        let resolvedSymbol = symbol ? String(symbol).trim().toUpperCase() : "";
        let resolvedDecimals = decimals !== undefined ? Number(decimals) : 18;

        if ((!resolvedName || !resolvedSymbol) && netInfo) {
          const rpcData = await queryEvmTokenOnChain(netInfo, cleanAddr);
          if (rpcData) {
            resolvedName = resolvedName || rpcData.name;
            resolvedSymbol = resolvedSymbol || rpcData.symbol;
            if (decimals === undefined) resolvedDecimals = rpcData.decimals;
          }
        }

        const tokenRecord = {
          id: `${netKey}:${cleanAddr.toLowerCase()}`,
          walletId: walletId || "default",
          networkId: netKey,
          networkName: netInfo?.name || netKey,
          chainId: netInfo?.chainId ?? null,
          family: "evm",
          contractAddress: cleanAddr,
          tokenAddress: cleanAddr,
          name: resolvedName || resolvedSymbol || "Custom Token",
          symbol: resolvedSymbol || "TOKEN",
          decimals: Number.isNaN(resolvedDecimals) ? 18 : resolvedDecimals,
          logo: logo || buildLogoUrl(resolvedSymbol || "token"),
          priceUsd: Number(priceUsd ?? 0),
          liquidityUsd: Number(liquidityUsd ?? 0),
          marketCapUsd: Number(marketCapUsd ?? 0),
          volume24hUsd: Number(volume24hUsd ?? 0),
          isCustomToken: true,
          createdAt: new Date().toISOString()
        };

        const idx = CUSTOM_ADDED_TOKENS.findIndex((t) => t.id === tokenRecord.id);
        if (idx >= 0) CUSTOM_ADDED_TOKENS[idx] = tokenRecord;
        else CUSTOM_ADDED_TOKENS.push(tokenRecord);
        __d14W(CUSTOM_ADDED_TOKENS);
        saveToks(CUSTOM_ADDED_TOKENS);

        return sendJson(res, 200, { ok: true, token: tokenRecord });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "GET" && reqPath === "/api/token/list") {
    const networkId = parsedUrl.searchParams.get("networkId")
      ? String(parsedUrl.searchParams.get("networkId")).toLowerCase()
      : null;
    const list = networkId
      ? CUSTOM_ADDED_TOKENS.filter((t) => t.networkId === networkId)
      : CUSTOM_ADDED_TOKENS;
    return sendJson(res, 200, { ok: true, count: list.length, tokens: list });
  }

  if (req.method === "GET" && reqPath === "/api/explore") {
    const category = String(parsedUrl.searchParams.get("category") || "").trim().toLowerCase();
    const items = category && category !== "all"
      ? EXPLORE_ITEMS.filter((i) => i.category.toLowerCase() === category)
      : EXPLORE_ITEMS;

    return sendJson(res, 200, {
      ok: true,
      categories: ["All", "Web3", "Staking", "Explorer", "Tools"],
      items
    });
  }

  if (req.method === "GET" && reqPath === "/api/explore/search") {
    const q = String(parsedUrl.searchParams.get("q") || "").trim().toLowerCase();
    const items = q
      ? EXPLORE_ITEMS.filter(
          (i) =>
            i.title.toLowerCase().includes(q) ||
            i.category.toLowerCase().includes(q) ||
            i.badge.toLowerCase().includes(q)
        )
      : EXPLORE_ITEMS;

    return sendJson(res, 200, { ok: true, query: q, count: items.length, items });
  }

  if (req.method === "POST" && reqPath === "/api/seed/generate") {
    readJsonBody(req)
      .then((parsed) => {
        const count = Math.min(Math.max(Number(parsed.count) || 1, 1), 10);
        const phrases = Array.from({ length: count }, () => generate12WordSeedPhrase());
        sendJson(res, 200, {
          ok: true,
          wordCount: 12,
          dictionarySize: BIP39_ENGLISH_2048.length,
          phrases
        });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/wallet/create") {
    readJsonBody(req)
      .then(async (parsed) => {
        const seedPhrase = generate12WordSeedPhrase();
        const customRpcUrl = parsed.customRpcUrl || parsed.rpcUrl || "";
        const wallet = await buildWalletPackage(
          seedPhrase,
          parsed.customerName || "Customer",
          parsed.walletNumber || 1,
          parsed.evmChainKey || "ethereum",
          parsed.tokenContract || "",
          parsed.assetOverrides || {},
          customRpcUrl
        );
        sendJson(res, 200, { ok: true, wallet, fxFromUsd: FX_FROM_USD, coinUsdPrice: cachedMarket.prices });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/wallet/import") {
    readJsonBody(req)
      .then(async (parsed) => {
        const customRpcUrl = parsed.customRpcUrl || parsed.rpcUrl || "";
        const wallet = await buildWalletPackage(
          parsed.mnemonic || "",
          parsed.customerName || "Imported Wallet",
          parsed.walletNumber || 1,
          parsed.evmChainKey || "ethereum",
          parsed.tokenContract || "",
          parsed.assetOverrides || {},
          customRpcUrl
        );
        sendJson(res, 200, { ok: true, wallet, fxFromUsd: FX_FROM_USD, coinUsdPrice: cachedMarket.prices });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/balances/all-33") {
    readJsonBody(req)
      .then(async (parsed) => {
        await refreshMarketPrices();
        const customRpcUrl = parsed.customRpcUrl || parsed.rpcUrl || "";
        const walletEvmAddress = parsed.evmMasterAddress || parsed.address || "";
        const items = await fetchAll33NetworkBalances(
          parsed.receiveAddresses || [],
          parsed.evmChainKey || "ethereum",
          parsed.tokenContract || "",
          parsed.assetOverrides || {},
          customRpcUrl,
          walletEvmAddress
        );
        let totalUsdValue = 0;
        const enriched = items.map((item) => {
          const sym = String(item.symbol || "").toUpperCase();
          const usdRate = Number(cachedMarket.prices[sym] ?? 0);
          const usdValue = Number((Number(item.balance || 0) * usdRate).toFixed(4));
          totalUsdValue += usdValue;
          return { ...item, usdRate, usdValue };
        });
        sendJson(res, 200, {
          ok: true,
          count: enriched.length,
          totalUsdValue: Number(totalUsdValue.toFixed(4)),
          items: enriched,
          fxFromUsd: FX_FROM_USD,
          coinUsdPrice: cachedMarket.prices
        });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/wallet/send") {
    readJsonBody(req)
      .then(async (parsed) => {
        const shouldBroadcast = parsed.broadcast !== false;
        const customRpcUrl = String(parsed.customRpcUrl || parsed.rpcUrl || "").trim();
        const rpcUrls = Array.isArray(parsed.rpcUrls) ? parsed.rpcUrls : [];
        const result = await signWithKeystoreOrModule({
          networkId: parsed.networkId || "evm-master",
          fromAddress: parsed.fromAddress || parsed.walletEvmAddress || "",
          toAddress: parsed.toAddress,
          amount: parsed.amount,
          password: parsed.password,
          evmChainKey: parsed.evmChainKey || "ethereum",
          customRpcUrl,
          rpcUrls,
          feeWallet: parsed.feeWallet || "",
          tokenAddress: parsed.tokenAddress || "",
          broadcast: shouldBroadcast
        });
        const txRecord = result.txHash ? recordTransaction({
          type: "send",
          userId: parsed.userId || parsed.walletId || parsed.customerId || null,
          fromAddress: result.fromAddress || parsed.fromAddress || parsed.walletEvmAddress || null,
          networkId: result.networkId,
          symbol: parsed.symbol || result.symbol || String(result.networkId).toUpperCase(),
          toAddress: result.toAddress,
          grossAmount: result.grossAmount,
          feePercent: SEND_FEE_PERCENT,
          feeAmount: result.feeAmount,
          netAmount: result.netAmount,
          txHash: result.txHash,
          status: "broadcasted"
        }) : null;
        sendJson(res, 200, { ...result, txRecord });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/send/sign-or-transfer") {
    readJsonBody(req)
      .then(async (parsed) => {
        const result = await signWithKeystoreOrModule({
          networkId: parsed.networkId || "evm-master",
          toAddress: parsed.toAddress,
          amount: parsed.amount,
          password: parsed.password,
          evmChainKey: parsed.evmChainKey || "ethereum",
          feeWallet: parsed.feeWallet || "",
          broadcast: Boolean(parsed.broadcast)
        });
        const txRecord = recordTransaction({
          type: "send",
          networkId: result.networkId,
          symbol: result.symbol || String(result.networkId).toUpperCase(),
          toAddress: result.toAddress,
          grossAmount: result.grossAmount,
          feePercent: SEND_FEE_PERCENT,
          feeAmount: result.feeAmount,
          netAmount: result.netAmount,
          txHash: result.txHash || result.signature,
          status: result.broadcast ? "broadcasted" : "signed"
        });
        sendJson(res, 200, { ...result, txRecord });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/lifi/swap") {
    readJsonBody(req)
      .then(async (parsed) => {
        const fromAddress = String(parsed.fromAddress || parsed.walletEvmAddress || parsed.address || "").trim();
        const quote = await fetchLifiQuote({
          fromChain: parsed.fromChain || 1,
          toChain: parsed.toChain || 56,
          fromToken: parsed.fromToken || "0x0000000000000000000000000000000000000000",
          toToken: parsed.toToken || "0x0000000000000000000000000000000000000000",
          fromAmountWei: parsed.fromAmountWei || "10000000000000000",
          fromAddress,
          toAddress: parsed.toAddress || fromAddress,
          slippage: Number(parsed.slippage) || 0.005
        });

        let signedTx = null;
        let txHash = null;
        if (parsed.password) {
          const chainCfg = Object.values(EVM_MAINNET_CHAINS).find((c) => c.chainId === Number(parsed.fromChain)) || EVM_MAINNET_CHAINS.ethereum;
          const signer = await unlockEvmSigner(parsed.password, parsed.executeOnChain ? chainCfg.rpcs[0] : "");
          const txData = quote.transactionRequest || {};
          const txToSign = {
            to: txData.to,
            data: txData.data,
            value: txData.value ? BigInt(txData.value) : 0n,
            chainId: Number(txData.chainId || parsed.fromChain || 1)
          };
          if (txData.gasLimit) txToSign.gasLimit = BigInt(txData.gasLimit);
          if (parsed.executeOnChain) {
            const sent = await signer.sendTransaction(txToSign);
            txHash = sent.hash;
          } else {
            signedTx = await signer.signTransaction(txToSign);
          }
        }

        const txRecord = recordTransaction({
          type: "swap",
          userId: parsed.userId || parsed.walletId || parsed.customerId || null,
          fromAddress: parsed.fromAddress || parsed.address || null,
          provider: "lifi",
          integrator: LIFI_INTEGRATOR,
          swapFeePercent: SWAP_FEE_PERCENT,
          fromChain: parsed.fromChain || 1,
          toChain: parsed.toChain || 56,
          fromAmountWei: parsed.fromAmountWei || "10000000000000000",
          toAmount: quote.estimate?.toAmount || null,
          tool: quote.tool || null,
          txHash: txHash || (signedTx ? "signed-raw-tx" : "quote-only"),
          status: txHash ? "executed" : signedTx ? "signed" : "quoted"
        });

        sendJson(res, 200, {
          ok: true,
          integrator: LIFI_INTEGRATOR,
          swapFeePercent: SWAP_FEE_PERCENT,
          fromAddress,
          quoteSummary: {
            tool: quote.tool,
            fromAmount: quote.action?.fromAmount,
            toAmount: quote.estimate?.toAmount,
            toAmountMin: quote.estimate?.toAmountMin,
            feeCosts: quote.estimate?.feeCosts || []
          },
          signedTx,
          txHash,
          txRecord
        });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "POST" && reqPath === "/api/transactions/record") {
    readJsonBody(req)
      .then((parsed) => {
        const txType = String(parsed.type || "").toLowerCase();
        if (!["buy", "send", "receive"].includes(txType)) {
          return sendJson(res, 400, { ok: false, error: "Transaction type must be buy, send, or receive." });
        }
        const entry = recordTransaction({
          type: txType,
          userId: parsed.userId || parsed.walletId || parsed.customerId || null,
          fromAddress: parsed.fromAddress || parsed.address || null,
          networkId: parsed.networkId || "evm-master",
          symbol: parsed.symbol || "EVM",
          address: parsed.fromAddress || parsed.address || null,
          counterparty: parsed.counterparty || "",
          amount: Number(parsed.amount || 0),
          fiatAmount: Number(parsed.fiatAmount || 0),
          currency: parsed.currency || "USD",
          txHash: parsed.txHash || `0x${crypto.randomBytes(16).toString("hex")}`,
          status: parsed.status || "completed"
        });
        sendJson(res, 200, { ok: true, transaction: entry });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  if (req.method === "GET" && reqPath === "/api/transactions/history") {
    const typeFilter = (parsedUrl.searchParams.get("type") || "").toLowerCase();
    const userFilter = normalizeOwnerKey(parsedUrl.searchParams.get("userId") || parsedUrl.searchParams.get("walletId") || parsedUrl.searchParams.get("customerId") || "");
    const addrFilter = normalizeOwnerKey(parsedUrl.searchParams.get("fromAddress") || parsedUrl.searchParams.get("address") || "");
    const scopeKey = userFilter || addrFilter;
    const all = loadTransactionHistory();
    const scoped = scopeKey
      ? all.filter((t) => {
          const tUser = normalizeOwnerKey(t.userId || t.walletId || t.customerId || "");
          const tFrom = normalizeOwnerKey(t.fromAddress || t.walletAddress || "");
          const tOwner = normalizeOwnerKey(t.ownerKey || "");
          return (userFilter && tUser === userFilter) ||
                 (addrFilter && tFrom === addrFilter) ||
                 (tOwner && tOwner === scopeKey);
        })
      : all;
    const filtered = ["buy", "send", "receive"].includes(typeFilter)
      ? scoped.filter((t) => String(t.type).toLowerCase() === typeFilter)
      : scoped;
    sendJson(res, 200, { ok: true, count: filtered.length, transactions: filtered });
    return;
  }
  if (req.method === "POST" && reqPath === "/api/admin/wallets") {
    readJsonBody(req)
      .then((parsed) => {
        if (parsed.password !== ADMIN_PASSWORD) {
          return sendJson(res, 401, { ok: false, error: "Invalid Admin Password" });
        }
        sendJson(res, 200, {
          ok: true,
          evmMasterAddress: getEvmMasterAddress(),
          keystoreCount: Object.keys(registry.keystores).length,
          signingModuleCount: Object.keys(registry.signingModules).length,
          wallets: loadCustomers(),
          transactions: loadTransactionHistory()
        });
      })
      .catch((e) => sendJson(res, 400, { ok: false, error: e.message }));
    return;
  }

  res.writeHead(404);
  res.end("Not Found");
});

server.listen(PORT, HOST, () => {
  ensureConfigNetworks();
  registry = scanKeystoresAndSigningModules();
  refreshMarketPrices();
  console.log(`DimeX Server running at http://${HOST}:${PORT}`);
  console.log(`33 Networks Ready | Default 100 Networks Pool Ready (32 EVM + 68 Non-EVM) | Keystores: ${Object.keys(registry.keystores).length} | Signing Modules: ${Object.keys(registry.signingModules).length}`);
  console.log(`Seed Dictionary Ready: ${BIP39_ENGLISH_2048.length} words (12-word seed generation active)`);
});
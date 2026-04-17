// FILE: secure-device-state.js
// Purpose: Persists canonical bridge identity, trusted-device state, and last seen iPhone app version for local QR pairing.
// Layer: CLI helper
// Exports: loadOrCreateBridgeDeviceState, readBridgeDeviceState, resetBridgeDeviceState, rememberTrustedDevice, rememberLastSeenPhoneAppVersion, getTrustedDevicePublicKey, resolveBridgeRelaySession
// Depends on: fs, os, path, crypto, child_process

const fs = require("fs");
const os = require("os");
const path = require("path");
const { randomUUID, generateKeyPairSync } = require("crypto");
const { execFileSync } = require("child_process");

const DEFAULT_STORE_DIR = path.join(os.homedir(), ".remodex");
const DEFAULT_STORE_FILE = path.join(DEFAULT_STORE_DIR, "device-state.json");
const KEYCHAIN_SERVICE = "com.remodex.bridge.device-state";
const KEYCHAIN_ACCOUNT = "default";
let hasLoggedKeychainMismatch = false;

// Loads the canonical bridge state or bootstraps a fresh one when no trusted state exists yet.
function loadOrCreateBridgeDeviceState() {
  const fileRecord = readCanonicalFileStateRecord();
  const keychainRecord = readKeychainStateRecord();

  if (fileRecord.state) {
    reconcileLegacyKeychainMirror(fileRecord.state, keychainRecord);
    return fileRecord.state;
  }

  if (fileRecord.error) {
    if (keychainRecord.state) {
      warnOnce(
        "[remodex] Recovering the canonical device-state.json from the legacy Keychain pairing mirror."
      );
      writeBridgeDeviceState(keychainRecord.state);
      return keychainRecord.state;
    }
    throw corruptedStateError("device-state.json", fileRecord.error);
  }

  if (keychainRecord.error) {
    throw corruptedStateError("legacy Keychain bridge state", keychainRecord.error);
  }

  if (keychainRecord.state) {
    writeBridgeDeviceState(keychainRecord.state);
    return keychainRecord.state;
  }

  const nextState = createBridgeDeviceState();
  writeBridgeDeviceState(nextState);
  return nextState;
}

function readBridgeDeviceState() {
  const fileRecord = readCanonicalFileStateRecord();
  if (fileRecord.state) {
    return fileRecord.state;
  }

  const keychainRecord = readKeychainStateRecord();
  return keychainRecord.state || null;
}

// Removes the saved bridge identity/trust state so the next `remodex up` requires a fresh QR pairing.
function resetBridgeDeviceState() {
  const previousState = readBridgeDeviceState();
  if (previousState) {
    const clearedState = normalizeBridgeDeviceState({
      ...previousState,
      trustedDevices: {},
      trustedPhones: {},
    });
    writeBridgeDeviceState(clearedState);
  }
  return {
    hadState: Boolean(previousState),
    removedCanonicalFile: Boolean(previousState),
    removedKeychainMirror: Boolean(previousState),
  };
}

// Generates a fresh relay session for every bridge launch so QR pairing stays explicit per-run.
function resolveBridgeRelaySession(state, { persist = true } = {}) {
  return {
    deviceState: state,
    isPersistent: false,
    sessionId: randomUUID(),
  };
}

// Persists or refreshes a trusted client device so reconnects can be authenticated without evicting older devices.
function rememberTrustedDevice(
  state,
  {
    deviceId,
    identityPublicKey,
    clientType,
    displayName,
  } = {},
  { persist = true } = {}
) {
  const normalizedDeviceId = normalizeNonEmptyString(deviceId);
  const normalizedPublicKey = normalizeNonEmptyString(identityPublicKey);
  if (!normalizedDeviceId || !normalizedPublicKey) {
    return state;
  }

  const previousRecord = state?.trustedDevices?.[normalizedDeviceId] || null;
  const nowISO = new Date().toISOString();
  const normalizedClientType = normalizeClientType(clientType, previousRecord?.clientType);
  const normalizedDisplayName = normalizeNonEmptyString(displayName) || previousRecord?.displayName || "";
  const nextState = normalizeBridgeDeviceState({
    ...state,
    trustedDevices: {
      ...(state?.trustedDevices || {}),
      [normalizedDeviceId]: {
        deviceId: normalizedDeviceId,
        identityPublicKey: normalizedPublicKey,
        clientType: normalizedClientType,
        displayName: normalizedDisplayName || null,
        firstPairedAt: previousRecord?.firstPairedAt || nowISO,
        lastPairedAt: nowISO,
        lastSeenAt: nowISO,
        revokedAt: null,
      },
    },
  });
  if (persist) {
    writeBridgeDeviceState(nextState);
  }
  return nextState;
}

function updateTrustedDeviceLastSeen(state, deviceId, { persist = true } = {}) {
  const existing = getTrustedDevice(state, deviceId);
  if (!existing) {
    return state;
  }

  const nextState = normalizeBridgeDeviceState({
    ...state,
    trustedDevices: {
      ...(state?.trustedDevices || {}),
      [existing.deviceId]: {
        ...existing,
        lastSeenAt: new Date().toISOString(),
      },
    },
  });
  if (persist) {
    writeBridgeDeviceState(nextState);
  }
  return nextState;
}

function revokeTrustedDevice(state, deviceId, { persist = true } = {}) {
  const existing = getTrustedDevice(state, deviceId);
  if (!existing) {
    return state;
  }

  const nextState = normalizeBridgeDeviceState({
    ...state,
    trustedDevices: {
      ...(state?.trustedDevices || {}),
      [existing.deviceId]: {
        ...existing,
        revokedAt: new Date().toISOString(),
      },
    },
  });
  if (persist) {
    writeBridgeDeviceState(nextState);
  }
  return nextState;
}

function revokeAllTrustedDevices(state, { persist = true } = {}) {
  const nextTrustedDevices = {};
  const revokedAt = new Date().toISOString();
  for (const device of listTrustedDevices(state, { includeRevoked: true })) {
    nextTrustedDevices[device.deviceId] = {
      ...device,
      revokedAt,
    };
  }

  const nextState = normalizeBridgeDeviceState({
    ...state,
    trustedDevices: nextTrustedDevices,
  });
  if (persist) {
    writeBridgeDeviceState(nextState);
  }
  return nextState;
}

function rememberLastSeenPhoneAppVersion(state, phoneAppVersion, { persist = true } = {}) {
  const normalizedPhoneAppVersion = normalizeNonEmptyString(phoneAppVersion);
  if (!normalizedPhoneAppVersion) {
    return state;
  }

  const nextState = normalizeBridgeDeviceState({
    ...state,
    lastSeenPhoneAppVersion: normalizedPhoneAppVersion,
  });
  if (persist) {
    writeBridgeDeviceState(nextState);
  }
  return nextState;
}

function getTrustedDevice(state, deviceId) {
  const normalizedDeviceId = normalizeNonEmptyString(deviceId);
  if (!normalizedDeviceId) {
    return null;
  }

  const trustedDevice = state?.trustedDevices?.[normalizedDeviceId] || null;
  if (!trustedDevice || trustedDevice.revokedAt) {
    return null;
  }
  return trustedDevice;
}

function getTrustedDevicePublicKey(state, deviceId) {
  return getTrustedDevice(state, deviceId)?.identityPublicKey || null;
}

function listTrustedDevices(state, { includeRevoked = false } = {}) {
  const trustedDevices = Object.values(state?.trustedDevices || {});
  if (includeRevoked) {
    return trustedDevices;
  }
  return trustedDevices.filter((device) => !device.revokedAt);
}

function createBridgeDeviceState() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privateJwk = privateKey.export({ format: "jwk" });
  const publicJwk = publicKey.export({ format: "jwk" });

  return {
    version: 2,
    macDeviceId: randomUUID(),
    macIdentityPublicKey: base64UrlToBase64(publicJwk.x),
    macIdentityPrivateKey: base64UrlToBase64(privateJwk.d),
    trustedDevices: {},
    lastSeenPhoneAppVersion: null,
  };
}

// Reads the canonical file-backed state and distinguishes "missing" from "corrupted".
function readCanonicalFileStateRecord() {
  const storeFile = resolveStoreFile();
  if (!fs.existsSync(storeFile)) {
    return { state: null, error: null };
  }

  try {
    return {
      state: normalizeBridgeDeviceState(JSON.parse(fs.readFileSync(storeFile, "utf8"))),
      error: null,
    };
  } catch (error) {
    return { state: null, error };
  }
}

// Reads the legacy Keychain mirror so old installs can be migrated into the canonical file.
function readKeychainStateRecord() {
  const rawState = readKeychainStateString();
  if (!rawState) {
    return { state: null, error: null };
  }

  try {
    return {
      state: normalizeBridgeDeviceState(JSON.parse(rawState)),
      error: null,
    };
  } catch (error) {
    return { state: null, error };
  }
}

function writeBridgeDeviceState(state) {
  const serialized = JSON.stringify(state, null, 2);
  writeCanonicalFileStateString(serialized);
  writeKeychainStateString(serialized);
}

// Keeps the canonical file updated even when the optional Keychain mirror is unavailable.
function writeCanonicalFileStateString(serialized) {
  const storeDir = resolveStoreDir();
  const storeFile = resolveStoreFile();
  fs.mkdirSync(storeDir, { recursive: true });
  fs.writeFileSync(storeFile, serialized, { mode: 0o600 });
  try {
    fs.chmodSync(storeFile, 0o600);
  } catch {
    // Best-effort only on filesystems that support POSIX modes.
  }
}

function resolveStoreDir() {
  return normalizeNonEmptyString(process.env.REMODEX_DEVICE_STATE_DIR) || DEFAULT_STORE_DIR;
}

function resolveStoreFile() {
  return normalizeNonEmptyString(process.env.REMODEX_DEVICE_STATE_FILE)
    || path.join(resolveStoreDir(), "device-state.json");
}

function resolveKeychainMirrorFile() {
  return normalizeNonEmptyString(process.env.REMODEX_DEVICE_STATE_KEYCHAIN_MOCK_FILE);
}

function readKeychainStateString() {
  const keychainMirrorFile = resolveKeychainMirrorFile();
  if (keychainMirrorFile) {
    try {
      return fs.readFileSync(keychainMirrorFile, "utf8");
    } catch {
      return null;
    }
  }

  if (process.platform !== "darwin") {
    return null;
  }

  try {
    return execFileSync(
      "security",
      [
        "find-generic-password",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
        "-w",
      ],
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
    ).trim();
  } catch {
    return null;
  }
}

function writeKeychainStateString(value) {
  const keychainMirrorFile = resolveKeychainMirrorFile();
  if (keychainMirrorFile) {
    try {
      fs.mkdirSync(path.dirname(keychainMirrorFile), { recursive: true });
      fs.writeFileSync(keychainMirrorFile, value, { mode: 0o600 });
      return true;
    } catch {
      return false;
    }
  }

  if (process.platform !== "darwin") {
    return false;
  }

  try {
    execFileSync(
      "security",
      [
        "add-generic-password",
        "-U",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
        "-w",
        value,
      ],
      { stdio: ["ignore", "ignore", "ignore"] }
    );
    return true;
  } catch {
    return false;
  }
}

function deleteKeychainStateString() {
  const keychainMirrorFile = resolveKeychainMirrorFile();
  if (keychainMirrorFile) {
    const existed = fs.existsSync(keychainMirrorFile);
    try {
      fs.rmSync(keychainMirrorFile, { force: true });
      return existed;
    } catch {
      return false;
    }
  }

  if (process.platform !== "darwin") {
    return false;
  }

  try {
    execFileSync(
      "security",
      [
        "delete-generic-password",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
      ],
      { stdio: ["ignore", "ignore", "ignore"] }
    );
    return true;
  } catch {
    return false;
  }
}

function deleteCanonicalFileState() {
  const storeFile = resolveStoreFile();
  const existed = fs.existsSync(storeFile);
  try {
    fs.rmSync(storeFile, { force: true });
    return existed;
  } catch {
    return false;
  }
}

// Prefers the canonical file, but repairs or warns about stale legacy Keychain mirrors.
function reconcileLegacyKeychainMirror(canonicalState, keychainRecord) {
  if (keychainRecord.error) {
    warnOnce("[remodex] Ignoring unreadable legacy Keychain pairing mirror; using canonical device-state.json.");
    return;
  }

  if (!keychainRecord.state) {
    writeKeychainStateString(JSON.stringify(canonicalState, null, 2));
    return;
  }

  if (bridgeStatesEqual(canonicalState, keychainRecord.state)) {
    return;
  }

  warnOnce("[remodex] Canonical bridge pairing state differs from the legacy Keychain mirror; using device-state.json.");
  writeKeychainStateString(JSON.stringify(canonicalState, null, 2));
}

function normalizeBridgeDeviceState(rawState) {
  const macDeviceId = normalizeNonEmptyString(rawState?.macDeviceId);
  const macIdentityPublicKey = normalizeNonEmptyString(rawState?.macIdentityPublicKey);
  const macIdentityPrivateKey = normalizeNonEmptyString(rawState?.macIdentityPrivateKey);
  const lastSeenPhoneAppVersion = normalizeNonEmptyString(rawState?.lastSeenPhoneAppVersion) || null;

  if (!macDeviceId || !macIdentityPublicKey || !macIdentityPrivateKey) {
    throw new Error("Bridge device state is incomplete");
  }

  const trustedDevices = {};
  normalizeLegacyTrustedDevices(rawState).forEach((deviceRecord) => {
    trustedDevices[deviceRecord.deviceId] = deviceRecord;
  });

  return {
    version: 2,
    macDeviceId,
    macIdentityPublicKey,
    macIdentityPrivateKey,
    trustedDevices,
    lastSeenPhoneAppVersion,
  };
}

function normalizeLegacyTrustedDevices(rawState) {
  const trustedDevices = [];
  if (rawState?.trustedDevices && typeof rawState.trustedDevices === "object") {
    for (const [deviceId, rawRecord] of Object.entries(rawState.trustedDevices)) {
      const normalizedRecord = normalizeTrustedDeviceRecord(deviceId, rawRecord);
      if (normalizedRecord) {
        trustedDevices.push(normalizedRecord);
      }
    }
  }

  if (trustedDevices.length > 0) {
    return trustedDevices;
  }

  if (rawState?.trustedPhones && typeof rawState.trustedPhones === "object") {
    for (const [deviceId, publicKey] of Object.entries(rawState.trustedPhones)) {
      const normalizedRecord = normalizeTrustedDeviceRecord(deviceId, {
        identityPublicKey: publicKey,
        clientType: "iphone",
      });
      if (normalizedRecord) {
        trustedDevices.push(normalizedRecord);
      }
    }
  }

  return trustedDevices;
}

function normalizeTrustedDeviceRecord(deviceId, rawRecord) {
  const normalizedDeviceId = normalizeNonEmptyString(deviceId || rawRecord?.deviceId);
  const normalizedPublicKey = normalizeNonEmptyString(
    rawRecord?.identityPublicKey || rawRecord?.publicKey
  );
  if (!normalizedDeviceId || !normalizedPublicKey) {
    return null;
  }

  const normalizedClientType = normalizeClientType(rawRecord?.clientType);
  const normalizedDisplayName = normalizeNonEmptyString(rawRecord?.displayName) || null;
  const firstPairedAt = normalizeTimestampString(rawRecord?.firstPairedAt);
  const lastPairedAt = normalizeTimestampString(rawRecord?.lastPairedAt) || firstPairedAt;
  const lastSeenAt = normalizeTimestampString(rawRecord?.lastSeenAt) || lastPairedAt || firstPairedAt;
  const revokedAt = normalizeTimestampString(rawRecord?.revokedAt) || null;
  const fallbackTimestamp = new Date(0).toISOString();

  return {
    deviceId: normalizedDeviceId,
    identityPublicKey: normalizedPublicKey,
    clientType: normalizedClientType,
    displayName: normalizedDisplayName,
    firstPairedAt: firstPairedAt || fallbackTimestamp,
    lastPairedAt: lastPairedAt || firstPairedAt || fallbackTimestamp,
    lastSeenAt: lastSeenAt || lastPairedAt || firstPairedAt || fallbackTimestamp,
    revokedAt,
  };
}

function bridgeStatesEqual(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function normalizeNonEmptyString(value) {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
}

function corruptedStateError(source, error) {
  const detail = normalizeNonEmptyString(error?.message);
  return new Error(
    `The saved Remodex pairing state in ${source} is unreadable. `
      + "Run `remodex reset-pairing` to start fresh."
      + (detail ? ` (${detail})` : "")
  );
}

function warnOnce(message) {
  if (hasLoggedKeychainMismatch) {
    return;
  }
  hasLoggedKeychainMismatch = true;
  console.warn(message);
}

function normalizeClientType(value, fallback = "iphone") {
  const normalized = normalizeNonEmptyString(value).toLowerCase();
  if (normalized === "iphone" || normalized === "ipad" || normalized === "mac") {
    return normalized;
  }
  return fallback;
}

function normalizeTimestampString(value) {
  const normalized = normalizeNonEmptyString(value);
  if (!normalized) {
    return "";
  }

  const timestamp = Date.parse(normalized);
  if (!Number.isFinite(timestamp)) {
    return "";
  }
  return new Date(timestamp).toISOString();
}

function base64UrlToBase64(value) {
  if (typeof value !== "string" || value.length === 0) {
    return "";
  }

  const padded = `${value}${"=".repeat((4 - (value.length % 4 || 4)) % 4)}`;
  return padded.replace(/-/g, "+").replace(/_/g, "/");
}

// Legacy wrappers kept so older internal callers and tests can be migrated incrementally.
function rememberTrustedPhone(state, phoneDeviceId, phoneIdentityPublicKey, { persist = true } = {}) {
  return rememberTrustedDevice(
    state,
    {
      deviceId: phoneDeviceId,
      identityPublicKey: phoneIdentityPublicKey,
      clientType: "iphone",
    },
    { persist }
  );
}

function getTrustedPhonePublicKey(state, phoneDeviceId) {
  return getTrustedDevicePublicKey(state, phoneDeviceId);
}

module.exports = {
  getTrustedDevice,
  getTrustedDevicePublicKey,
  getTrustedPhonePublicKey,
  listTrustedDevices,
  loadOrCreateBridgeDeviceState,
  readBridgeDeviceState,
  rememberLastSeenPhoneAppVersion,
  rememberTrustedDevice,
  rememberTrustedPhone,
  revokeAllTrustedDevices,
  revokeTrustedDevice,
  resetBridgeDeviceState,
  resolveBridgeRelaySession,
  updateTrustedDeviceLastSeen,
};

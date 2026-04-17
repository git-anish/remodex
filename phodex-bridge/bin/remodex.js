#!/usr/bin/env node
// FILE: remodex.js
// Purpose: CLI surface for foreground bridge runs, pairing reset, thread resume, and macOS service control.
// Layer: CLI binary
// Exports: none
// Depends on: ../src

const {
  getMacOSBridgeServiceStatus,
  printMacOSBridgePairingQr,
  printMacOSBridgeServiceStatus,
  readBridgeConfig,
  resetMacOSBridgePairing,
  runMacOSBridgeService,
  startBridge,
  startMacOSBridgeService,
  stopMacOSBridgeService,
  resetBridgePairing,
  openLastActiveThread,
  watchThreadRollout,
} = require("../src");
const { version } = require("../package.json");
const { readDaemonConfig, writeDaemonConfig } = require("../src/daemon-state");
const {
  listTrustedDevices,
  readBridgeDeviceState,
  revokeAllTrustedDevices,
  revokeTrustedDevice,
} = require("../src/secure-device-state");

const defaultDeps = {
  getMacOSBridgeServiceStatus,
  printMacOSBridgePairingQr,
  printMacOSBridgeServiceStatus,
  readBridgeConfig,
  resetMacOSBridgePairing,
  runMacOSBridgeService,
  startBridge,
  startMacOSBridgeService,
  stopMacOSBridgeService,
  resetBridgePairing,
  openLastActiveThread,
  watchThreadRollout,
  readDaemonConfig,
  writeDaemonConfig,
  listTrustedDevices,
  readBridgeDeviceState,
  revokeAllTrustedDevices,
  revokeTrustedDevice,
};

if (require.main === module) {
  void main();
}

// ─── ENTRY POINT ─────────────────────────────────────────────

async function main({
  argv = process.argv,
  platform = process.platform,
  consoleImpl = console,
  exitImpl = process.exit,
  deps = defaultDeps,
} = {}) {
  const {
    command,
    subcommand,
    argument,
    jsonOutput,
    watchThreadId,
    runtimeFlags,
  } = parseCliArgs(argv.slice(2));

  if (isVersionCommand(command)) {
    emitVersion({ jsonOutput, consoleImpl });
    return;
  }

  if (command === "up") {
    if (platform === "darwin") {
      const result = await deps.startMacOSBridgeService({
        waitForPairing: true,
      });
      deps.printMacOSBridgePairingQr({
        pairingSession: result.pairingSession,
      });
      return;
    }

    deps.startBridge();
    return;
  }

  if (command === "run") {
    deps.startBridge();
    return;
  }

  if (command === "run-service") {
    deps.runMacOSBridgeService();
    return;
  }

  if (command === "start") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    deps.readBridgeConfig();
    const result = await deps.startMacOSBridgeService({
      waitForPairing: false,
    });
    emitResult({
      payload: {
        ok: true,
        currentVersion: version,
        plistPath: result?.plistPath,
        pairingSession: result?.pairingSession,
      },
      message: "[remodex] macOS bridge service is running.",
      jsonOutput,
      consoleImpl,
    });
    return;
  }

  if (command === "restart") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    deps.readBridgeConfig();
    const result = await deps.startMacOSBridgeService({
      waitForPairing: false,
    });
    emitResult({
      payload: {
        ok: true,
        currentVersion: version,
        plistPath: result?.plistPath,
        pairingSession: result?.pairingSession,
      },
      message: "[remodex] macOS bridge service restarted.",
      jsonOutput,
      consoleImpl,
    });
    return;
  }

  if (command === "stop") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    deps.stopMacOSBridgeService();
    emitResult({
      payload: {
        ok: true,
        currentVersion: version,
      },
      message: "[remodex] macOS bridge service stopped.",
      jsonOutput,
      consoleImpl,
    });
    return;
  }

  if (command === "status") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    if (jsonOutput) {
      emitJson({
        ...deps.getMacOSBridgeServiceStatus(),
        currentVersion: version,
      });
      return;
    }
    deps.printMacOSBridgeServiceStatus();
    return;
  }

  if (command === "runtime") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    const runtimeSnapshot = readRuntimeSnapshotFromConfig(deps.readDaemonConfig() || deps.readBridgeConfig());

    if (subcommand === "read" || !subcommand) {
      emitResult({
        payload: runtimeSnapshot,
        message: `[remodex] Runtime model: ${runtimeSnapshot.model || "automatic"}; reasoning: ${runtimeSnapshot.reasoningEffort || "automatic"}.`,
        jsonOutput,
        consoleImpl,
      });
      return;
    }

    if (subcommand === "write") {
      const nextConfig = {
        ...(deps.readDaemonConfig() || deps.readBridgeConfig()),
      };
      applyRuntimeFlagUpdates(nextConfig, runtimeFlags);
      nextConfig.runtimeSource = "menu_bar";
      deps.writeDaemonConfig(nextConfig);

      const nextSnapshot = readRuntimeSnapshotFromConfig(nextConfig);
      emitResult({
        payload: nextSnapshot,
        message: `[remodex] Updated runtime model to ${nextSnapshot.model || "automatic"} with ${nextSnapshot.reasoningEffort || "automatic"} reasoning.`,
        jsonOutput,
        consoleImpl,
      });
      return;
    }
  }

  if (command === "trusted-devices") {
    assertMacOSCommand(command, {
      platform,
      consoleImpl,
      exitImpl,
    });
    const deviceState = deps.readBridgeDeviceState();

    if (subcommand === "list" || !subcommand) {
      emitResult({
        payload: {
          trustedDevices: deps.listTrustedDevices(deviceState),
          currentVersion: version,
        },
        message: `[remodex] Trusted devices: ${deps.listTrustedDevices(deviceState).length}`,
        jsonOutput,
        consoleImpl,
      });
      return;
    }

    if (subcommand === "revoke") {
      if (!argument) {
        consoleImpl.error("[remodex] trusted-devices revoke requires a device id.");
        exitImpl(1);
      }

      const nextState = deps.revokeTrustedDevice(deviceState, argument);
      emitResult({
        payload: {
          trustedDevices: deps.listTrustedDevices(nextState),
          currentVersion: version,
          revokedDeviceId: argument,
        },
        message: `[remodex] Revoked trusted device ${argument}.`,
        jsonOutput,
        consoleImpl,
      });
      return;
    }

    if (subcommand === "revoke-all") {
      const nextState = deps.revokeAllTrustedDevices(deviceState);
      emitResult({
        payload: {
          trustedDevices: deps.listTrustedDevices(nextState),
          currentVersion: version,
          revokedAll: true,
        },
        message: "[remodex] Revoked all trusted devices.",
        jsonOutput,
        consoleImpl,
      });
      return;
    }
  }

  if (command === "reset-pairing") {
    try {
      if (platform === "darwin") {
        deps.resetMacOSBridgePairing();
        emitResult({
          payload: {
            ok: true,
            currentVersion: version,
            platform: "darwin",
          },
          message: "[remodex] Stopped the macOS bridge service and cleared the saved pairing state. Run `remodex up` to pair again.",
          jsonOutput,
          consoleImpl,
        });
      } else {
        deps.resetBridgePairing();
        emitResult({
          payload: {
            ok: true,
            currentVersion: version,
            platform,
          },
          message: "[remodex] Cleared the saved pairing state. Run `remodex up` to pair again.",
          jsonOutput,
          consoleImpl,
        });
      }
    } catch (error) {
      consoleImpl.error(`[remodex] ${(error && error.message) || "Failed to clear the saved pairing state."}`);
      exitImpl(1);
    }
    return;
  }

  if (command === "resume") {
    try {
      const state = deps.openLastActiveThread();
      emitResult({
        payload: {
          ok: true,
          currentVersion: version,
          threadId: state.threadId,
          source: state.source || "unknown",
        },
        message: `[remodex] Opened last active thread: ${state.threadId} (${state.source || "unknown"})`,
        jsonOutput,
        consoleImpl,
      });
    } catch (error) {
      consoleImpl.error(`[remodex] ${(error && error.message) || "Failed to reopen the last thread."}`);
      exitImpl(1);
    }
    return;
  }

  if (command === "watch") {
    try {
      deps.watchThreadRollout(watchThreadId);
    } catch (error) {
      consoleImpl.error(`[remodex] ${(error && error.message) || "Failed to watch the thread rollout."}`);
      exitImpl(1);
    }
    return;
  }

  consoleImpl.error(`Unknown command: ${command}`);
  consoleImpl.error(
    "Usage: remodex up | remodex run | remodex start | remodex restart | remodex stop | remodex status | "
    + "remodex runtime [read|write] | remodex trusted-devices [list|revoke <deviceId>|revoke-all] | "
    + "remodex reset-pairing | remodex resume | remodex watch [threadId] | remodex --version | "
    + "append --json to start/restart/stop/status/reset-pairing/resume for machine-readable output"
  );
  exitImpl(1);
}

function parseCliArgs(rawArgs) {
  const positionals = [];
  let jsonOutput = false;
  const runtimeFlags = {
    model: undefined,
    reasoningEffort: undefined,
    serviceTier: undefined,
    clearModel: false,
    clearReasoningEffort: false,
    clearServiceTier: false,
  };

  for (let index = 0; index < rawArgs.length; index += 1) {
    const arg = rawArgs[index];
    if (arg === "--json") {
      jsonOutput = true;
      continue;
    }

    if (arg === "--model") {
      runtimeFlags.model = rawArgs[index + 1] || "";
      index += 1;
      continue;
    }

    if (arg === "--reasoning-effort") {
      runtimeFlags.reasoningEffort = rawArgs[index + 1] || "";
      index += 1;
      continue;
    }

    if (arg === "--service-tier") {
      runtimeFlags.serviceTier = rawArgs[index + 1] || "";
      index += 1;
      continue;
    }

    if (arg === "--clear-model") {
      runtimeFlags.clearModel = true;
      continue;
    }

    if (arg === "--clear-reasoning-effort") {
      runtimeFlags.clearReasoningEffort = true;
      continue;
    }

    if (arg === "--clear-service-tier") {
      runtimeFlags.clearServiceTier = true;
      continue;
    }

    positionals.push(arg);
  }

  return {
    command: positionals[0] || "up",
    subcommand: positionals[1] || "",
    argument: positionals[2] || "",
    jsonOutput,
    watchThreadId: positionals[1] || "",
    runtimeFlags,
  };
}

function readRuntimeSnapshotFromConfig(config = {}) {
  return {
    currentVersion: version,
    model: normalizeNonEmptyString(config.runtimeModel) || null,
    reasoningEffort: normalizeNonEmptyString(config.runtimeReasoningEffort) || null,
    serviceTier: normalizeNonEmptyString(config.runtimeServiceTier) || null,
    source: normalizeNonEmptyString(config.runtimeSource) || "bridge",
  };
}

function applyRuntimeFlagUpdates(config, runtimeFlags) {
  if (runtimeFlags.clearModel) {
    config.runtimeModel = null;
  } else if (runtimeFlags.model !== undefined) {
    config.runtimeModel = normalizeNonEmptyString(runtimeFlags.model) || null;
  }

  if (runtimeFlags.clearReasoningEffort) {
    config.runtimeReasoningEffort = null;
  } else if (runtimeFlags.reasoningEffort !== undefined) {
    config.runtimeReasoningEffort = normalizeNonEmptyString(runtimeFlags.reasoningEffort) || null;
  }

  if (runtimeFlags.clearServiceTier) {
    config.runtimeServiceTier = null;
  } else if (runtimeFlags.serviceTier !== undefined) {
    config.runtimeServiceTier = normalizeNonEmptyString(runtimeFlags.serviceTier) || null;
  }
}

function emitVersion({
  jsonOutput = false,
  consoleImpl = console,
} = {}) {
  if (jsonOutput) {
    emitJson({
      currentVersion: version,
    });
    return;
  }

  consoleImpl.log(version);
}

function emitResult({
  payload,
  message,
  jsonOutput = false,
  consoleImpl = console,
} = {}) {
  if (jsonOutput) {
    emitJson(payload);
    return;
  }

  consoleImpl.log(message);
}

function emitJson(payload) {
  process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
}

function assertMacOSCommand(name, {
  platform = process.platform,
  consoleImpl = console,
  exitImpl = process.exit,
} = {}) {
  if (platform === "darwin") {
    return;
  }

  consoleImpl.error(`[remodex] \`${name}\` is only available on macOS. Use \`remodex up\` or \`remodex run\` for the foreground bridge on this OS.`);
  exitImpl(1);
}

function isVersionCommand(value) {
  return value === "-v" || value === "--v" || value === "-V" || value === "--version" || value === "version";
}

function normalizeNonEmptyString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : "";
}

module.exports = {
  isVersionCommand,
  main,
};

// FILE: secure-transport.js
// Purpose: Owns the bridge-side E2EE handshake, envelope crypto, and reconnect catch-up buffer.
// Layer: CLI helper
// Exports: createBridgeSecureTransport, SECURE_PROTOCOL_VERSION, PAIRING_QR_VERSION
// Depends on: crypto, ./secure-device-state

const {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
} = require("crypto");
const {
  getTrustedDevice,
  getTrustedDevicePublicKey,
  listTrustedDevices,
  rememberTrustedDevice,
  revokeTrustedDevice,
  updateTrustedDeviceLastSeen,
} = require("./secure-device-state");

const PAIRING_QR_VERSION = 3;
const SECURE_PROTOCOL_VERSION = 2;
const HANDSHAKE_TAG = "remodex-e2ee-v1";
const HANDSHAKE_MODE_QR_BOOTSTRAP = "qr_bootstrap";
const HANDSHAKE_MODE_TRUSTED_RECONNECT = "trusted_reconnect";
const SECURE_SENDER_MAC = "mac";
const SECURE_SENDER_IPHONE = "iphone";
const MAX_PAIRING_AGE_MS = 5 * 60 * 1000;
const MAX_BRIDGE_OUTBOUND_MESSAGES = 500;
const MAX_BRIDGE_OUTBOUND_BYTES = 10 * 1024 * 1024;

function createBridgeSecureTransport({
  sessionId,
  relayUrl,
  relayHeaders = {},
  deviceState,
  onTrustedDeviceUpdate = null,
  onClientSessionReady = null,
  onClientSessionClosed = null,
}) {
  let currentDeviceState = deviceState;
  const pendingHandshakes = new Map();
  const activeSessions = new Map();
  let liveSendWireMessage = null;
  let currentPairingExpiresAt = Date.now() + MAX_PAIRING_AGE_MS;
  let nextKeyEpoch = 1;
  let nextBridgeOutboundSeq = 1;
  let outboundBufferBytes = 0;
  const outboundBuffer = [];

  function createPairingPayload() {
    currentPairingExpiresAt = Date.now() + MAX_PAIRING_AGE_MS;
    console.log(
      `[remodex] pairing payload created session=${shortId(sessionId)} `
      + `expiresAt=${new Date(currentPairingExpiresAt).toISOString()}`
    );
    const pairingPayload = {
      v: PAIRING_QR_VERSION,
      relay: relayUrl,
      sessionId,
      macDeviceId: currentDeviceState.macDeviceId,
      macIdentityPublicKey: currentDeviceState.macIdentityPublicKey,
      expiresAt: currentPairingExpiresAt,
    };
    if (Object.keys(relayHeaders).length > 0) {
      pairingPayload.relayHeaders = relayHeaders;
    }
    return pairingPayload;
  }

  function handleIncomingWireMessage(rawMessage, { sendControlMessage, onApplicationMessage }) {
    const parsed = safeParseJSON(rawMessage);
    if (!parsed || typeof parsed !== "object") {
      return false;
    }

    const kind = normalizeNonEmptyString(parsed.kind);
    if (!kind) {
      if (parsed.method || parsed.id != null) {
        sendControlMessage(createSecureError({
          code: "update_required",
          message: "This bridge requires the latest Remodex iPhone app for secure pairing.",
        }));
        return true;
      }
      return false;
    }

    switch (kind) {
    case "clientHello":
      handleClientHello(parsed, sendControlMessage);
      return true;
    case "clientAuth":
      handleClientAuth(parsed, sendControlMessage);
      return true;
    case "resumeState":
      handleResumeState(parsed);
      return true;
    case "encryptedEnvelope":
      return handleEncryptedEnvelope(parsed, sendControlMessage, onApplicationMessage);
    default:
      return false;
    }
  }

  function queueOutboundApplicationMessage(payloadText, sendWireMessage, { clientConnectionId = "" } = {}) {
    const normalizedPayload = normalizeNonEmptyString(payloadText);
    if (!normalizedPayload) {
      return;
    }

    const bufferEntry = {
      bridgeOutboundSeq: nextBridgeOutboundSeq,
      payloadText: normalizedPayload,
      sizeBytes: Buffer.byteLength(normalizedPayload, "utf8"),
    };
    nextBridgeOutboundSeq += 1;
    outboundBuffer.push(bufferEntry);
    outboundBufferBytes += bufferEntry.sizeBytes;
    trimOutboundBuffer();

    if (clientConnectionId) {
      const targetSession = activeSessions.get(clientConnectionId);
      const liveSessionSender = targetSession?.sendWireMessage;
      const effectiveSendWireMessage = typeof liveSessionSender === "function"
        ? liveSessionSender
        : sendWireMessage;
      if (targetSession?.isResumed && typeof effectiveSendWireMessage === "function") {
        sendBufferedEntry(targetSession, bufferEntry, effectiveSendWireMessage);
      }
      return;
    }

    for (const session of activeSessions.values()) {
      const liveSessionSender = session?.sendWireMessage;
      const effectiveSendWireMessage = typeof liveSessionSender === "function"
        ? liveSessionSender
        : sendWireMessage;
      if (session?.isResumed && typeof effectiveSendWireMessage === "function") {
        sendBufferedEntry(session, bufferEntry, effectiveSendWireMessage);
      }
    }
  }

  function isSecureChannelReady() {
    for (const session of activeSessions.values()) {
      if (session?.isResumed) {
        return true;
      }
    }
    return false;
  }

  function handleClientHello(message, sendControlMessage) {
    const protocolVersion = Number(message.protocolVersion);
    const incomingSessionId = normalizeNonEmptyString(message.sessionId);
    const handshakeMode = normalizeNonEmptyString(message.handshakeMode);
    const phoneDeviceId = normalizeNonEmptyString(message.phoneDeviceId);
    const phoneIdentityPublicKey = normalizeNonEmptyString(message.phoneIdentityPublicKey);
    const phoneEphemeralPublicKey = normalizeNonEmptyString(message.phoneEphemeralPublicKey);
    const clientNonceBase64 = normalizeNonEmptyString(message.clientNonce);
    const clientConnectionId = normalizeNonEmptyString(message.clientConnectionId) || phoneDeviceId;
    const clientType = normalizeClientType(message.clientType);
    const clientDisplayName = normalizeNonEmptyString(message.clientDisplayName);

    if (protocolVersion !== SECURE_PROTOCOL_VERSION || incomingSessionId !== sessionId) {
      sendControlMessage(createSecureError({
        code: "update_required",
        message: "The bridge and iPhone are not using the same secure transport version.",
        clientConnectionId,
      }));
      return;
    }

    if (
      !clientConnectionId
      || !phoneDeviceId
      || !phoneIdentityPublicKey
      || !phoneEphemeralPublicKey
      || !clientNonceBase64
    ) {
      sendControlMessage(createSecureError({
        code: "invalid_client_hello",
        message: "The iPhone handshake is missing required secure fields.",
        clientConnectionId,
      }));
      return;
    }

    if (handshakeMode !== HANDSHAKE_MODE_QR_BOOTSTRAP && handshakeMode !== HANDSHAKE_MODE_TRUSTED_RECONNECT) {
      sendControlMessage(createSecureError({
        code: "invalid_handshake_mode",
        message: "The iPhone requested an unknown secure pairing mode.",
        clientConnectionId,
      }));
      return;
    }

    if (handshakeMode === HANDSHAKE_MODE_QR_BOOTSTRAP && Date.now() > currentPairingExpiresAt) {
      const previousExpiresAt = currentPairingExpiresAt;
      currentPairingExpiresAt = Date.now() + MAX_PAIRING_AGE_MS;
      console.warn(
        `[remodex] pairing expiry drift detected session=${shortId(sessionId)} `
        + `now=${new Date().toISOString()} `
        + `previousExpiresAt=${new Date(previousExpiresAt).toISOString()} `
        + `refreshedExpiresAt=${new Date(currentPairingExpiresAt).toISOString()}`
      );
    }

    const trustedDevicePublicKey = getTrustedDevicePublicKey(currentDeviceState, phoneDeviceId);
    if (handshakeMode === HANDSHAKE_MODE_TRUSTED_RECONNECT) {
      if (!trustedDevicePublicKey) {
        sendControlMessage(createSecureError({
          code: "phone_not_trusted",
          message: "This iPhone is not trusted by the current bridge session. Scan a fresh QR code to pair again.",
          clientConnectionId,
        }));
        return;
      }
      if (trustedDevicePublicKey !== phoneIdentityPublicKey) {
        sendControlMessage(createSecureError({
          code: "phone_identity_changed",
          message: "The trusted iPhone identity does not match this reconnect attempt.",
          clientConnectionId,
        }));
        return;
      }
    }

    const clientNonce = base64ToBuffer(clientNonceBase64);
    if (!clientNonce || clientNonce.length === 0) {
      sendControlMessage(createSecureError({
        code: "invalid_client_nonce",
        message: "The iPhone secure nonce could not be decoded.",
        clientConnectionId,
      }));
      return;
    }

    const ephemeral = generateKeyPairSync("x25519");
    const privateJwk = ephemeral.privateKey.export({ format: "jwk" });
    const publicJwk = ephemeral.publicKey.export({ format: "jwk" });
    const serverNonce = randomBytes(32);
    const keyEpoch = nextKeyEpoch;
    const expiresAtForTranscript = handshakeMode === HANDSHAKE_MODE_QR_BOOTSTRAP
      ? currentPairingExpiresAt
      : 0;
    const transcriptBytes = buildTranscriptBytes({
      sessionId,
      protocolVersion,
      handshakeMode,
      keyEpoch,
      macDeviceId: currentDeviceState.macDeviceId,
      phoneDeviceId,
      macIdentityPublicKey: currentDeviceState.macIdentityPublicKey,
      phoneIdentityPublicKey,
      macEphemeralPublicKey: base64UrlToBase64(publicJwk.x),
      phoneEphemeralPublicKey,
      clientNonce,
      serverNonce,
      expiresAtForTranscript,
    });
    const macSignature = signTranscript(
      currentDeviceState.macIdentityPrivateKey,
      currentDeviceState.macIdentityPublicKey,
      transcriptBytes
    );
    debugSecureLog(
      `serverHello mode=${handshakeMode} session=${shortId(sessionId)} keyEpoch=${keyEpoch} `
      + `mac=${shortId(currentDeviceState.macDeviceId)} phone=${shortId(phoneDeviceId)} `
      + `macKey=${shortFingerprint(currentDeviceState.macIdentityPublicKey)} `
      + `phoneKey=${shortFingerprint(phoneIdentityPublicKey)} `
      + `transcript=${transcriptDigest(transcriptBytes)}`
    );

    pendingHandshakes.set(clientConnectionId, {
      clientConnectionId,
      sessionId,
      handshakeMode,
      keyEpoch,
      phoneDeviceId,
      phoneIdentityPublicKey,
      clientType,
      clientDisplayName,
      phoneEphemeralPublicKey,
      macEphemeralPrivateKey: base64UrlToBase64(privateJwk.d),
      macEphemeralPublicKey: base64UrlToBase64(publicJwk.x),
      transcriptBytes,
      expiresAtForTranscript,
    });
    activeSessions.delete(clientConnectionId);
    const nextPendingHandshake = pendingHandshakes.get(clientConnectionId);

    sendControlMessage({
      kind: "serverHello",
      clientConnectionId,
      protocolVersion: SECURE_PROTOCOL_VERSION,
      sessionId,
      handshakeMode,
      macDeviceId: currentDeviceState.macDeviceId,
      macIdentityPublicKey: currentDeviceState.macIdentityPublicKey,
      macEphemeralPublicKey: nextPendingHandshake.macEphemeralPublicKey,
      serverNonce: serverNonce.toString("base64"),
      keyEpoch,
      expiresAtForTranscript,
      macSignature,
      clientNonce: clientNonceBase64,
    });
  }

  function handleClientAuth(message, sendControlMessage) {
    const clientConnectionId = normalizeNonEmptyString(message.clientConnectionId)
      || normalizeNonEmptyString(message.phoneDeviceId);
    const pendingHandshake = pendingHandshakes.get(clientConnectionId);
    if (!pendingHandshake) {
      sendControlMessage(createSecureError({
        code: "unexpected_client_auth",
        message: "The bridge did not have a pending secure handshake to finalize.",
        clientConnectionId,
      }));
      return;
    }

    const incomingSessionId = normalizeNonEmptyString(message.sessionId);
    const phoneDeviceId = normalizeNonEmptyString(message.phoneDeviceId);
    const keyEpoch = Number(message.keyEpoch);
    const phoneSignature = normalizeNonEmptyString(message.phoneSignature);
    if (
      incomingSessionId !== pendingHandshake.sessionId
      || phoneDeviceId !== pendingHandshake.phoneDeviceId
      || keyEpoch !== pendingHandshake.keyEpoch
      || !phoneSignature
    ) {
      pendingHandshakes.delete(clientConnectionId);
      sendControlMessage(createSecureError({
        code: "invalid_client_auth",
        message: "The secure client authentication payload was invalid.",
        clientConnectionId,
      }));
      return;
    }

    const clientAuthTranscript = Buffer.concat([
      pendingHandshake.transcriptBytes,
      encodeLengthPrefixedUTF8("client-auth"),
    ]);
    const phoneVerified = verifyTranscript(
      pendingHandshake.phoneIdentityPublicKey,
      clientAuthTranscript,
      phoneSignature
    );
    if (!phoneVerified) {
      pendingHandshakes.delete(clientConnectionId);
      sendControlMessage(createSecureError({
        code: "invalid_phone_signature",
        message: "The iPhone secure signature could not be verified.",
        clientConnectionId,
      }));
      return;
    }

    const sharedSecret = diffieHellman({
      privateKey: createPrivateKey({
        key: {
          crv: "X25519",
          d: base64ToBase64Url(pendingHandshake.macEphemeralPrivateKey),
          kty: "OKP",
          x: base64ToBase64Url(pendingHandshake.macEphemeralPublicKey),
        },
        format: "jwk",
      }),
      publicKey: createPublicKey({
        key: {
          crv: "X25519",
          kty: "OKP",
          x: base64ToBase64Url(pendingHandshake.phoneEphemeralPublicKey),
        },
        format: "jwk",
      }),
    });
    const salt = createHash("sha256").update(pendingHandshake.transcriptBytes).digest();
    const infoPrefix = [
      HANDSHAKE_TAG,
      pendingHandshake.sessionId,
      currentDeviceState.macDeviceId,
      pendingHandshake.phoneDeviceId,
      String(pendingHandshake.keyEpoch),
    ].join("|");

    let nextSession = {
      clientConnectionId,
      sessionId: pendingHandshake.sessionId,
      keyEpoch: pendingHandshake.keyEpoch,
      phoneDeviceId: pendingHandshake.phoneDeviceId,
      phoneIdentityPublicKey: pendingHandshake.phoneIdentityPublicKey,
      clientType: pendingHandshake.clientType || "iphone",
      clientDisplayName: pendingHandshake.clientDisplayName || "",
      phoneToMacKey: deriveAesKey(sharedSecret, salt, `${infoPrefix}|phoneToMac`),
      macToPhoneKey: deriveAesKey(sharedSecret, salt, `${infoPrefix}|macToPhone`),
      lastInboundCounter: -1,
      nextOutboundCounter: 0,
      isResumed: false,
      sendWireMessage: liveSendWireMessage,
      lastRelayedBridgeOutboundSeq: nextBridgeOutboundSeq - 1,
      connectedAt: Date.now(),
    };

    nextKeyEpoch = pendingHandshake.keyEpoch + 1;
    if (
      pendingHandshake.handshakeMode === HANDSHAKE_MODE_QR_BOOTSTRAP
      || getTrustedDevicePublicKey(currentDeviceState, pendingHandshake.phoneDeviceId)
    ) {
      const previousTrustedDevice = getTrustedDevice(currentDeviceState, pendingHandshake.phoneDeviceId);
      currentDeviceState = rememberTrustedDevice(
        currentDeviceState,
        {
          deviceId: pendingHandshake.phoneDeviceId,
          identityPublicKey: pendingHandshake.phoneIdentityPublicKey,
          clientType: pendingHandshake.clientType,
          displayName: pendingHandshake.clientDisplayName,
        }
      );
      currentDeviceState = updateTrustedDeviceLastSeen(
        currentDeviceState,
        pendingHandshake.phoneDeviceId
      );
      if (
        previousTrustedDevice?.identityPublicKey !== pendingHandshake.phoneIdentityPublicKey
        || previousTrustedDevice?.displayName !== (pendingHandshake.clientDisplayName || null)
        || previousTrustedDevice?.clientType !== (pendingHandshake.clientType || "iphone")
      ) {
        onTrustedDeviceUpdate?.(currentDeviceState);
      }
    }

    activeSessions.set(clientConnectionId, nextSession);
    pendingHandshakes.delete(clientConnectionId);
    sendControlMessage({
      kind: "secureReady",
      clientConnectionId,
      sessionId,
      keyEpoch: nextSession.keyEpoch,
      macDeviceId: currentDeviceState.macDeviceId,
    });
    onClientSessionReady?.(describeClientSession(nextSession, currentDeviceState));
  }

  function handleResumeState(message) {
    const clientConnectionId = normalizeNonEmptyString(message.clientConnectionId);
    const activeSession = activeSessions.get(clientConnectionId);
    if (!activeSession) {
      return;
    }

    const incomingSessionId = normalizeNonEmptyString(message.sessionId);
    const keyEpoch = Number(message.keyEpoch);
    if (incomingSessionId !== sessionId || keyEpoch !== activeSession.keyEpoch) {
      return;
    }

    const lastAppliedBridgeOutboundSeq = Number(message.lastAppliedBridgeOutboundSeq) || 0;
    activeSession.lastRelayedBridgeOutboundSeq = lastAppliedBridgeOutboundSeq;
    const missingEntries = replayableOutboundEntries(lastAppliedBridgeOutboundSeq);
    activeSession.isResumed = true;
    for (const entry of missingEntries) {
      if (!sendBufferedEntry(activeSession, entry, activeSession.sendWireMessage)) {
        break;
      }
    }
  }

  function handleEncryptedEnvelope(message, sendControlMessage, onApplicationMessage) {
    const clientConnectionId = normalizeNonEmptyString(message.clientConnectionId);
    const activeSession = activeSessions.get(clientConnectionId);
    if (!activeSession) {
      sendControlMessage(createSecureError({
        code: "secure_channel_unavailable",
        message: "The secure channel is not ready yet on the bridge.",
        clientConnectionId,
      }));
      return true;
    }

    const incomingSessionId = normalizeNonEmptyString(message.sessionId);
    const keyEpoch = Number(message.keyEpoch);
    const sender = normalizeNonEmptyString(message.sender);
    const counter = Number(message.counter);
    if (
      incomingSessionId !== sessionId
      || keyEpoch !== activeSession.keyEpoch
      || sender !== SECURE_SENDER_IPHONE
      || !Number.isInteger(counter)
      || counter <= activeSession.lastInboundCounter
    ) {
      sendControlMessage(createSecureError({
        code: "invalid_envelope",
        message: "The bridge rejected an invalid or replayed secure envelope.",
        clientConnectionId,
      }));
      return true;
    }

    const plaintextBuffer = decryptEnvelopeBuffer(message, activeSession.phoneToMacKey, SECURE_SENDER_IPHONE, counter);
    if (!plaintextBuffer) {
      sendControlMessage(createSecureError({
        code: "decrypt_failed",
        message: "The bridge could not decrypt the iPhone secure payload.",
        clientConnectionId,
      }));
      return true;
    }

    activeSession.lastInboundCounter = counter;
    const payloadObject = safeParseJSON(plaintextBuffer.toString("utf8"));
    const payloadText = normalizeNonEmptyString(payloadObject?.payloadText);
    if (!payloadText) {
      sendControlMessage(createSecureError({
        code: "invalid_payload",
        message: "The secure payload did not contain a usable application message.",
        clientConnectionId,
      }));
      return true;
    }

    onApplicationMessage(payloadText, {
      clientConnectionId,
      phoneDeviceId: activeSession.phoneDeviceId,
      clientType: activeSession.clientType,
      clientDisplayName: activeSession.clientDisplayName,
    });
    return true;
  }

  function bindLiveSendWireMessage(sendWireMessage) {
    liveSendWireMessage = sendWireMessage;
    for (const session of activeSessions.values()) {
      session.sendWireMessage = sendWireMessage;
    }
    replayBufferedOutboundMessages();
  }

  function trimOutboundBuffer() {
    while (
      outboundBuffer.length > MAX_BRIDGE_OUTBOUND_MESSAGES
      || outboundBufferBytes > MAX_BRIDGE_OUTBOUND_BYTES
    ) {
      const removed = outboundBuffer.shift();
      if (!removed) {
        break;
      }
      outboundBufferBytes = Math.max(0, outboundBufferBytes - removed.sizeBytes);
    }
  }

  function sendBufferedEntry(activeSession, entry, sendWireMessage) {
    if (!activeSession?.isResumed || typeof sendWireMessage !== "function") {
      return false;
    }

    const envelope = encryptEnvelopePayload(
      {
        bridgeOutboundSeq: entry.bridgeOutboundSeq,
        payloadText: entry.payloadText,
      },
      activeSession.macToPhoneKey,
      SECURE_SENDER_MAC,
      activeSession.nextOutboundCounter,
      sessionId,
      activeSession.keyEpoch,
      activeSession.clientConnectionId
    );
    activeSession.nextOutboundCounter += 1;
    return sendWireMessage(JSON.stringify(envelope)) !== false;
  }

  function replayableOutboundEntries(lastAppliedBridgeOutboundSeq) {
    return outboundBuffer.filter(
      (entry) => entry.bridgeOutboundSeq > lastAppliedBridgeOutboundSeq
    );
  }

  // Replays from the last phone ack instead of local socket writes, so a relay
  // flap cannot make the bridge skip output the phone never actually received.
  function replayBufferedOutboundMessages() {
    for (const session of activeSessions.values()) {
      if (!session?.isResumed || typeof session.sendWireMessage !== "function") {
        continue;
      }

      for (const entry of replayableOutboundEntries(session.lastRelayedBridgeOutboundSeq)) {
        if (!sendBufferedEntry(session, entry, session.sendWireMessage)) {
          break;
        }
      }
    }
  }

  function removeClientSession(clientConnectionId) {
    const normalizedClientConnectionId = normalizeNonEmptyString(clientConnectionId);
    if (!normalizedClientConnectionId) {
      return false;
    }

    pendingHandshakes.delete(normalizedClientConnectionId);
    const activeSession = activeSessions.get(normalizedClientConnectionId);
    if (!activeSession) {
      return false;
    }

    activeSessions.delete(normalizedClientConnectionId);
    onClientSessionClosed?.(describeClientSession(activeSession, currentDeviceState));
    return true;
  }

  function refreshDeviceState(nextDeviceState) {
    currentDeviceState = nextDeviceState;
    for (const [clientConnectionId, session] of activeSessions.entries()) {
      const trustedDevice = getTrustedDevice(currentDeviceState, session.phoneDeviceId);
      if (trustedDevice) {
        continue;
      }
      activeSessions.delete(clientConnectionId);
      onClientSessionClosed?.(describeClientSession(session, currentDeviceState));
    }
  }

  function listActiveSecureClients() {
    return Array.from(activeSessions.values())
      .map((session) => describeClientSession(session, currentDeviceState))
      .sort((left, right) => left.connectedAt - right.connectedAt);
  }

  return {
    PAIRING_QR_VERSION,
    SECURE_PROTOCOL_VERSION,
    bindLiveSendWireMessage,
    createPairingPayload,
    handleIncomingWireMessage,
    isSecureChannelReady,
    listActiveSecureClients,
    queueOutboundApplicationMessage,
    refreshDeviceState,
    removeClientSession,
  };
}

function debugSecureLog(message) {
  console.log(`[remodex][secure] ${message}`);
}

function shortId(value) {
  const normalized = normalizeNonEmptyString(value);
  return normalized ? normalized.slice(0, 8) : "none";
}

function shortFingerprint(publicKeyBase64) {
  const bytes = base64ToBuffer(publicKeyBase64);
  if (!bytes || bytes.length === 0) {
    return "invalid";
  }
  return createHash("sha256").update(bytes).digest("hex").slice(0, 12);
}

function transcriptDigest(transcriptBytes) {
  return createHash("sha256").update(transcriptBytes).digest("hex").slice(0, 16);
}

function encryptEnvelopePayload(payloadObject, key, sender, counter, sessionId, keyEpoch, clientConnectionId = "") {
  const nonce = nonceForDirection(sender, counter);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payloadObject), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return {
    kind: "encryptedEnvelope",
    v: SECURE_PROTOCOL_VERSION,
    sessionId,
    keyEpoch,
    sender,
    counter,
    clientConnectionId: normalizeNonEmptyString(clientConnectionId),
    ciphertext: ciphertext.toString("base64"),
    tag: tag.toString("base64"),
  };
}

function decryptEnvelopeBuffer(envelope, key, sender, counter) {
  try {
    const nonce = nonceForDirection(sender, counter);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAuthTag(base64ToBuffer(envelope.tag));
    return Buffer.concat([
      decipher.update(base64ToBuffer(envelope.ciphertext)),
      decipher.final(),
    ]);
  } catch {
    return null;
  }
}

function deriveAesKey(sharedSecret, salt, infoLabel) {
  return Buffer.from(hkdfSync("sha256", sharedSecret, salt, Buffer.from(infoLabel, "utf8"), 32));
}

function signTranscript(privateKeyBase64, publicKeyBase64, transcriptBytes) {
  const signature = sign(
    null,
    transcriptBytes,
    createPrivateKey({
      key: {
        crv: "Ed25519",
        d: base64ToBase64Url(privateKeyBase64),
        kty: "OKP",
        x: base64ToBase64Url(publicKeyBase64),
      },
      format: "jwk",
    })
  );
  return signature.toString("base64");
}

function verifyTranscript(publicKeyBase64, transcriptBytes, signatureBase64) {
  try {
    return verify(
      null,
      transcriptBytes,
      createPublicKey({
        key: {
          crv: "Ed25519",
          kty: "OKP",
          x: base64ToBase64Url(publicKeyBase64),
        },
        format: "jwk",
      }),
      base64ToBuffer(signatureBase64)
    );
  } catch {
    return false;
  }
}

function buildTranscriptBytes({
  sessionId,
  protocolVersion,
  handshakeMode,
  keyEpoch,
  macDeviceId,
  phoneDeviceId,
  macIdentityPublicKey,
  phoneIdentityPublicKey,
  macEphemeralPublicKey,
  phoneEphemeralPublicKey,
  clientNonce,
  serverNonce,
  expiresAtForTranscript,
}) {
  return Buffer.concat([
    encodeLengthPrefixedUTF8(HANDSHAKE_TAG),
    encodeLengthPrefixedUTF8(sessionId),
    encodeLengthPrefixedUTF8(String(protocolVersion)),
    encodeLengthPrefixedUTF8(handshakeMode),
    encodeLengthPrefixedUTF8(String(keyEpoch)),
    encodeLengthPrefixedUTF8(macDeviceId),
    encodeLengthPrefixedUTF8(phoneDeviceId),
    encodeLengthPrefixedBuffer(base64ToBuffer(macIdentityPublicKey)),
    encodeLengthPrefixedBuffer(base64ToBuffer(phoneIdentityPublicKey)),
    encodeLengthPrefixedBuffer(base64ToBuffer(macEphemeralPublicKey)),
    encodeLengthPrefixedBuffer(base64ToBuffer(phoneEphemeralPublicKey)),
    encodeLengthPrefixedBuffer(clientNonce),
    encodeLengthPrefixedBuffer(serverNonce),
    encodeLengthPrefixedUTF8(String(expiresAtForTranscript)),
  ]);
}

function encodeLengthPrefixedUTF8(value) {
  return encodeLengthPrefixedBuffer(Buffer.from(String(value), "utf8"));
}

function encodeLengthPrefixedBuffer(buffer) {
  const lengthBuffer = Buffer.allocUnsafe(4);
  lengthBuffer.writeUInt32BE(buffer.length, 0);
  return Buffer.concat([lengthBuffer, buffer]);
}

function nonceForDirection(sender, counter) {
  const nonce = Buffer.alloc(12, 0);
  nonce.writeUInt8(sender === SECURE_SENDER_MAC ? 1 : 2, 0);
  let value = BigInt(counter);
  for (let index = 11; index >= 1; index -= 1) {
    nonce[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return nonce;
}

function createSecureError({ code, message, clientConnectionId = "" }) {
  return {
    kind: "secureError",
    code,
    message,
    clientConnectionId: normalizeNonEmptyString(clientConnectionId),
  };
}

function describeClientSession(session, currentDeviceState) {
  const trustedDevice = getTrustedDevice(currentDeviceState, session.phoneDeviceId);
  return {
    clientConnectionId: session.clientConnectionId,
    deviceId: session.phoneDeviceId,
    identityPublicKey: session.phoneIdentityPublicKey,
    clientType: trustedDevice?.clientType || session.clientType || "iphone",
    displayName: trustedDevice?.displayName || session.clientDisplayName || "",
    keyEpoch: session.keyEpoch,
    connectedAt: session.connectedAt,
    isResumed: Boolean(session.isResumed),
  };
}

function normalizeClientType(value) {
  const normalized = normalizeNonEmptyString(value).toLowerCase();
  if (normalized === "iphone" || normalized === "ipad" || normalized === "mac") {
    return normalized;
  }
  return "iphone";
}

function normalizeNonEmptyString(value) {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
}

function safeParseJSON(value) {
  if (typeof value !== "string") {
    return null;
  }

  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function base64ToBuffer(value) {
  try {
    return Buffer.from(value, "base64");
  } catch {
    return null;
  }
}

function base64UrlToBase64(value) {
  const padded = `${value}${"=".repeat((4 - (value.length % 4 || 4)) % 4)}`;
  return padded.replace(/-/g, "+").replace(/_/g, "/");
}

function base64ToBase64Url(value) {
  return value.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

module.exports = {
  HANDSHAKE_MODE_QR_BOOTSTRAP,
  HANDSHAKE_MODE_TRUSTED_RECONNECT,
  PAIRING_QR_VERSION,
  SECURE_PROTOCOL_VERSION,
  createBridgeSecureTransport,
  nonceForDirection,
};

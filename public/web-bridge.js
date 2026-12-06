(function () {
  if (typeof window === 'undefined' || window.AndroidBridge) return;

  const DEFAULT_RELAYS = [
    'wss://relay.damus.io',
    'wss://nos.lol',
    'wss://relay.primal.net',
    'wss://nostr.mom',
    'wss://relay.nostr.band',
    'wss://nostr.wine',
    'wss://relay.snort.social',
    'wss://relay.nostr.bg',
  ];

  const RELAY_STORAGE_KEY = 'ciphermesh_web_relays_v1';
  const VAULT_STORAGE_KEY = 'ciphermesh_web_vault_v1';
  const HYPERSEC_STORAGE_KEY = 'ciphermesh_web_hypersec_v1';
  const AGENTS_STORAGE_KEY = 'ciphermesh_web_agents_v1';

  function readJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  function writeJson(key, val) {
    try {
      localStorage.setItem(key, JSON.stringify(val));
    } catch {}
  }

  function randomHex(byteLen) {
    const bytes = new Uint8Array(byteLen);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function hashPinSync(pin, salt) {
    // Lightweight deterministic digest for immediate synchronous AndroidBridge compatibility
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    const input = salt + ':' + pin;
    for (let i = 0; i < input.length; i++) {
      const c = input.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  }

  // --- HyperSec State ---
  let hyperSecConfig = readJson(HYPERSEC_STORAGE_KEY, {
    perRoomUnlinkableId: true,
    airGapGuardEnabled: false,
    requirePinBeforeSigning: false,
    hardwareSealingEnabled: false,
    autoLockSeconds: 120,
    maxFailedPinAttempts: 5,
    clipboardAutoClearSeconds: 30,
    embeddedTorEnabled: false,
    torSocksPort: 0,
  });

  function buildHyperSecPosture() {
    const secure = Boolean(window.isSecureContext);
    const hasCrypto = Boolean(window.crypto && window.crypto.subtle);
    const isOffline = typeof navigator !== 'undefined' && navigator.onLine === false;
    const warnings = [];
    if (!secure) warnings.push('Open over HTTPS or localhost to unlock full Web Crypto & WebRTC protection.');
    if (!hasCrypto) warnings.push('Web Crypto subtle API unavailable in this context.');
    if (hyperSecConfig.airGapGuardEnabled && !isOffline) {
      warnings.push('Air-Gap Guard enabled while browser network interface reports online.');
    }

    let score = 45;
    if (secure) score += 20;
    if (hasCrypto) score += 15;
    if (hyperSecConfig.perRoomUnlinkableId !== false) score += 10;
    if (vaultRuntime.mode === 'pin') score += 10;
    score = Math.min(100, score);

    const grade = score >= 90 ? 'Hardened' : score >= 75 ? 'Strong' : 'Standard';
    return {
      score,
      grade,
      hardwareKeystoreLevel: hasCrypto ? 'WebCrypto Subtle' : 'Unavailable',
      flagSecureActive: false,
      isAirGapped: isOffline,
      warnings,
      config: hyperSecConfig,
    };
  }

  // --- PIN Vault State ---
  let storedVault = readJson(VAULT_STORAGE_KEY, null);
  let vaultRuntime = {
    mode: storedVault ? 'pin' : 'session',
    locked: Boolean(storedVault),
    hasPersistedContainer: Boolean(storedVault),
    failedAttempts: 0,
  };

  function currentVaultStatus() {
    return {
      mode: vaultRuntime.mode,
      locked: vaultRuntime.locked,
      hasPersistedContainer: vaultRuntime.hasPersistedContainer,
    };
  }

  // --- Relay Scout State ---
  let relayStore = readJson(RELAY_STORAGE_KEY, {
    autoScoutEnabled: true,
    customRelays: [],
  });
  let relayMetrics = new Map();
  let scoutingInProgress = false;

  function buildRelaySnapshot() {
    const allUrls = Array.from(new Set([...DEFAULT_RELAYS, ...(relayStore.customRelays || [])]));
    const customSet = new Set(relayStore.customRelays || []);
    const relays = allUrls.map((url) => {
      const m = relayMetrics.get(url) || { healthy: true, quarantined: false, rttMs: 0 };
      return {
        url,
        custom: customSet.has(url),
        healthy: m.healthy,
        quarantined: m.quarantined,
        rttMs: m.rttMs,
        active: false,
      };
    });

    relays.sort((a, b) => {
      if (a.healthy !== b.healthy) return a.healthy ? -1 : 1;
      if (a.rttMs > 0 && b.rttMs > 0) return a.rttMs - b.rttMs;
      return 0;
    });

    const activeRelays = [];
    relays.forEach((r) => {
      if (!r.quarantined && activeRelays.length < 4 && !hyperSecConfig.airGapGuardEnabled) {
        r.active = true;
        activeRelays.push(r.url);
      }
    });

    const healthyCount = relays.filter((r) => r.healthy && !r.quarantined).length;
    const quarantinedCount = relays.filter((r) => r.quarantined).length;

    return {
      autoScoutEnabled: relayStore.autoScoutEnabled !== false,
      airGapEnabled: Boolean(hyperSecConfig.airGapGuardEnabled),
      scouting: scoutingInProgress,
      torSocksPort: Number(hyperSecConfig.torSocksPort) || 0,
      healthyCount,
      quarantinedCount,
      totalKnown: relays.length,
      activeRelays,
      relays,
    };
  }

  function emitRelayStatus() {
    try {
      window.dispatchEvent(new CustomEvent('relay-scout-status', { detail: buildRelaySnapshot() }));
    } catch {}
  }

  function probeRelayUrl(url) {
    return new Promise((resolve) => {
      const started = performance.now();
      let settled = false;
      let ws;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { ws && ws.close(); } catch {}
        relayMetrics.set(url, { healthy: false, quarantined: true, rttMs: 0 });
        resolve();
      }, 3500);

      try {
        ws = new WebSocket(url);
        ws.onopen = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          const rttMs = Math.max(1, Math.round(performance.now() - started));
          relayMetrics.set(url, { healthy: true, quarantined: false, rttMs });
          try { ws.close(); } catch {}
          resolve();
        };
        ws.onerror = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          relayMetrics.set(url, { healthy: false, quarantined: true, rttMs: 0 });
          resolve();
        };
      } catch {
        settled = true;
        clearTimeout(timer);
        relayMetrics.set(url, { healthy: false, quarantined: true, rttMs: 0 });
        resolve();
      }
    });
  }

  async function runRelayScout() {
    if (scoutingInProgress || hyperSecConfig.airGapGuardEnabled) {
      emitRelayStatus();
      return;
    }
    scoutingInProgress = true;
    emitRelayStatus();
    const urls = Array.from(new Set([...DEFAULT_RELAYS, ...(relayStore.customRelays || [])]));
    await Promise.all(urls.map(probeRelayUrl));
    scoutingInProgress = false;
    emitRelayStatus();
  }

  // --- AI Agents ---
  function maskKey(raw) {
    const clean = String(raw || '').trim();
    if (!clean) return '';
    if (clean.length <= 8) return '••••';
    return clean.slice(0, 4) + '••••' + clean.slice(-4);
  }

  function readAgents() {
    if (vaultRuntime.locked) return [];
    const list = readJson(AGENTS_STORAGE_KEY, []);
    return Array.isArray(list) ? list : [];
  }

  function writeAgents(list) {
    writeJson(AGENTS_STORAGE_KEY, list);
  }

  window.AndroidBridge = {
    onAppReady() {},
    markWebBridgeReady() {},

    copyToClipboard(text) {
      try {
        navigator.clipboard?.writeText?.(String(text || ''));
      } catch {}
    },

    copySensitiveToClipboard(text, clearAfterSeconds) {
      const value = String(text || '');
      try {
        navigator.clipboard?.writeText?.(value);
        const secs = Number(clearAfterSeconds) || 0;
        if (secs > 0) {
          setTimeout(() => {
            try {
              if (document.hasFocus()) {
                navigator.clipboard?.writeText?.('');
              }
            } catch {}
          }, secs * 1000);
        }
      } catch {}
    },

    // HyperSec
    hyperSecGetPosture() {
      return JSON.stringify(buildHyperSecPosture());
    },

    hyperSecUpdateConfig(rawJson) {
      try {
        const next = JSON.parse(rawJson || '{}');
        hyperSecConfig = { ...hyperSecConfig, ...next };
        writeJson(HYPERSEC_STORAGE_KEY, hyperSecConfig);
      } catch {}
      return JSON.stringify(buildHyperSecPosture());
    },

    // Relay Scout
    getRelayScoutStatus() {
      return JSON.stringify(buildRelaySnapshot());
    },

    scoutRelaysNow() {
      runRelayScout();
    },

    setAutoRelayScout(on) {
      relayStore.autoScoutEnabled = Boolean(on);
      writeJson(RELAY_STORAGE_KEY, relayStore);
      emitRelayStatus();
    },

    addCustomRelay(url) {
      const clean = String(url || '').trim().replace(/\/+$/, '');
      if (!/^wss:\/\/[a-zA-Z0-9.-]+(:\d+)?(\/.*)?$/.test(clean)) return false;
      const next = new Set(relayStore.customRelays || []);
      next.add(clean);
      relayStore.customRelays = Array.from(next);
      writeJson(RELAY_STORAGE_KEY, relayStore);
      probeRelayUrl(clean).then(emitRelayStatus);
      return true;
    },

    removeCustomRelay(url) {
      const clean = String(url || '').trim();
      relayStore.customRelays = (relayStore.customRelays || []).filter((u) => u !== clean);
      writeJson(RELAY_STORAGE_KEY, relayStore);
      emitRelayStatus();
    },

    // Vault
    getVaultStatus() {
      return JSON.stringify(currentVaultStatus());
    },

    setupPinVault(pin, duressPin) {
      const cleanPin = String(pin || '').trim();
      const cleanDuress = String(duressPin || '').trim();
      if (cleanPin.length < 4) {
        return JSON.stringify({ ok: false, error: 'PIN must be at least 4 characters' });
      }
      if (cleanDuress && cleanDuress === cleanPin) {
        return JSON.stringify({ ok: false, error: 'Duress PIN must differ from Primary PIN' });
      }
      const salt = randomHex(12);
      storedVault = {
        salt,
        pinHash: hashPinSync(cleanPin, salt),
        duressHash: cleanDuress ? hashPinSync(cleanDuress, salt) : '',
      };
      writeJson(VAULT_STORAGE_KEY, storedVault);
      vaultRuntime = {
        mode: 'pin',
        locked: false,
        hasPersistedContainer: true,
        failedAttempts: 0,
      };
      const status = currentVaultStatus();
      window.dispatchEvent(new CustomEvent('vault-state-changed', { detail: status }));
      return JSON.stringify({ ok: true, ...status });
    },

    unlockPinVault(pin) {
      if (!storedVault) {
        vaultRuntime.locked = false;
        return JSON.stringify({ outcome: 'UNLOCKED', status: currentVaultStatus() });
      }
      const candidate = hashPinSync(String(pin || '').trim(), storedVault.salt);
      if (storedVault.duressHash && candidate === storedVault.duressHash) {
        localStorage.removeItem(VAULT_STORAGE_KEY);
        localStorage.removeItem(AGENTS_STORAGE_KEY);
        storedVault = null;
        vaultRuntime = { mode: 'session', locked: false, hasPersistedContainer: false, failedAttempts: 0 };
        return JSON.stringify({ outcome: 'DURESS_TRIGGERED' });
      }
      if (candidate === storedVault.pinHash) {
        vaultRuntime.locked = false;
        vaultRuntime.failedAttempts = 0;
        const status = currentVaultStatus();
        window.dispatchEvent(new CustomEvent('vault-state-changed', { detail: status }));
        return JSON.stringify({ outcome: 'UNLOCKED', status });
      }
      vaultRuntime.failedAttempts += 1;
      const maxAttempts = Number(hyperSecConfig.maxFailedPinAttempts) || 5;
      if (vaultRuntime.failedAttempts >= maxAttempts) {
        localStorage.removeItem(VAULT_STORAGE_KEY);
        localStorage.removeItem(AGENTS_STORAGE_KEY);
        storedVault = null;
        vaultRuntime = { mode: 'session', locked: false, hasPersistedContainer: false, failedAttempts: 0 };
        return JSON.stringify({ outcome: 'DURESS_TRIGGERED' });
      }
      return JSON.stringify({ outcome: 'INVALID_PIN' });
    },

    lockVault() {
      if (storedVault) {
        vaultRuntime.locked = true;
      }
      window.dispatchEvent(new CustomEvent('vault-state-changed', { detail: currentVaultStatus() }));
    },

    switchToSessionOnly() {
      localStorage.removeItem(VAULT_STORAGE_KEY);
      storedVault = null;
      vaultRuntime = { mode: 'session', locked: false, hasPersistedContainer: false, failedAttempts: 0 };
      const status = currentVaultStatus();
      window.dispatchEvent(new CustomEvent('vault-state-changed', { detail: status }));
      return JSON.stringify(status);
    },

    triggerPanicWipe() {
      localStorage.removeItem(VAULT_STORAGE_KEY);
      localStorage.removeItem(AGENTS_STORAGE_KEY);
      storedVault = null;
      vaultRuntime = { mode: 'session', locked: false, hasPersistedContainer: false, failedAttempts: 0 };
    },

    // AI Agents
    aiAgentsList() {
      return JSON.stringify(
        readAgents()
          .slice()
          .sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0))
          .map((a) => ({
            id: a.id,
            name: a.name,
            provider: a.provider,
            model: a.model,
            baseUrl: a.baseUrl,
            maskedKey: maskKey(a.apiKey),
            hasKey: Boolean(a.apiKey),
            systemPrompt: a.systemPrompt,
            createdAtMs: a.createdAtMs,
          }))
      );
    },

    aiAgentsGenerateLocalKey() {
      return 'cm_local_' + randomHex(12);
    },

    aiAgentsAdd(name, provider, model, baseUrl, apiKey, sysPrompt) {
      if (vaultRuntime.locked) {
        return JSON.stringify({ ok: false, error: 'Unlock your PIN Vault before saving agent API keys' });
      }
      const cleanName = String(name || '').trim().slice(0, 48);
      const cleanProvider = String(provider || 'gemini').trim().toLowerCase() || 'gemini';
      const cleanKey = String(apiKey || '').trim() || (cleanProvider === 'gemini' ? 'cm_local_server_gemini' : '');
      const cleanBase = String(baseUrl || '').trim().replace(/\/+$/, '');
      if (!cleanName) {
        return JSON.stringify({ ok: false, error: 'Agent name is required' });
      }
      if (cleanKey.length < 8) {
        return JSON.stringify({ ok: false, error: 'Enter a valid API key (or click Generate)' });
      }
      if (cleanBase && !cleanBase.startsWith('https://')) {
        return JSON.stringify({ ok: false, error: 'Custom endpoint URL must use HTTPS' });
      }
      const defaults = {
        gemini: 'gemini-2.5-flash',
        openai: 'gpt-4o-mini',
        anthropic: 'claude-3-5-sonnet-latest',
        groq: 'llama-3.3-70b-versatile',
        openrouter: 'openai/gpt-4o-mini',
      };
      const cleanModel = String(model || '').trim() || defaults[cleanProvider] || 'gpt-4o-mini';
      const profile = {
        id: 'ag_' + randomHex(6),
        name: cleanName,
        provider: cleanProvider,
        model: cleanModel,
        baseUrl: cleanBase,
        apiKey: cleanKey,
        systemPrompt: String(sysPrompt || '').trim().slice(0, 600),
        createdAtMs: Date.now(),
      };
      const list = readAgents();
      list.push(profile);
      writeAgents(list);
      return JSON.stringify({
        ok: true,
        id: profile.id,
        name: profile.name,
        provider: profile.provider,
        model: profile.model,
        maskedKey: maskKey(profile.apiKey),
      });
    },

    aiAgentsDelete(agentId) {
      if (vaultRuntime.locked) return false;
      const list = readAgents();
      const filtered = list.filter((a) => a.id !== String(agentId || '').trim());
      if (filtered.length === list.length) return false;
      writeAgents(filtered);
      return true;
    },

    aiAgentsPrompt(requestId, agentId, userPrompt) {
      if (hyperSecConfig.airGapGuardEnabled) {
        window.dispatchEvent(
          new CustomEvent('ai-agent-reply', {
            detail: {
              requestId,
              ok: false,
              error: 'Blocked by Air-Gap Guard — disable Air-Gap Guard in Privacy settings to reach cloud AI endpoints',
            },
          })
        );
        return;
      }
      if (vaultRuntime.locked) {
        window.dispatchEvent(
          new CustomEvent('ai-agent-reply', {
            detail: { requestId, ok: false, error: 'Vault is locked' },
          })
        );
        return;
      }
      const profile = readAgents().find((a) => a.id === String(agentId || '').trim());
      if (!profile) {
        window.dispatchEvent(
          new CustomEvent('ai-agent-reply', {
            detail: { requestId, ok: false, error: 'Agent not found' },
          })
        );
        return;
      }

      fetch('/api/ai-agent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agentName: profile.name,
          provider: profile.provider,
          model: profile.model,
          baseUrl: profile.baseUrl,
          apiKey: profile.apiKey,
          systemPrompt: profile.systemPrompt,
          prompt: userPrompt,
        }),
      })
        .then((r) => r.json())
        .then((data) => {
          window.dispatchEvent(
            new CustomEvent('ai-agent-reply', {
              detail: { requestId, ...data },
            })
          );
        })
        .catch((err) => {
          window.dispatchEvent(
            new CustomEvent('ai-agent-reply', {
              detail: { requestId, ok: false, error: err?.message || 'Agent request failed' },
            })
          );
        });
    },
  };

  if (relayStore.autoScoutEnabled !== false) {
    setTimeout(runRelayScout, 600);
  }
})();
